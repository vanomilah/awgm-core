use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{MissedTickBehavior, timeout};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use awgm_outbound::direct::{DialOptions, DirectOutbound, DomainResolverSlot};
use awgm_outbound::socks_out::SocksOutbound;
use awgm_proto::config::OutboundConfig;
use awgm_proto::{
    BoxFuture, DomainResolver, Outbound, OutboundRef, PacketStream, ProxyStream, SecretString,
    TargetAddr,
};
use awgm_servers::acl::{DestinationAcl, is_firc_fake_ip, is_private_lan_ip};
use awgm_servers::config::{
    DestinationAclJson, FpCredentialJson, FpServerJsonConfig, RealityServerJsonConfig,
    TgWebLimitsJson, TgWebProfileJson, TgWebServerJsonConfig, TgWebTimeoutsJson,
    VlessClientJson as ServersVlessClientJson, decode_key32,
};
use awgm_servers::control::ServersControlApi;
use awgm_servers::fp_server::{
    FP_KEEPALIVE_IDLE_TIMEOUT, FpServer, FpServerConfig, PreparedFpReload,
};
use awgm_servers::guard::{
    ClientSpec, DEFAULT_EVICT_COOLDOWN, ServerClientGuard, normalize_client_id,
};
use awgm_servers::reality_server::{
    PreparedRealityReload, RealityServerConfig, RealityVlessServer,
};
use awgm_servers::tg_mtproto::{TelegramProxyConfig, TelegramProxyServer, TelegramUserSpec};
use awgm_servers::tg_web::{
    CarrierMode, PreparedTgWebProfiles, PublicCoverMode, TgWebBackend, TgWebConfig, TgWebLimits,
    TgWebProfile, TgWebProxyServer, TgWebTimeouts, TokenSigner, decode_profile_secret,
    default_trusted_proxies, token_hash, validate_base_path, validate_public_hostname,
};
use awgm_servers::vless::{VlessClientSpec, VlessXhttpConfig, VlessXhttpServer};
use awgm_servers::{
    DnsResolveConfig, DomainStrategy, TargetResolveOptions, is_local_or_keendns_host,
    resolve_host_addrs_with_config,
};

const DEFAULT_CONTROL_LISTEN: &str = "127.0.0.1:9099";
const DEFAULT_TLS_DOMAIN: &str = "ya.ru";
const DEFAULT_EGRESS_CONNECT_TIMEOUT_SECS: u64 = 10;
/// Total default dial budget shared across multi-interface failover candidates so backup interfaces
/// are always reached within `VlessXhttpServer`'s 5s per-target cap and `TelegramProxyServer`'s 10s DC cap.
const DEFAULT_FAILOVER_TOTAL_TIMEOUT_MS: u64 = 4500;
const MIN_FAILOVER_CANDIDATE_TIMEOUT_MS: u64 = 1000;
const MAX_SERVERS_CONFIG_BYTES: u64 = 2 * 1024 * 1024;
const RELOAD_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const SHARED_HTTP_MAX_CONNS: usize = 1024;
#[cfg(target_pointer_width = "32")]
const SHARED_HTTP_MAX_HEAD_PEEK: usize = 64;
#[cfg(not(target_pointer_width = "32"))]
const SHARED_HTTP_MAX_HEAD_PEEK: usize = 128;
const SHARED_HTTP_HEAD_MAX_BYTES: usize = 65_536;
const SHARED_HTTP_HEAD_TIMEOUT: Duration = Duration::from_secs(15);
const SHARED_HTTP_ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

fn default_true() -> bool {
    true
}

fn default_tls_domain() -> String {
    DEFAULT_TLS_DOMAIN.to_string()
}

fn default_control_listen() -> String {
    DEFAULT_CONTROL_LISTEN.to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct EgressConfig {
    #[serde(default)]
    pub bind_interface: Option<String>,
    /// Ordered list of egress interfaces to try in failover order. Supersedes `bind_interface` when non-empty.
    #[serde(default)]
    pub bind_interfaces: Vec<String>,
    #[serde(default)]
    pub routing_mark: Option<u32>,
    #[serde(default)]
    pub connect_timeout_secs: Option<u64>,
    /// Optional SOCKS5 egress proxy address (`host:port` or `[ipv6]:port`, TCP + UDP ASSOCIATE).
    #[serde(default)]
    pub socks_addr: Option<String>,
    #[serde(default)]
    pub socks_username: Option<String>,
    #[serde(default)]
    pub socks_password: Option<SecretString>,
    /// Optional single custom DNS server (`ip:port` or `[ipv6]:port`), e.g. FIRC `127.0.0.1:3553` or ndnproxy.
    #[serde(default)]
    pub dns_server: Option<String>,
    /// Optional ordered list of custom DNS servers (`ip:port` or `[ipv6]:port`).
    #[serde(default)]
    pub dns_servers: Vec<String>,
    /// When true and custom DNS is configured, redirect client port-53 requests to the first custom DNS server.
    #[serde(default)]
    pub dns_forward_port53: bool,
    /// Optional IP family selection strategy: `""`/`"default"`, `"ipv4_only"`, `"prefer_ipv4"`, `"prefer_ipv6"`, `"ipv6_only"`.
    #[serde(default)]
    pub domain_strategy: Option<String>,
    /// When true, private/LAN destinations bypass `routing_mark`, `bind_interface`, and `socks_addr`.
    #[serde(default)]
    pub bypass_lan: bool,
    /// When true, local/KeenDNS hostnames bypass custom DNS and resolve via system DNS.
    #[serde(default)]
    pub bypass_local_dns: bool,
    /// When true (FIRC router mode on Linux), sync FIRC `FEXT_DNAT` rules before dialing FakeIP addresses.
    #[serde(default)]
    pub sync_firc_fakeip_dnat: bool,
}

#[derive(Clone, Deserialize)]
pub struct ControlSectionConfig {
    #[serde(default = "default_control_listen")]
    pub listen: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub allow_non_loopback: bool,
}

impl fmt::Debug for ControlSectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlSectionConfig")
            .field("listen", &self.listen)
            .field("token", &"[REDACTED]")
            .field("allow_non_loopback", &self.allow_non_loopback)
            .finish()
    }
}

impl Drop for ControlSectionConfig {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[derive(Clone, Deserialize)]
pub struct TelegramUserJson {
    pub id: String,
    pub secret: String,
    #[serde(default = "default_true")]
    pub allow_mtproto: bool,
    #[serde(default)]
    pub allow_web: bool,
    #[serde(default)]
    pub max_ips: u32,
    #[serde(default)]
    pub blocked: bool,
}

impl fmt::Debug for TelegramUserJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramUserJson")
            .field("id", &self.id)
            .field("secret", &"[REDACTED]")
            .field("allow_mtproto", &self.allow_mtproto)
            .field("allow_web", &self.allow_web)
            .field("max_ips", &self.max_ips)
            .field("blocked", &self.blocked)
            .finish()
    }
}

impl Drop for TelegramUserJson {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TelegramSectionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub direct_listen: Option<String>,
    #[serde(default)]
    pub raw_listen: Option<String>,
    #[serde(default = "default_tls_domain")]
    pub tls_domain: String,
    #[serde(default)]
    pub dc_overrides: HashMap<u16, Vec<String>>,
    #[serde(default)]
    pub users: Vec<TelegramUserJson>,
    #[serde(default)]
    pub blocked_ids: Vec<String>,
    #[serde(default)]
    pub egress: EgressConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VlessClientJson {
    pub uuid: String,
    #[serde(default)]
    pub max_ips: u32,
    #[serde(default)]
    pub blocked: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VlessSectionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub clients: Vec<VlessClientJson>,
    #[serde(default)]
    pub blocked_ids: Vec<String>,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub allow_fakeip: bool,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub trust_cf_connecting_ip: bool,
    #[serde(default)]
    pub skip_dns_acl: bool,
    #[serde(default)]
    pub egress: EgressConfig,
}

#[derive(Clone, Deserialize)]
pub struct RealitySectionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub short_ids: Vec<String>,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub dest: String,
    #[serde(default)]
    pub max_time_diff_secs: u64,
    #[serde(default)]
    pub min_client_ver: Option<String>,
    #[serde(default)]
    pub max_client_ver: Option<String>,
    #[serde(default)]
    pub allow_vision: bool,
    #[serde(default = "default_true")]
    pub reject_udp_443: bool,
    #[serde(default)]
    pub clients: Vec<VlessClientJson>,
    #[serde(default)]
    pub blocked_ids: Vec<String>,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub allow_fakeip: bool,
    #[serde(default)]
    pub skip_dns_acl: bool,
    #[serde(default)]
    pub max_concurrent_conns: Option<usize>,
    #[serde(default)]
    pub egress: EgressConfig,
}

impl fmt::Debug for RealitySectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealitySectionConfig")
            .field("enabled", &self.enabled)
            .field("listen", &self.listen)
            .field("private_key", &"[REDACTED]")
            .field("short_ids", &self.short_ids)
            .field("server_names", &self.server_names)
            .field("dest", &self.dest)
            .field("allow_vision", &self.allow_vision)
            .field("reject_udp_443", &self.reject_udp_443)
            .field("clients", &self.clients.len())
            .finish()
    }
}

impl Drop for RealitySectionConfig {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct FiniteProtoSectionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub credentials: Vec<FpCredentialJson>,
    #[serde(default)]
    pub vless_clients: Vec<VlessClientJson>,
    #[serde(default)]
    pub blocked_ids: Vec<String>,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub allow_fakeip: bool,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub trust_cf_connecting_ip: bool,
    #[serde(default)]
    pub skip_dns_acl: bool,
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    #[serde(default)]
    pub max_sessions: Option<usize>,
    #[serde(default)]
    pub max_global_buf_bytes: Option<usize>,
    #[serde(default)]
    pub egress: EgressConfig,
}

fn default_cover_mode() -> String {
    "builtin".to_string()
}

#[derive(Clone, Deserialize)]
pub struct TgWebSectionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub admin_listen: Option<String>,
    #[serde(default)]
    pub public_hostname: String,
    #[serde(default)]
    pub base_path: String,
    #[serde(default)]
    pub token_key: Option<String>,
    #[serde(default = "default_cover_mode")]
    pub cover_mode: String,
    #[serde(default)]
    pub cover_upstream: Option<String>,
    #[serde(default)]
    pub self_hop_label: Option<String>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub trust_cf_connecting_ip: bool,
    #[serde(default)]
    pub limits: Option<TgWebLimitsJson>,
    #[serde(default)]
    pub timeouts: Option<TgWebTimeoutsJson>,
    #[serde(default)]
    pub profiles: Vec<TgWebProfileJson>,
    #[serde(default)]
    pub blocked_ids: Vec<String>,
}

impl fmt::Debug for TgWebSectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TgWebSectionConfig")
            .field("enabled", &self.enabled)
            .field("listen", &self.listen)
            .field("admin_listen", &self.admin_listen)
            .field("public_hostname", &self.public_hostname)
            .field("base_path", &self.base_path)
            .field("token_key", &self.token_key.as_ref().map(|_| "[REDACTED]"))
            .field("cover_mode", &self.cover_mode)
            .field("cover_upstream", &self.cover_upstream)
            .field("profiles", &self.profiles.len())
            .finish()
    }
}

impl Drop for TgWebSectionConfig {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.token_key {
            k.zeroize();
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServersDaemonConfig {
    #[serde(default)]
    pub log_level: Option<String>,
    #[serde(default)]
    pub evict_cooldown_secs: Option<u64>,
    #[serde(default)]
    pub control: Option<ControlSectionConfig>,
    #[serde(default)]
    pub telegram: Option<TelegramSectionConfig>,
    #[serde(default)]
    pub vless: Option<VlessSectionConfig>,
    #[serde(default)]
    pub reality: Option<RealitySectionConfig>,
    #[serde(default)]
    pub finiteproto: Option<FiniteProtoSectionConfig>,
    #[serde(default)]
    pub tg_web: Option<TgWebSectionConfig>,
    #[serde(default)]
    pub tg_web_extra: Vec<TgWebSectionConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TgWebStaticBinding {
    listen: SocketAddr,
    admin_listen: Option<SocketAddr>,
    public_hostname: String,
    base_path: String,
    token_key_digest: Option<[u8; 32]>,
    cover: PublicCoverMode,
    self_hop_label: String,
    trusted_proxies: Vec<IpAddr>,
    trust_cf_connecting_ip: bool,
    limits: TgWebLimits,
    timeouts: TgWebTimeouts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StaticBindings {
    control_listen: Option<SocketAddr>,
    tg_enabled: bool,
    tg_direct_listen: Option<SocketAddr>,
    tg_raw_listen: Option<SocketAddr>,
    vless_listen: Option<SocketAddr>,
    reality_listen: Option<SocketAddr>,
    reality_max_conns: Option<usize>,
    fp_listen: Option<SocketAddr>,
    shared_vless_fp: bool,
    tg_web: Vec<TgWebStaticBinding>,
}

struct ParsedControl {
    listen: SocketAddr,
    token: Zeroizing<String>,
}

struct ParsedTelegram {
    direct_listen: Option<SocketAddr>,
    raw_listen: Option<SocketAddr>,
    config: TelegramProxyConfig,
    blocked_ids: HashSet<String>,
    egress: EgressConfig,
}

struct ParsedVless {
    listen: SocketAddr,
    config: VlessXhttpConfig,
    blocked_ids: HashSet<String>,
    egress: EgressConfig,
}

struct ParsedReality {
    listen: SocketAddr,
    config: RealityServerConfig,
    blocked_ids: HashSet<String>,
    egress: EgressConfig,
}

struct ParsedFiniteProto {
    listen: SocketAddr,
    config: FpServerConfig,
    blocked_ids: HashSet<String>,
    egress: EgressConfig,
}

struct ParsedTgWebProfile {
    name: String,
    user_id: Option<String>,
    secret: Vec<u8>,
    carrier_mode: CarrierMode,
    backend_addr: Option<SocketAddr>,
    carrier_batch_bytes: usize,
    max_ips: u32,
}

impl Drop for ParsedTgWebProfile {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

struct ParsedTgWeb {
    label: String,
    listen: SocketAddr,
    admin_listen: Option<SocketAddr>,
    public_hostname: String,
    base_path: String,
    token_signer: TokenSigner,
    cover: PublicCoverMode,
    limits: TgWebLimits,
    timeouts: TgWebTimeouts,
    self_hop_label: String,
    trusted_proxies: Vec<IpAddr>,
    trust_cf_connecting_ip: bool,
    profiles: Vec<ParsedTgWebProfile>,
    blocked_ids: HashSet<String>,
    binding: TgWebStaticBinding,
}

impl ParsedTgWeb {
    fn build_runtime_profiles(
        &self,
        in_process_tg: Option<&Arc<TelegramProxyServer>>,
    ) -> Result<Vec<TgWebProfile>> {
        let mut out = Vec::with_capacity(self.profiles.len());
        for p in &self.profiles {
            let backend = match p.backend_addr {
                Some(sa) => TgWebBackend::Tcp(sa),
                None => {
                    let tg = in_process_tg.ok_or_else(|| {
                        anyhow::anyhow!(
                            "tg_web profile '{}' omits backend_addr and telegram server is not enabled",
                            p.name
                        )
                    })?;
                    TgWebBackend::InProcess(Arc::clone(tg))
                }
            };
            out.push(TgWebProfile {
                name: p.name.clone(),
                user_id: p.user_id.clone(),
                secret: p.secret.clone(),
                carrier_mode: p.carrier_mode,
                backend,
                carrier_batch_bytes: p.carrier_batch_bytes,
            });
        }
        Ok(out)
    }

    fn into_runtime_config(
        self,
        in_process_tg: Option<&Arc<TelegramProxyServer>>,
    ) -> Result<TgWebConfig> {
        let profiles = self.build_runtime_profiles(in_process_tg)?;
        Ok(TgWebConfig {
            public_hostname: self.public_hostname,
            base_path: self.base_path,
            token_signer: self.token_signer,
            cover: self.cover,
            limits: self.limits,
            timeouts: self.timeouts,
            profiles,
            self_hop_label: self.self_hop_label,
            trusted_proxies: self.trusted_proxies,
            trust_cf_connecting_ip: self.trust_cf_connecting_ip,
        })
    }
}

struct ValidatedServersConfig {
    log_level: String,
    evict_cooldown: Duration,
    control: Option<ParsedControl>,
    telegram: Option<ParsedTelegram>,
    vless: Option<ParsedVless>,
    reality: Option<ParsedReality>,
    finiteproto: Option<ParsedFiniteProto>,
    tg_web: Vec<ParsedTgWeb>,
    bindings: StaticBindings,
}

fn parse_optional_socket_addr(raw: Option<&str>, field: &str) -> Result<Option<SocketAddr>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let addr: SocketAddr = s
        .parse()
        .with_context(|| format!("invalid socket address in '{field}': '{s}'"))?;
    Ok(Some(addr))
}

fn validate_servers_config(
    cfg: ServersDaemonConfig,
    env_token: Option<&str>,
) -> Result<ValidatedServersConfig> {
    let log_level = cfg
        .log_level
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("info")
        .to_string();
    let evict_cooldown = cfg
        .evict_cooldown_secs
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_EVICT_COOLDOWN);

    let control = if let Some(c) = cfg.control {
        let listen: SocketAddr = c
            .listen
            .trim()
            .parse()
            .with_context(|| format!("invalid control.listen '{}'", c.listen))?;
        if !c.allow_non_loopback && !listen.ip().is_loopback() {
            bail!(
                "control.listen '{}' must be loopback unless control.allow_non_loopback=true",
                listen
            );
        }
        let token = Zeroizing::new(
            env_token
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| c.token.trim().to_string()),
        );
        if token.is_empty() {
            bail!(
                "control API requires a non-empty token (set AWGM_SERVERS_TOKEN or control.token)"
            );
        }
        if token.bytes().any(|b| b < 0x20 || b == 0x7f) {
            bail!("control token must not contain ASCII control characters");
        }
        Some(ParsedControl { listen, token })
    } else {
        None
    };

    let has_any_tg_web = cfg.tg_web.as_ref().is_some_and(|t| t.enabled)
        || cfg.tg_web_extra.iter().any(|t| t.enabled);

    let telegram = if let Some(tg) = cfg.telegram
        && tg.enabled
    {
        let direct_listen =
            parse_optional_socket_addr(tg.direct_listen.as_deref(), "telegram.direct_listen")?;
        let raw_listen =
            parse_optional_socket_addr(tg.raw_listen.as_deref(), "telegram.raw_listen")?;
        if direct_listen.is_none() && raw_listen.is_none() && !has_any_tg_web {
            bail!("telegram is enabled but neither direct_listen nor raw_listen is configured");
        }
        let mut normalized_dc_overrides: HashMap<u16, Vec<String>> =
            HashMap::with_capacity(tg.dc_overrides.len());
        for (dc, addrs) in tg.dc_overrides {
            let mut clean_addrs = Vec::with_capacity(addrs.len());
            for raw in addrs {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    bail!("empty entry in telegram.dc_overrides[{dc}]");
                }
                let Some((_, port_part)) = trimmed.rsplit_once(':') else {
                    bail!("invalid telegram.dc_overrides[{dc}] entry '{raw}': missing ':port'");
                };
                if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
                    bail!(
                        "invalid telegram.dc_overrides[{dc}] entry '{raw}': port must be ASCII digits"
                    );
                }
                let parsed = TargetAddr::parse_host_port(trimmed).with_context(|| {
                    format!("invalid telegram.dc_overrides[{dc}] entry '{raw}'")
                })?;
                if parsed.port() == 0 {
                    bail!(
                        "invalid telegram.dc_overrides[{dc}] entry '{raw}': port must be non-zero"
                    );
                }
                if (matches!(parsed, TargetAddr::Ip(_))
                    || trimmed.contains('[')
                    || trimmed.contains(']'))
                    && trimmed.parse::<SocketAddr>().is_err()
                {
                    bail!(
                        "invalid telegram.dc_overrides[{dc}] entry '{raw}': IP address must be valid 'ip:port' or '[ipv6]:port'"
                    );
                }
                if let TargetAddr::Domain(ref host, _) = parsed
                    && (host.is_empty()
                        || host.len() > 255
                        || host.contains(':')
                        || host.bytes().any(|b| b <= 0x20 || b == 0x7f))
                {
                    bail!(
                        "invalid telegram.dc_overrides[{dc}] entry '{raw}': malformed domain host"
                    );
                }
                clean_addrs.push(parsed.to_host_port());
            }
            normalized_dc_overrides.insert(dc, clean_addrs);
        }
        let mut users = Vec::with_capacity(tg.users.len());
        let mut all_ids = HashSet::with_capacity(tg.users.len());
        let mut seen_secrets: HashSet<[u8; 16]> = HashSet::with_capacity(tg.users.len());
        let mut blocked_ids = HashSet::new();
        for b in tg.blocked_ids {
            let norm = normalize_client_id(&b);
            if !norm.is_empty() {
                blocked_ids.insert(norm);
            }
        }
        for u in tg.users {
            let norm_id = normalize_client_id(&u.id);
            if norm_id.is_empty() {
                bail!("telegram user id must not be empty");
            }
            if !all_ids.insert(norm_id.clone()) {
                bail!("duplicate telegram user id '{norm_id}'");
            }
            let secret_key = TelegramUserSpec::parse_secret_key(&u.secret)
                .with_context(|| format!("invalid secret for telegram user '{norm_id}'"))?;
            if !seen_secrets.insert(secret_key) {
                bail!("duplicate telegram user secret key for user '{norm_id}'");
            }
            if u.blocked {
                blocked_ids.insert(norm_id.clone());
            }
            users.push(TelegramUserSpec {
                id: norm_id,
                secret_key,
                allow_mtproto: u.allow_mtproto,
                allow_web: u.allow_web,
                max_ips: u.max_ips,
            });
        }
        let tls_domain = tg.tls_domain.trim().to_string();
        if !tls_domain.is_empty()
            && tls_domain.parse::<IpAddr>().is_err()
            && (tls_domain.len() > 255
                || tls_domain.contains(':')
                || tls_domain.contains('/')
                || tls_domain.contains('[')
                || tls_domain.contains(']')
                || tls_domain.bytes().any(|b| b <= 0x20 || b == 0x7f))
        {
            bail!(
                "invalid telegram.tls_domain '{}': expected bare hostname, IP, or empty string",
                tg.tls_domain
            );
        }
        let _ = validate_egress_config(&tg.egress, "telegram")?;
        Some(ParsedTelegram {
            direct_listen,
            raw_listen,
            config: TelegramProxyConfig {
                tls_domain,
                dc_overrides: normalized_dc_overrides,
                users,
            },
            blocked_ids,
            egress: tg.egress,
        })
    } else {
        None
    };

    let vless = if let Some(vl) = cfg.vless
        && vl.enabled
    {
        let listen: SocketAddr = vl
            .listen
            .trim()
            .parse()
            .with_context(|| format!("invalid vless.listen '{}'", vl.listen))?;
        let mut clients = Vec::with_capacity(vl.clients.len());
        let mut all_ids = HashSet::with_capacity(vl.clients.len());
        let mut blocked_ids = HashSet::new();
        for b in vl.blocked_ids {
            let trimmed = b.trim();
            if trimmed.is_empty() {
                continue;
            }
            let uuid = Uuid::parse_str(trimmed)
                .with_context(|| format!("invalid vless.blocked_ids uuid '{b}'"))?;
            blocked_ids.insert(uuid.hyphenated().to_string());
        }
        for c in vl.clients {
            let uuid = Uuid::parse_str(c.uuid.trim())
                .with_context(|| format!("invalid vless client uuid '{}'", c.uuid))?;
            let id_str = uuid.hyphenated().to_string();
            if !all_ids.insert(id_str.clone()) {
                bail!("duplicate vless client uuid '{id_str}'");
            }
            if c.blocked {
                blocked_ids.insert(id_str);
            }
            clients.push(VlessClientSpec {
                uuid,
                max_ips: c.max_ips,
            });
        }
        let mut trusted_proxies = Vec::with_capacity(vl.trusted_proxies.len());
        for raw_ip in &vl.trusted_proxies {
            let ip: IpAddr = raw_ip
                .trim()
                .parse()
                .with_context(|| format!("invalid vless.trusted_proxies IP '{raw_ip}'"))?;
            trusted_proxies.push(ip);
        }
        let path_prefixes = if vl.path_prefixes.is_empty() {
            vec!["/xhttp/".to_string()]
        } else {
            let mut clean = Vec::with_capacity(vl.path_prefixes.len());
            for raw_p in vl.path_prefixes {
                let trimmed = raw_p.trim();
                if trimmed.is_empty() {
                    bail!("vless.path_prefixes entries must not be empty");
                }
                if trimmed
                    .bytes()
                    .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#')
                {
                    bail!(
                        "invalid vless.path_prefixes entry '{raw_p}': contains whitespace, control char, '?' or '#'"
                    );
                }
                clean.push(trimmed.to_string());
            }
            clean
        };
        let vl_resolve_opts = validate_egress_config(&vl.egress, "vless")?;
        Some(ParsedVless {
            listen,
            config: VlessXhttpConfig {
                path_prefixes,
                clients,
                acl: DestinationAcl {
                    allow_private: vl.allow_private,
                    allow_fakeip: vl.allow_fakeip,
                },
                trusted_proxies,
                trust_cf_connecting_ip: vl.trust_cf_connecting_ip,
                skip_dns_acl: vl.skip_dns_acl,
                resolve_opts: vl_resolve_opts,
            },
            blocked_ids,
            egress: vl.egress,
        })
    } else {
        None
    };

    let reality = if let Some(mut r) = cfg.reality
        && r.enabled
    {
        let listen: SocketAddr = r
            .listen
            .trim()
            .parse()
            .with_context(|| format!("invalid reality.listen '{}'", r.listen))?;
        let mut blocked_ids = HashSet::new();
        for b in &r.blocked_ids {
            let trimmed = b.trim();
            if trimmed.is_empty() {
                continue;
            }
            let uuid = Uuid::parse_str(trimmed)
                .with_context(|| format!("invalid reality.blocked_ids uuid '{b}'"))?;
            blocked_ids.insert(uuid.hyphenated().to_string());
        }
        let mut clients = Vec::with_capacity(r.clients.len());
        for c in &r.clients {
            let uuid = Uuid::parse_str(c.uuid.trim())
                .with_context(|| format!("invalid reality client uuid '{}'", c.uuid))?;
            let id_str = uuid.hyphenated().to_string();
            if c.blocked {
                blocked_ids.insert(id_str.clone());
            }
            clients.push(ServersVlessClientJson {
                uuid: id_str,
                max_ips: c.max_ips,
            });
        }
        let json_cfg = RealityServerJsonConfig {
            listen: Some(listen.to_string()),
            private_key: std::mem::take(&mut r.private_key),
            short_ids: std::mem::take(&mut r.short_ids),
            server_names: std::mem::take(&mut r.server_names),
            dest: std::mem::take(&mut r.dest),
            max_time_diff_secs: r.max_time_diff_secs,
            min_client_ver: r.min_client_ver.take(),
            max_client_ver: r.max_client_ver.take(),
            allow_vision: r.allow_vision,
            reject_udp_443: r.reject_udp_443,
            clients,
            acl: DestinationAclJson {
                allow_private: r.allow_private,
                allow_fakeip: r.allow_fakeip,
            },
            skip_dns_acl: r.skip_dns_acl,
            max_concurrent_conns: r.max_concurrent_conns,
        };
        let mut rt_cfg = json_cfg.into_runtime().context("invalid reality config")?;
        let r_egress = std::mem::take(&mut r.egress);
        rt_cfg.resolve_opts = validate_egress_config(&r_egress, "reality")?;
        Some(ParsedReality {
            listen,
            config: rt_cfg,
            blocked_ids,
            egress: r_egress,
        })
    } else {
        None
    };

    let finiteproto = if let Some(fp) = cfg.finiteproto
        && fp.enabled
    {
        let listen: SocketAddr = fp
            .listen
            .trim()
            .parse()
            .with_context(|| format!("invalid finiteproto.listen '{}'", fp.listen))?;
        let mut blocked_ids = HashSet::new();
        for b in &fp.blocked_ids {
            let trimmed = b.trim();
            if trimmed.is_empty() {
                continue;
            }
            blocked_ids.insert(canonicalize_vless_or_fp_client_id(trimmed)?);
        }
        let mut vless_clients = Vec::with_capacity(fp.vless_clients.len());
        for c in &fp.vless_clients {
            let uuid = Uuid::parse_str(c.uuid.trim())
                .with_context(|| format!("invalid finiteproto vless_client uuid '{}'", c.uuid))?;
            let id_str = uuid.hyphenated().to_string();
            if c.blocked {
                blocked_ids.insert(id_str.clone());
            }
            vless_clients.push(ServersVlessClientJson {
                uuid: id_str,
                max_ips: c.max_ips,
            });
        }
        let json_cfg = FpServerJsonConfig {
            listen: Some(listen.to_string()),
            path_prefixes: fp.path_prefixes,
            credentials: fp.credentials,
            vless_clients,
            acl: DestinationAclJson {
                allow_private: fp.allow_private,
                allow_fakeip: fp.allow_fakeip,
            },
            trusted_proxies: fp.trusted_proxies,
            trust_cf_connecting_ip: fp.trust_cf_connecting_ip,
            skip_dns_acl: fp.skip_dns_acl,
            idle_timeout_secs: fp.idle_timeout_secs,
            max_sessions: fp.max_sessions,
            max_global_buf_bytes: fp.max_global_buf_bytes,
        };
        let mut rt_cfg = json_cfg
            .into_runtime()
            .context("invalid finiteproto config")?;
        rt_cfg.resolve_opts = validate_egress_config(&fp.egress, "finiteproto")?;
        Some(ParsedFiniteProto {
            listen,
            config: rt_cfg,
            blocked_ids,
            egress: fp.egress,
        })
    } else {
        None
    };

    let mut tg_web = Vec::new();
    let has_telegram = telegram.is_some();
    if let Some(tw) = cfg.tg_web
        && tw.enabled
    {
        tg_web.push(parse_tg_web_section(tw, has_telegram, "tg_web")?);
    }
    for (idx, tw) in cfg.tg_web_extra.into_iter().enumerate() {
        if tw.enabled {
            tg_web.push(parse_tg_web_section(
                tw,
                has_telegram,
                &format!("tg_web_extra[{idx}]"),
            )?);
        }
    }

    if telegram.is_none()
        && vless.is_none()
        && reality.is_none()
        && finiteproto.is_none()
        && tg_web.is_empty()
    {
        bail!(
            "at least one server ('telegram', 'vless', 'reality', 'finiteproto', or 'tg_web') must be enabled"
        );
    }

    let shared_vless_fp = matches!(
        (vless.as_ref(), finiteproto.as_ref()),
        (Some(v), Some(f)) if v.listen == f.listen
    );

    let bindings = StaticBindings {
        control_listen: control.as_ref().map(|c| c.listen),
        tg_enabled: telegram.is_some(),
        tg_direct_listen: telegram.as_ref().and_then(|t| t.direct_listen),
        tg_raw_listen: telegram.as_ref().and_then(|t| t.raw_listen),
        vless_listen: vless.as_ref().map(|v| v.listen),
        reality_listen: reality.as_ref().map(|r| r.listen),
        reality_max_conns: reality.as_ref().map(|r| r.config.max_concurrent_conns),
        fp_listen: finiteproto.as_ref().map(|f| f.listen),
        shared_vless_fp,
        tg_web: tg_web.iter().map(|t| t.binding.clone()).collect(),
    };

    // Reject duplicate or same-family wildcard conflicting non-zero listener addresses upfront.
    // Intentional shared VLESS+FiniteProto listener (`shared_vless_fp`) shares one TCP socket.
    let mut all_addrs: Vec<SocketAddr> = Vec::with_capacity(8 + tg_web.len() * 2);
    for addr in [
        bindings.control_listen,
        bindings.tg_direct_listen,
        bindings.tg_raw_listen,
        bindings.vless_listen,
        bindings.reality_listen,
        if shared_vless_fp {
            None
        } else {
            bindings.fp_listen
        },
    ]
    .into_iter()
    .flatten()
    {
        all_addrs.push(addr);
    }
    for tw in &tg_web {
        all_addrs.push(tw.listen);
        if let Some(adm) = tw.admin_listen {
            all_addrs.push(adm);
        }
    }

    let mut configured_addrs: Vec<SocketAddr> = Vec::with_capacity(all_addrs.len());
    for addr in all_addrs {
        if addr.port() == 0 {
            continue;
        }
        for prev in &configured_addrs {
            if listener_addrs_conflict(*prev, addr) {
                bail!("conflicting listener addresses '{prev}' and '{addr}'");
            }
        }
        configured_addrs.push(addr);
    }

    Ok(ValidatedServersConfig {
        log_level,
        evict_cooldown,
        control,
        telegram,
        vless,
        reality,
        finiteproto,
        tg_web,
        bindings,
    })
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

fn listener_addrs_conflict(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() == 0 || b.port() == 0 || a.port() != b.port() {
        return false;
    }
    let ip_a = canonical_ip(a.ip());
    let ip_b = canonical_ip(b.ip());
    if ip_a == ip_b {
        return true;
    }
    // On Linux (`IPV6_V6ONLY=0` default), wildcard `[::]` overlaps both IPv6 and IPv4 listeners;
    // wildcard `0.0.0.0` overlaps any IPv4 listener.
    matches!(ip_a, IpAddr::V6(v6) if v6.is_unspecified())
        || matches!(ip_b, IpAddr::V6(v6) if v6.is_unspecified())
        || (matches!(ip_a, IpAddr::V4(v4) if v4.is_unspecified()) && ip_b.is_ipv4())
        || (matches!(ip_b, IpAddr::V4(v4) if v4.is_unspecified()) && ip_a.is_ipv4())
}

fn tg_web_cover_upstream_conflicts(upstream: SocketAddr, listen: SocketAddr) -> bool {
    let up_ip = canonical_ip(upstream.ip());
    if up_ip.is_unspecified() {
        return true;
    }
    if listen.port() == 0 || upstream.port() != listen.port() {
        return false;
    }
    let lis_ip = canonical_ip(listen.ip());
    if up_ip == lis_ip {
        return true;
    }
    // Wildcard IPv6 `[::]` on Linux (`IPV6_V6ONLY=0`) accepts both IPv6 and IPv4;
    // wildcard IPv4 `0.0.0.0` accepts all IPv4 addresses.
    match lis_ip {
        IpAddr::V6(v6) if v6.is_unspecified() => true,
        IpAddr::V4(v4) if v4.is_unspecified() => up_ip.is_ipv4(),
        _ => false,
    }
}

fn parse_tg_web_section(
    mut sec: TgWebSectionConfig,
    has_telegram: bool,
    label: &str,
) -> Result<ParsedTgWeb> {
    let listen: SocketAddr = sec
        .listen
        .trim()
        .parse()
        .with_context(|| format!("invalid {label}.listen '{}'", sec.listen))?;
    let admin_listen = parse_optional_socket_addr(
        sec.admin_listen.as_deref(),
        &format!("{label}.admin_listen"),
    )?;
    if let Some(addr) = admin_listen
        && !addr.ip().is_loopback()
    {
        bail!("{label}.admin_listen '{addr}' must be a loopback address");
    }

    let token_key_digest = match sec.token_key.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let key = decode_key32(raw).with_context(|| format!("{label}.token_key"))?;
            if key.is_all_zero() {
                bail!("{label}.token_key must not be all-zero");
            }
            Some(token_hash(key.as_bytes()))
        }
        _ => None,
    };

    // Validate host, base_path, token_key, cover, self_hop_label, trusted_proxies, limits & timeouts
    // via `TgWebServerJsonConfig::into_runtime` so validation stays 100% consistent with `awgm-servers`.
    let base_json = TgWebServerJsonConfig {
        listen: Some(listen.to_string()),
        admin_listen: admin_listen.map(|a| a.to_string()),
        public_hostname: std::mem::take(&mut sec.public_hostname),
        base_path: std::mem::take(&mut sec.base_path),
        token_key: sec.token_key.take(),
        cover_mode: std::mem::take(&mut sec.cover_mode),
        cover_upstream: sec.cover_upstream.take(),
        self_hop_label: sec.self_hop_label.take(),
        trusted_proxies: std::mem::take(&mut sec.trusted_proxies),
        trust_cf_connecting_ip: sec.trust_cf_connecting_ip,
        limits: sec.limits.take(),
        timeouts: sec.timeouts.take(),
        profiles: Vec::new(),
    };
    let base_rt = base_json
        .into_runtime(None)
        .with_context(|| format!("invalid {label} config"))?;

    if let PublicCoverMode::Upstream(sa) = base_rt.cover
        && tg_web_cover_upstream_conflicts(sa, listen)
    {
        bail!(
            "{label}.cover_upstream '{sa}' is unspecified or points to {label}.listen '{listen}'"
        );
    }

    // Double-check host/base_path invariants (guaranteed by into_runtime).
    validate_public_hostname(&base_rt.public_hostname)?;
    validate_base_path(&base_rt.base_path)?;

    let raw_profiles = std::mem::take(&mut sec.profiles);
    let mut profiles = Vec::with_capacity(raw_profiles.len());
    for p in raw_profiles {
        let name = p.name.trim().to_string();
        if name.is_empty() {
            bail!("{label} profile name must not be empty");
        }
        let carrier_mode = CarrierMode::parse(&p.carrier_mode)
            .with_context(|| format!("{label} profile '{name}' carrier_mode"))?;
        let backend_addr = match p.backend_addr.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let sa: SocketAddr = raw.trim().parse().with_context(|| {
                    format!("invalid {label} profile '{name}' backend_addr '{raw}'")
                })?;
                if sa.port() == 0 {
                    bail!("{label} profile '{name}' backend_addr port must be non-zero");
                }
                Some(sa)
            }
            _ => {
                if !has_telegram {
                    bail!(
                        "{label} profile '{name}' omits backend_addr and 'telegram' server is not enabled"
                    );
                }
                None
            }
        };
        let secret = decode_profile_secret(&p.secret)
            .with_context(|| format!("{label} profile '{name}' secret"))?;
        let user_id = p
            .user_id
            .as_deref()
            .map(normalize_client_id)
            .filter(|s| !s.is_empty());
        profiles.push(ParsedTgWebProfile {
            name,
            user_id,
            secret,
            carrier_mode,
            backend_addr,
            carrier_batch_bytes: p.carrier_batch_bytes.unwrap_or(0),
            max_ips: p.max_ips,
        });
    }

    let mut blocked_ids = HashSet::new();
    for b in std::mem::take(&mut sec.blocked_ids) {
        let norm = normalize_client_id(&b);
        if !norm.is_empty() {
            blocked_ids.insert(norm);
        }
    }

    let trusted_proxies = if base_rt.trusted_proxies.is_empty() {
        default_trusted_proxies()
    } else {
        base_rt.trusted_proxies
    };

    let binding = TgWebStaticBinding {
        listen,
        admin_listen,
        public_hostname: base_rt.public_hostname.clone(),
        base_path: base_rt.base_path.clone(),
        token_key_digest,
        cover: base_rt.cover.clone(),
        self_hop_label: base_rt.self_hop_label.clone(),
        trusted_proxies: trusted_proxies.clone(),
        trust_cf_connecting_ip: base_rt.trust_cf_connecting_ip,
        limits: base_rt.limits.clone(),
        timeouts: base_rt.timeouts.clone(),
    };

    Ok(ParsedTgWeb {
        label: label.to_string(),
        listen,
        admin_listen,
        public_hostname: base_rt.public_hostname,
        base_path: base_rt.base_path,
        token_signer: base_rt.token_signer,
        cover: base_rt.cover,
        limits: base_rt.limits,
        timeouts: base_rt.timeouts,
        self_hop_label: base_rt.self_hop_label,
        trusted_proxies,
        trust_cf_connecting_ip: base_rt.trust_cf_connecting_ip,
        profiles,
        blocked_ids,
        binding,
    })
}

fn open_config_file_nonblocking(path: &Path) -> Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK prevents open() from blocking indefinitely if `path` is replaced with a FIFO,
        // while having no effect on regular files.
        opts.custom_flags(libc::O_NONBLOCK);
    }
    opts.open(path)
        .with_context(|| format!("failed to open servers config '{}'", path.display()))
}

fn load_servers_config_file(
    path: &Path,
    env_token: Option<&str>,
) -> Result<ValidatedServersConfig> {
    let file = open_config_file_nonblocking(path)?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat servers config '{}'", path.display()))?;
    if !meta.is_file() {
        bail!("servers config '{}' must be a regular file", path.display());
    }
    if meta.len() > MAX_SERVERS_CONFIG_BYTES {
        bail!(
            "servers config '{}' exceeds maximum size ({} > {} bytes)",
            path.display(),
            meta.len(),
            MAX_SERVERS_CONFIG_BYTES
        );
    }
    let mut raw = Zeroizing::new(String::with_capacity((meta.len() as usize).min(64 * 1024)));
    file.take(MAX_SERVERS_CONFIG_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("failed to read servers config '{}'", path.display()))?;
    if raw.len() as u64 > MAX_SERVERS_CONFIG_BYTES {
        bail!(
            "servers config '{}' exceeds maximum size ({} bytes)",
            path.display(),
            MAX_SERVERS_CONFIG_BYTES
        );
    }
    let parsed: ServersDaemonConfig = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in servers config '{}'", path.display()))?;
    drop(raw);
    validate_servers_config(parsed, env_token)
}

/// Failover wrapper across multiple `DirectOutbound` egress interfaces (e.g. Keenetic WAN + AWG tunnels).
struct FailoverOutbound {
    tag: String,
    per_candidate_timeout: Duration,
    candidates: Vec<OutboundRef>,
}

impl Outbound for FailoverOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "DirectFailover"
    }

    fn supports_udp(&self) -> bool {
        self.candidates.iter().any(|c| c.supports_udp())
    }

    fn udp_multiplexes_targets(&self) -> bool {
        self.candidates.len() == 1 && self.candidates[0].udp_multiplexes_targets()
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let mut last_err = None;
            for ob in &self.candidates {
                match tokio::time::timeout(self.per_candidate_timeout, ob.dial_tcp(target)).await {
                    Ok(Ok(s)) => return Ok(s),
                    Ok(Err(e)) => last_err = Some(e),
                    Err(_) => {
                        last_err = Some(anyhow::anyhow!(
                            "egress candidate '{}' TCP dial timeout for {target}",
                            ob.tag()
                        ));
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no egress candidates configured")))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let mut last_err = None;
            for ob in &self.candidates {
                match tokio::time::timeout(self.per_candidate_timeout, ob.dial_udp(target)).await {
                    Ok(Ok(s)) => return Ok(s),
                    Ok(Err(e)) => last_err = Some(e),
                    Err(_) => {
                        last_err = Some(anyhow::anyhow!(
                            "egress candidate '{}' UDP dial timeout for {target}",
                            ob.tag()
                        ));
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no UDP egress candidates configured")))
        })
    }
}

/// Thread-safe lock-free-across-await outbound container so `servers reload` can hot-swap
/// egress interface/mark/failover lists without restarting active listeners.
struct SwappableOutbound {
    tag: String,
    inner: RwLock<OutboundRef>,
}

impl SwappableOutbound {
    fn new(tag: impl Into<String>, initial: OutboundRef) -> Arc<Self> {
        Arc::new(Self {
            tag: tag.into(),
            inner: RwLock::new(initial),
        })
    }

    fn swap(&self, next: OutboundRef) {
        let mut w = self.inner.write().unwrap_or_else(|e| e.into_inner());
        *w = next;
    }

    fn current(&self) -> OutboundRef {
        Arc::clone(&self.inner.read().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Outbound for SwappableOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Swappable"
    }

    fn supports_udp(&self) -> bool {
        self.current().supports_udp()
    }

    fn udp_multiplexes_targets(&self) -> bool {
        self.current().udp_multiplexes_targets()
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        let ob = self.current();
        Box::pin(async move { ob.dial_tcp(target).await })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        let ob = self.current();
        Box::pin(async move { ob.dial_udp(target).await })
    }
}

fn failover_candidate_timeout(cfg: &EgressConfig, candidate_count: usize) -> Duration {
    let total_ms = cfg
        .connect_timeout_secs
        .map(|s| s.clamp(1, 60) * 1000)
        .unwrap_or(DEFAULT_FAILOVER_TOTAL_TIMEOUT_MS);
    let per_ms =
        (total_ms / (candidate_count.max(1) as u64)).max(MIN_FAILOVER_CANDIDATE_TIMEOUT_MS);
    Duration::from_millis(per_ms)
}

fn resolve_egress_interfaces(cfg: &EgressConfig) -> Vec<String> {
    let mut ifaces = Vec::new();
    let mut seen = HashSet::new();
    for raw in &cfg.bind_interfaces {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            ifaces.push(trimmed.to_string());
        }
    }
    if ifaces.is_empty()
        && let Some(single) = cfg
            .bind_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        ifaces.push(single.to_string());
    }
    ifaces
}

fn parse_egress_host_port(raw: &str, field: &str) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{field} must not be empty");
    }
    let Some((_, port_part)) = trimmed.rsplit_once(':') else {
        bail!("invalid {field} '{raw}': expected 'host:port' or '[ipv6]:port'");
    };
    if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid {field} '{raw}': port must be ASCII digits");
    }
    let parsed =
        TargetAddr::parse_host_port(trimmed).with_context(|| format!("invalid {field} '{raw}'"))?;
    if parsed.port() == 0 {
        bail!("invalid {field} '{raw}': port must be non-zero");
    }
    if (matches!(parsed, TargetAddr::Ip(_)) || trimmed.contains('[') || trimmed.contains(']'))
        && trimmed.parse::<SocketAddr>().is_err()
    {
        bail!("invalid {field} '{raw}': IP address must be valid 'ip:port' or '[ipv6]:port'");
    }
    if let TargetAddr::Domain(ref host, _) = parsed
        && (host.is_empty()
            || host.len() > 255
            || host.contains(':')
            || host.contains('/')
            || host.bytes().any(|b| b <= 0x20 || b == 0x7f))
    {
        bail!("invalid {field} '{raw}': malformed domain host");
    }
    Ok((parsed.host_string(), parsed.port()))
}

fn collect_egress_dns_servers(cfg: &EgressConfig, section: &str) -> Result<Vec<SocketAddr>> {
    let mut servers = Vec::new();
    let mut seen = HashSet::new();
    if let Some(raw) = cfg.dns_server.as_deref() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let sa: SocketAddr = trimmed.parse().with_context(|| {
                format!("invalid {section}.egress.dns_server '{raw}': expected 'ip:port'")
            })?;
            if sa.port() == 0 {
                bail!("invalid {section}.egress.dns_server '{raw}': port must be non-zero");
            }
            if seen.insert(sa) {
                servers.push(sa);
            }
        }
    }
    for raw in &cfg.dns_servers {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("{section}.egress.dns_servers entries must not be empty");
        }
        let sa: SocketAddr = trimmed.parse().with_context(|| {
            format!("invalid {section}.egress.dns_servers entry '{raw}': expected 'ip:port'")
        })?;
        if sa.port() == 0 {
            bail!("invalid {section}.egress.dns_servers entry '{raw}': port must be non-zero");
        }
        if seen.insert(sa) {
            servers.push(sa);
        }
    }
    Ok(servers)
}

fn build_resolve_options(
    cfg: &EgressConfig,
    dns_servers: Vec<SocketAddr>,
    strategy: DomainStrategy,
) -> TargetResolveOptions {
    let dns_forward_port53 = if cfg.dns_forward_port53 {
        dns_servers.first().copied()
    } else {
        None
    };
    let sniff_override = !dns_servers.is_empty()
        || cfg
            .socks_addr
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    TargetResolveOptions {
        dns: DnsResolveConfig {
            servers: dns_servers,
            strategy,
            bypass_local_for_custom: cfg.bypass_local_dns,
        },
        dns_forward_port53,
        sniff_override,
    }
}

fn validate_egress_config(cfg: &EgressConfig, section: &str) -> Result<TargetResolveOptions> {
    if let Some(ref iface) = cfg.bind_interface {
        let trimmed = iface.trim();
        if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            bail!("invalid {section}.egress.bind_interface '{iface}'");
        }
    }
    for iface in &cfg.bind_interfaces {
        let trimmed = iface.trim();
        if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            bail!("invalid {section}.egress.bind_interfaces entry '{iface}'");
        }
    }
    if let Some(ref u) = cfg.socks_username
        && u.len() > 255
    {
        bail!("{section}.egress.socks_username exceeds 255 bytes");
    }
    if let Some(ref p) = cfg.socks_password
        && p.as_str().len() > 255
    {
        bail!("{section}.egress.socks_password exceeds 255 bytes");
    }
    if let Some(raw_socks) = cfg
        .socks_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = parse_egress_host_port(raw_socks, &format!("{section}.egress.socks_addr"))?;
    }
    let dns_servers = collect_egress_dns_servers(cfg, section)?;
    let strategy = match cfg.domain_strategy.as_deref() {
        Some(raw) => DomainStrategy::parse(raw)
            .map_err(|e| anyhow::anyhow!("invalid {section}.egress.domain_strategy: {e}"))?,
        None => DomainStrategy::Default,
    };
    // Verify outbound construction eagerly so invalid SOCKS5 configs fail `servers check` and reload.
    let _ = build_egress_outbound(section, cfg)?;
    Ok(build_resolve_options(cfg, dns_servers, strategy))
}

struct ServerDnsResolver {
    cfg: DnsResolveConfig,
}

impl DomainResolver for ServerDnsResolver {
    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
        _server_tag: Option<&'a str>,
        strategy: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let mut cfg = self.cfg.clone();
            if let Some(s) = strategy
                && let Ok(parsed) = DomainStrategy::parse(s)
                && parsed != DomainStrategy::Default
            {
                cfg.strategy = parsed;
            }
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let addrs = resolve_host_addrs_with_config(host, 0, &cfg, deadline)
                .await
                .map_err(|e| anyhow::anyhow!("DNS resolution failed for '{host}': {e}"))?;
            Ok(addrs.into_iter().map(|sa| sa.ip()).collect())
        })
    }
}

/// Per-packet routing `PacketStream` backing `ServerEgressOutbound::dial_udp`.
///
/// Preserves multi-target UDP multiplexing (required for REALITY `packetEncoding=xudp`)
/// even when `bypass_lan` or `dns_forward_port53` splits destinations between the primary
/// outbound (`SO_MARK` / interface / SOCKS5) and plain unmarked direct egress.
struct ServerEgressPacketStream {
    primary_ob: OutboundRef,
    plain_direct_ob: OutboundRef,
    primary_is_socks: bool,
    dns_cfg: DnsResolveConfig,
    dns_forward_target: Option<SocketAddr>,
    bypass_lan: bool,
    initial_pinned: Option<(TargetAddr, TargetAddr)>,
    primary_pkt: tokio::sync::OnceCell<Arc<dyn PacketStream>>,
    direct_pkt: tokio::sync::OnceCell<Arc<dyn PacketStream>>,
    notify_primary_ready: tokio::sync::Notify,
    notify_direct_ready: tokio::sync::Notify,
    aux_buf: tokio::sync::Mutex<Vec<u8>>,
    dns_tx_map: Mutex<std::collections::VecDeque<(u16, TargetAddr)>>,
    last_dns_target: Mutex<Option<TargetAddr>>,
    dns_cache: Mutex<EgressDnsCache>,
}

type EgressDnsCache = HashMap<(String, u16), (Instant, SocketAddr, bool)>;

const EGRESS_UDP_DNS_CACHE_MAX: usize = 64;
const EGRESS_UDP_DNS_CACHE_TTL: Duration = Duration::from_secs(30);

impl ServerEgressPacketStream {
    async fn get_or_dial_primary(&self, target: &TargetAddr) -> io::Result<Arc<dyn PacketStream>> {
        let mut created = false;
        let pkt = self
            .primary_pkt
            .get_or_try_init(|| {
                created = true;
                async {
                    let ps = self
                        .primary_ob
                        .dial_udp(target)
                        .await
                        .map_err(io::Error::other)?;
                    Ok::<Arc<dyn PacketStream>, io::Error>(Arc::from(ps))
                }
            })
            .await?;
        if created {
            self.notify_primary_ready.notify_waiters();
        }
        Ok(Arc::clone(pkt))
    }

    async fn get_or_dial_direct(&self, target: &TargetAddr) -> io::Result<Arc<dyn PacketStream>> {
        let mut created = false;
        let pkt = self
            .direct_pkt
            .get_or_try_init(|| {
                created = true;
                async {
                    let ps = self
                        .plain_direct_ob
                        .dial_udp(target)
                        .await
                        .map_err(io::Error::other)?;
                    Ok::<Arc<dyn PacketStream>, io::Error>(Arc::from(ps))
                }
            })
            .await?;
        if created {
            self.notify_direct_ready.notify_waiters();
        }
        Ok(Arc::clone(pkt))
    }

    fn record_dns_orig(&self, data: &[u8], orig: &TargetAddr) {
        if data.len() >= 2 {
            let txid = u16::from_be_bytes([data[0], data[1]]);
            let mut map = self.dns_tx_map.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= 32 {
                map.pop_front();
            }
            map.push_back((txid, orig.clone()));
        }
        *self
            .last_dns_target
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(orig.clone());
    }

    fn rewrite_direct_src(&self, data: &[u8], src: TargetAddr) -> TargetAddr {
        let Some(dns_sa) = self.dns_forward_target else {
            return src;
        };
        if src != TargetAddr::Ip(dns_sa) {
            return src;
        }
        if data.len() >= 2 {
            let txid = u16::from_be_bytes([data[0], data[1]]);
            let mut map = self.dns_tx_map.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = map.iter().rposition(|(id, _)| *id == txid)
                && let Some((_, orig)) = map.remove(pos)
            {
                return orig;
            }
        }
        self.last_dns_target
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or(src)
    }

    async fn route_and_send(&self, data: &[u8], target: &TargetAddr) -> io::Result<usize> {
        let effective = match self.initial_pinned {
            Some((ref orig, ref pinned)) if orig == target => pinned.clone(),
            _ => target.clone(),
        };

        if let Some(dns_sa) = self.dns_forward_target {
            if effective == TargetAddr::Ip(dns_sa) {
                let pkt = self.get_or_dial_direct(&effective).await?;
                return pkt.send_to(data, &effective).await;
            }
            if effective.port() == 53 {
                self.record_dns_orig(data, &effective);
                let dns_target = TargetAddr::Ip(dns_sa);
                let pkt = self.get_or_dial_direct(&dns_target).await?;
                return pkt.send_to(data, &dns_target).await;
            }
        }

        match effective {
            TargetAddr::Ip(sa) => {
                if self.bypass_lan && is_private_lan_ip(sa.ip()) {
                    let t = TargetAddr::Ip(sa);
                    let pkt = self.get_or_dial_direct(&t).await?;
                    pkt.send_to(data, &t).await
                } else {
                    let t = TargetAddr::Ip(sa);
                    let pkt = self.get_or_dial_primary(&t).await?;
                    pkt.send_to(data, &t).await
                }
            }
            TargetAddr::Domain(ref host, port) => {
                if self.bypass_lan && (!self.primary_is_socks || is_local_or_keendns_host(host)) {
                    let cache_key = (host.to_ascii_lowercase(), port);
                    let cached = {
                        let mut cache = self.dns_cache.lock().unwrap_or_else(|e| e.into_inner());
                        match cache.get(&cache_key).copied() {
                            Some((ts, sa, all_lan)) if ts.elapsed() < EGRESS_UDP_DNS_CACHE_TTL => {
                                Some((sa, all_lan))
                            }
                            Some(_) => {
                                cache.remove(&cache_key);
                                None
                            }
                            None => None,
                        }
                    };
                    let resolved = if let Some(hit) = cached {
                        Some(hit)
                    } else {
                        let cfg = if self.primary_is_socks {
                            DnsResolveConfig {
                                servers: Vec::new(),
                                strategy: self.dns_cfg.strategy,
                                bypass_local_for_custom: true,
                            }
                        } else {
                            self.dns_cfg.clone()
                        };
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                        if let Ok(addrs) =
                            resolve_host_addrs_with_config(host, port, &cfg, deadline).await
                            && !addrs.is_empty()
                        {
                            let all_lan = addrs.iter().all(|sa| is_private_lan_ip(sa.ip()));
                            let first = addrs[0];
                            let mut cache =
                                self.dns_cache.lock().unwrap_or_else(|e| e.into_inner());
                            if cache.len() >= EGRESS_UDP_DNS_CACHE_MAX
                                && !cache.contains_key(&cache_key)
                            {
                                cache.retain(|_, (ts, _, _)| {
                                    ts.elapsed() < EGRESS_UDP_DNS_CACHE_TTL
                                });
                                if cache.len() >= EGRESS_UDP_DNS_CACHE_MAX {
                                    cache.clear();
                                }
                            }
                            cache.insert(cache_key, (Instant::now(), first, all_lan));
                            Some((first, all_lan))
                        } else {
                            None
                        }
                    };
                    if let Some((first, all_lan)) = resolved {
                        if all_lan {
                            let t = TargetAddr::Ip(first);
                            let pkt = self.get_or_dial_direct(&t).await?;
                            return pkt.send_to(data, &t).await;
                        }
                        if !self.primary_is_socks {
                            let t = TargetAddr::Ip(first);
                            let pkt = self.get_or_dial_primary(&t).await?;
                            return pkt.send_to(data, &t).await;
                        }
                    }
                }
                let pkt = self.get_or_dial_primary(&effective).await?;
                pkt.send_to(data, &effective).await
            }
        }
    }
}

impl PacketStream for ServerEgressPacketStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.route_and_send(data, target).await })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            loop {
                // Enable notify futures BEFORE checking `OnceCell::get()` to prevent lost wakeups.
                let n_primary = self.notify_primary_ready.notified();
                let n_direct = self.notify_direct_ready.notified();
                tokio::pin!(n_primary);
                tokio::pin!(n_direct);
                n_primary.as_mut().enable();
                n_direct.as_mut().enable();

                match (self.primary_pkt.get(), self.direct_pkt.get()) {
                    (Some(p), Some(d)) => {
                        let mut aux_guard = self.aux_buf.lock().await;
                        if aux_guard.len() < buf.len() {
                            aux_guard.resize(buf.len(), 0);
                        }
                        let aux_slice = &mut aux_guard[..buf.len()];
                        tokio::select! {
                            r = p.recv_from(buf) => return r,
                            r = d.recv_from(aux_slice) => {
                                let (n, src) = r?;
                                let copy_n = n.min(buf.len());
                                buf[..copy_n].copy_from_slice(&aux_slice[..copy_n]);
                                let src = self.rewrite_direct_src(&buf[..copy_n], src);
                                return Ok((copy_n, src));
                            }
                        }
                    }
                    (Some(p), None) => {
                        tokio::select! {
                            r = p.recv_from(buf) => return r,
                            _ = n_direct => continue,
                        }
                    }
                    (None, Some(d)) => {
                        tokio::select! {
                            r = d.recv_from(buf) => {
                                let (n, src) = r?;
                                let src = self.rewrite_direct_src(&buf[..n], src);
                                return Ok((n, src));
                            }
                            _ = n_primary => continue,
                        }
                    }
                    (None, None) => {
                        tokio::select! {
                            _ = n_primary => continue,
                            _ = n_direct => continue,
                        }
                    }
                }
            }
        })
    }
}

fn extract_to_destination(line: &str) -> Option<String> {
    let idx = line.find("--to-destination")?;
    let rest = line[idx + "--to-destination".len()..].trim_start_matches([' ', '\t']);
    let tok = rest.split([' ', '\t', '\r', '\n']).next()?;
    if tok.is_empty()
        || tok.len() >= 48
        || !tok
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b':' | b'-'))
    {
        return None;
    }
    Some(tok.to_string())
}

fn parse_firc_dnat_target(rules: &str, fake_ip: Ipv4Addr) -> Option<String> {
    let needle = format!("-A FIRC_DNAT -d {fake_ip}/32 ");
    for line in rules.lines() {
        if line.starts_with(&needle)
            && line.contains("-p tcp")
            && let Some(target) = extract_to_destination(line)
        {
            return Some(target);
        }
    }
    None
}

fn parse_fext_dnat_state(
    rules: &str,
    fake_ip: Ipv4Addr,
    real_target: &str,
) -> (bool, Vec<(bool, String)>) {
    let needle = format!("-A FEXT_DNAT -d {fake_ip}/32 ");
    let mut already_present = false;
    let mut stale = Vec::new();
    for line in rules.lines() {
        if !line.starts_with(&needle) || !line.contains("-p tcp") {
            continue;
        }
        let Some(t) = extract_to_destination(line) else {
            continue;
        };
        let has_mark = line.contains("0x40000000");
        if has_mark && t == real_target && !already_present {
            already_present = true;
        } else if stale.len() < 16 {
            stale.push((has_mark, t));
        }
    }
    (already_present, stale)
}

const DNAT_CACHE_TTL: Duration = Duration::from_secs(25);
const DNAT_CACHE_MAX: usize = 256;
#[cfg(target_os = "linux")]
const DNAT_CMD_TIMEOUT: Duration = Duration::from_millis(1500);
#[cfg(target_os = "linux")]
const DNAT_MAX_CAPTURE: usize = 65_536;

struct DnatEntry {
    generation: u64,
    synced_at: Option<Instant>,
}

struct DnatCacheState {
    entries: HashMap<Ipv4Addr, DnatEntry>,
    evict_epoch: u64,
}

struct FircFakeIpDnatSync {
    cache: Mutex<DnatCacheState>,
    #[cfg(target_os = "linux")]
    sync_mu: tokio::sync::Mutex<()>,
}

impl FircFakeIpDnatSync {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cache: Mutex::new(DnatCacheState {
                entries: HashMap::new(),
                evict_epoch: 0,
            }),
            #[cfg(target_os = "linux")]
            sync_mu: tokio::sync::Mutex::new(()),
        })
    }

    fn invalidate(&self, fake_ip: Ipv4Addr) {
        let mut st = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = st.entries.get_mut(&fake_ip) {
            entry.generation = entry.generation.wrapping_add(1);
            entry.synced_at = None;
            return;
        }
        if st.entries.len() >= DNAT_CACHE_MAX {
            let before = st.entries.len();
            st.entries
                .retain(|_, e| e.synced_at.is_some_and(|t| t.elapsed() < DNAT_CACHE_TTL));
            if st.entries.len() >= DNAT_CACHE_MAX {
                st.entries.clear();
            }
            if st.entries.len() < before {
                st.evict_epoch = st.evict_epoch.wrapping_add(1);
            }
        }
        st.entries.insert(
            fake_ip,
            DnatEntry {
                generation: 1,
                synced_at: None,
            },
        );
    }

    fn is_fresh(&self, fake_ip: Ipv4Addr) -> bool {
        let st = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        st.entries
            .get(&fake_ip)
            .and_then(|e| e.synced_at)
            .is_some_and(|t| t.elapsed() < DNAT_CACHE_TTL)
    }

    #[cfg(target_os = "linux")]
    async fn sync(&self, fake_ip: Ipv4Addr) -> bool {
        if !is_firc_fake_ip(fake_ip) {
            return false;
        }
        if self.is_fresh(fake_ip) {
            return true;
        }
        let _guard = self.sync_mu.lock().await;
        if self.is_fresh(fake_ip) {
            return true;
        }
        let (gen_before, evict_before) = {
            let st = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            (
                st.entries.get(&fake_ip).map_or(0, |e| e.generation),
                st.evict_epoch,
            )
        };
        let ok = tokio::task::spawn_blocking(move || run_sync_fext_dnat_blocking(fake_ip))
            .await
            .unwrap_or(false);
        let mut st = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let cur_gen = st.entries.get(&fake_ip).map_or(0, |e| e.generation);
        if ok && cur_gen == gen_before && st.evict_epoch == evict_before {
            if st.entries.len() >= DNAT_CACHE_MAX && !st.entries.contains_key(&fake_ip) {
                let before = st.entries.len();
                st.entries
                    .retain(|_, e| e.synced_at.is_some_and(|t| t.elapsed() < DNAT_CACHE_TTL));
                if st.entries.len() >= DNAT_CACHE_MAX {
                    st.entries.clear();
                }
                if st.entries.len() < before {
                    st.evict_epoch = st.evict_epoch.wrapping_add(1);
                }
            }
            st.entries.insert(
                fake_ip,
                DnatEntry {
                    generation: cur_gen,
                    synced_at: Some(Instant::now()),
                },
            );
        } else if !ok && let Some(entry) = st.entries.get_mut(&fake_ip) {
            entry.synced_at = None;
        }
        ok
    }

    #[cfg(not(target_os = "linux"))]
    async fn sync(&self, fake_ip: Ipv4Addr) -> bool {
        let evict = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict_epoch;
        let _ = (fake_ip, evict, self.is_fresh(fake_ip));
        false
    }
}

#[cfg(target_os = "linux")]
fn run_iptables_capture(
    bin: &str,
    args: &[&str],
    want_stdout: bool,
    line_filter: Option<&str>,
) -> Option<String> {
    use std::io::BufRead;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(if want_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd.spawn().ok()?;

    // Stream-read stdout to EOF on a background thread so large chains (>64 KiB) never trigger
    // SIGPIPE in `iptables` and matching lines at the tail of FIRC_DNAT are never truncated.
    let filter_owned = line_filter.map(str::to_string);
    let stdout_handle = if want_stdout {
        child.stdout.take().map(|out| {
            std::thread::spawn(move || {
                let mut reader = std::io::BufReader::new(out);
                let mut kept = String::new();
                let mut line_buf = Vec::with_capacity(256);
                loop {
                    line_buf.clear();
                    match reader.read_until(b'\n', &mut line_buf) {
                        Ok(0) => break,
                        Ok(_) => {
                            if kept.len() >= DNAT_MAX_CAPTURE {
                                // Continue draining to EOF so the child never receives SIGPIPE.
                                continue;
                            }
                            let line = String::from_utf8_lossy(&line_buf);
                            let keep = match filter_owned.as_deref() {
                                Some(needle) => line.contains(needle),
                                None => true,
                            };
                            if keep {
                                let rem = DNAT_MAX_CAPTURE - kept.len();
                                if line.len() <= rem {
                                    kept.push_str(&line);
                                } else {
                                    let mut end = rem;
                                    while end > 0 && !line.is_char_boundary(end) {
                                        end -= 1;
                                    }
                                    kept.push_str(&line[..end]);
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                kept
            })
        })
    } else {
        None
    };

    let deadline = Instant::now() + DNAT_CMD_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let output = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if status.success() { Some(output) } else { None }
}

#[cfg(target_os = "linux")]
fn run_sync_fext_dnat_blocking(fake_ip: Ipv4Addr) -> bool {
    let bin = std::env::var("XHTTPD_IPTABLES_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "iptables".to_string());
    let fake_cidr = format!("{fake_ip}/32");

    let Some(firc_rules) = run_iptables_capture(
        &bin,
        &["-w", "-t", "nat", "-S", "FIRC_DNAT"],
        true,
        Some(&fake_cidr),
    ) else {
        return false;
    };
    let Some(real_target) = parse_firc_dnat_target(&firc_rules, fake_ip) else {
        return false;
    };

    let fext_rules = match run_iptables_capture(
        &bin,
        &["-w", "-t", "nat", "-S", "FEXT_DNAT"],
        true,
        Some(&fake_cidr),
    ) {
        Some(rules) => rules,
        None => {
            let _ =
                run_iptables_capture(&bin, &["-w", "-t", "nat", "-N", "FEXT_DNAT"], false, None);
            match run_iptables_capture(
                &bin,
                &["-w", "-t", "nat", "-S", "FEXT_DNAT"],
                true,
                Some(&fake_cidr),
            ) {
                Some(rules) => rules,
                None => return false,
            }
        }
    };

    let (already_present, stale_targets) =
        parse_fext_dnat_state(&fext_rules, fake_ip, &real_target);

    if !already_present
        && run_iptables_capture(
            &bin,
            &[
                "-w",
                "-t",
                "nat",
                "-I",
                "FEXT_DNAT",
                "1",
                "-d",
                &fake_cidr,
                "-p",
                "tcp",
                "-m",
                "mark",
                "--mark",
                "0x40000000/0x40000000",
                "-j",
                "DNAT",
                "--to-destination",
                &real_target,
            ],
            false,
            None,
        )
        .is_none()
    {
        return false;
    }

    for (stale_has_mark, stale_target) in stale_targets {
        let deleted = if stale_has_mark {
            run_iptables_capture(
                &bin,
                &[
                    "-w",
                    "-t",
                    "nat",
                    "-D",
                    "FEXT_DNAT",
                    "-d",
                    &fake_cidr,
                    "-p",
                    "tcp",
                    "-m",
                    "mark",
                    "--mark",
                    "0x40000000/0x40000000",
                    "-j",
                    "DNAT",
                    "--to-destination",
                    &stale_target,
                ],
                false,
                None,
            )
            .is_some()
        } else {
            run_iptables_capture(
                &bin,
                &[
                    "-w",
                    "-t",
                    "nat",
                    "-D",
                    "FEXT_DNAT",
                    "-d",
                    &fake_cidr,
                    "-p",
                    "tcp",
                    "-j",
                    "DNAT",
                    "--to-destination",
                    &stale_target,
                ],
                false,
                None,
            )
            .is_some()
        };
        if !deleted {
            return false;
        }
    }

    true
}

/// Server egress outbound combining:
/// - primary transport (`DirectOutbound`, `FailoverOutbound`, or `SocksOutbound` with TCP+UDP),
/// - direct un-marked/un-proxied bypass for local port-53 DNS forwarding and private LAN IPs (`bypass_lan`),
/// - custom DNS resolution with `DomainStrategy`,
/// - Linux FIRC `FEXT_DNAT` FakeIP synchronization with single retry.
struct ServerEgressOutbound {
    tag: String,
    primary: OutboundRef,
    primary_is_socks: bool,
    plain_direct: OutboundRef,
    dns_cfg: DnsResolveConfig,
    dns_forward_target: Option<SocketAddr>,
    bypass_lan: bool,
    sync_firc_fakeip_dnat: bool,
    dnat_sync: Arc<FircFakeIpDnatSync>,
}

impl ServerEgressOutbound {
    async fn dial_tcp_ip(&self, sa: SocketAddr) -> Result<ProxyStream> {
        let target = TargetAddr::Ip(sa);
        if Some(sa) == self.dns_forward_target {
            return self.plain_direct.dial_tcp(&target).await;
        }
        if self.bypass_lan && is_private_lan_ip(sa.ip()) {
            return self.plain_direct.dial_tcp(&target).await;
        }
        if self.sync_firc_fakeip_dnat
            && !self.primary_is_socks
            && let IpAddr::V4(v4) = sa.ip()
            && is_firc_fake_ip(v4)
        {
            let _ = self.dnat_sync.sync(v4).await;
            match self.primary.dial_tcp(&target).await {
                Ok(s) => return Ok(s),
                Err(_) => {
                    self.dnat_sync.invalidate(v4);
                    let _ = self.dnat_sync.sync(v4).await;
                    return self.primary.dial_tcp(&target).await;
                }
            }
        }
        self.primary.dial_tcp(&target).await
    }

    fn wrap_udp_stream(
        &self,
        stream: Box<dyn PacketStream>,
        via_direct: bool,
        initial_pinned: Option<(TargetAddr, TargetAddr)>,
    ) -> Box<dyn PacketStream> {
        let primary_pkt = tokio::sync::OnceCell::new();
        let direct_pkt = tokio::sync::OnceCell::new();
        if via_direct {
            let _ = direct_pkt.set(Arc::from(stream));
        } else {
            let _ = primary_pkt.set(Arc::from(stream));
        }
        Box::new(ServerEgressPacketStream {
            primary_ob: Arc::clone(&self.primary),
            plain_direct_ob: Arc::clone(&self.plain_direct),
            primary_is_socks: self.primary_is_socks,
            dns_cfg: self.dns_cfg.clone(),
            dns_forward_target: self.dns_forward_target,
            bypass_lan: self.bypass_lan,
            initial_pinned,
            primary_pkt,
            direct_pkt,
            notify_primary_ready: tokio::sync::Notify::new(),
            notify_direct_ready: tokio::sync::Notify::new(),
            aux_buf: tokio::sync::Mutex::new(Vec::new()),
            dns_tx_map: Mutex::new(std::collections::VecDeque::new()),
            last_dns_target: Mutex::new(None),
            dns_cache: Mutex::new(HashMap::new()),
        }) as Box<dyn PacketStream>
    }

    async fn dial_udp_ip(
        &self,
        sa: SocketAddr,
        initial_pinned: Option<(TargetAddr, TargetAddr)>,
    ) -> Result<Box<dyn PacketStream>> {
        let target = TargetAddr::Ip(sa);
        let use_direct =
            Some(sa) == self.dns_forward_target || (self.bypass_lan && is_private_lan_ip(sa.ip()));
        let ps = if use_direct {
            self.plain_direct.dial_udp(&target).await?
        } else {
            self.primary.dial_udp(&target).await?
        };
        if self.bypass_lan || self.dns_forward_target.is_some() || initial_pinned.is_some() {
            Ok(self.wrap_udp_stream(ps, use_direct, initial_pinned))
        } else {
            Ok(ps)
        }
    }
}

impl Outbound for ServerEgressOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        if self.primary_is_socks {
            "ServerSocksEgress"
        } else {
            "ServerDirectEgress"
        }
    }

    fn supports_udp(&self) -> bool {
        self.primary.supports_udp()
    }

    fn udp_multiplexes_targets(&self) -> bool {
        self.primary.udp_multiplexes_targets()
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            match target {
                TargetAddr::Ip(sa) => self.dial_tcp_ip(*sa).await,
                TargetAddr::Domain(host, port) => {
                    if self.primary_is_socks {
                        if self.bypass_lan && is_local_or_keendns_host(host) {
                            let local_dns = DnsResolveConfig {
                                servers: Vec::new(),
                                strategy: self.dns_cfg.strategy,
                                bypass_local_for_custom: true,
                            };
                            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                            if let Ok(addrs) =
                                resolve_host_addrs_with_config(host, *port, &local_dns, deadline)
                                    .await
                                && !addrs.is_empty()
                                && addrs.iter().all(|sa| is_private_lan_ip(sa.ip()))
                            {
                                let mut last_err = None;
                                for sa in addrs {
                                    match self.plain_direct.dial_tcp(&TargetAddr::Ip(sa)).await {
                                        Ok(s) => return Ok(s),
                                        Err(e) => last_err = Some(e),
                                    }
                                }
                                return Err(last_err.unwrap_or_else(|| {
                                    anyhow::anyhow!("LAN direct TCP dial failed for {target}")
                                }));
                            }
                        }
                        return self.primary.dial_tcp(target).await;
                    }

                    if self.bypass_lan || self.sync_firc_fakeip_dnat {
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                        let addrs =
                            resolve_host_addrs_with_config(host, *port, &self.dns_cfg, deadline)
                                .await
                                .map_err(|e| {
                                    anyhow::anyhow!("DNS resolution failed for {target}: {e}")
                                })?;
                        let mut last_err = None;
                        for sa in addrs {
                            match self.dial_tcp_ip(sa).await {
                                Ok(s) => return Ok(s),
                                Err(e) => last_err = Some(e),
                            }
                        }
                        return Err(last_err.unwrap_or_else(|| {
                            anyhow::anyhow!("TCP dial failed for all resolved IPs of {target}")
                        }));
                    }

                    self.primary.dial_tcp(target).await
                }
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            match target {
                TargetAddr::Ip(sa) => self.dial_udp_ip(*sa, None).await,
                TargetAddr::Domain(host, port) => {
                    if self.primary_is_socks {
                        if self.bypass_lan && is_local_or_keendns_host(host) {
                            let local_dns = DnsResolveConfig {
                                servers: Vec::new(),
                                strategy: self.dns_cfg.strategy,
                                bypass_local_for_custom: true,
                            };
                            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                            if let Ok(addrs) =
                                resolve_host_addrs_with_config(host, *port, &local_dns, deadline)
                                    .await
                                && !addrs.is_empty()
                                && addrs.iter().all(|sa| is_private_lan_ip(sa.ip()))
                            {
                                let mut last_err = None;
                                for sa in addrs {
                                    let resolved = TargetAddr::Ip(sa);
                                    match self.plain_direct.dial_udp(&resolved).await {
                                        Ok(ps) => {
                                            return Ok(self.wrap_udp_stream(
                                                ps,
                                                true,
                                                Some((target.clone(), resolved)),
                                            ));
                                        }
                                        Err(e) => last_err = Some(e),
                                    }
                                }
                                return Err(last_err.unwrap_or_else(|| {
                                    anyhow::anyhow!("LAN direct UDP dial failed for {target}")
                                }));
                            }
                        }
                        let ps = self.primary.dial_udp(target).await?;
                        if self.bypass_lan || self.dns_forward_target.is_some() {
                            return Ok(self.wrap_udp_stream(ps, false, None));
                        }
                        return Ok(ps);
                    }

                    if self.bypass_lan || self.sync_firc_fakeip_dnat {
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                        let addrs =
                            resolve_host_addrs_with_config(host, *port, &self.dns_cfg, deadline)
                                .await
                                .map_err(|e| {
                                    anyhow::anyhow!("DNS resolution failed for {target}: {e}")
                                })?;
                        let mut last_err = None;
                        for sa in addrs {
                            let resolved = TargetAddr::Ip(sa);
                            match self.dial_udp_ip(sa, Some((target.clone(), resolved))).await {
                                Ok(ps) => return Ok(ps),
                                Err(e) => last_err = Some(e),
                            }
                        }
                        return Err(last_err.unwrap_or_else(|| {
                            anyhow::anyhow!("UDP dial failed for all resolved IPs of {target}")
                        }));
                    }

                    let ps = self.primary.dial_udp(target).await?;
                    if self.bypass_lan || self.dns_forward_target.is_some() {
                        Ok(self.wrap_udp_stream(ps, false, None))
                    } else {
                        Ok(ps)
                    }
                }
            }
        })
    }
}

fn build_egress_outbound(tag_prefix: &str, cfg: &EgressConfig) -> Result<OutboundRef> {
    let connect_timeout = Duration::from_secs(
        cfg.connect_timeout_secs
            .unwrap_or(DEFAULT_EGRESS_CONNECT_TIMEOUT_SECS)
            .clamp(1, 60),
    );
    let dns_servers = collect_egress_dns_servers(cfg, tag_prefix)?;
    let strategy = match cfg.domain_strategy.as_deref() {
        Some(raw) => DomainStrategy::parse(raw)
            .map_err(|e| anyhow::anyhow!("invalid {tag_prefix} domain_strategy: {e}"))?,
        None => DomainStrategy::Default,
    };
    let dns_cfg = DnsResolveConfig {
        servers: dns_servers.clone(),
        strategy,
        bypass_local_for_custom: cfg.bypass_local_dns,
    };
    let dns_forward_target = if cfg.dns_forward_port53 {
        dns_servers.first().copied()
    } else {
        None
    };

    let resolver_slot: Option<DomainResolverSlot> =
        if !dns_cfg.servers.is_empty() || dns_cfg.strategy != DomainStrategy::Default {
            let resolver: Arc<dyn DomainResolver> = Arc::new(ServerDnsResolver {
                cfg: dns_cfg.clone(),
            });
            Some(Arc::new(RwLock::new(Some(resolver))))
        } else {
            None
        };

    let ifaces = resolve_egress_interfaces(cfg);
    let primary_is_socks: bool;
    let primary: OutboundRef = if let Some(raw_socks) = cfg
        .socks_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        primary_is_socks = true;
        let (host, port) = parse_egress_host_port(raw_socks, &format!("{tag_prefix}.socks_addr"))?;
        let mut ob_cfg = OutboundConfig {
            outbound_type: "socks".to_string(),
            tag: format!("{tag_prefix}-socks"),
            server: Some(host),
            server_port: Some(port),
            username: cfg.socks_username.clone().filter(|s| !s.is_empty()),
            password: cfg
                .socks_password
                .as_ref()
                .map(|s| s.as_str().to_string())
                .filter(|s| !s.is_empty()),
            ..Default::default()
        };
        ob_cfg.version = Some("5".to_string());
        let opts = DialOptions {
            routing_mark: cfg.routing_mark,
            bind_interface: ifaces.first().cloned(),
            connect_timeout,
            domain_resolver: resolver_slot.clone(),
            ..Default::default()
        };
        Arc::new(SocksOutbound::from_config(&ob_cfg, opts)?)
    } else {
        primary_is_socks = false;
        if ifaces.is_empty() {
            let opts = DialOptions {
                routing_mark: cfg.routing_mark,
                bind_interface: None,
                connect_timeout,
                domain_resolver: resolver_slot.clone(),
                ..Default::default()
            };
            Arc::new(DirectOutbound::new(format!("{tag_prefix}-direct"), opts))
        } else if ifaces.len() == 1 {
            let opts = DialOptions {
                routing_mark: cfg.routing_mark,
                bind_interface: Some(ifaces[0].clone()),
                connect_timeout,
                domain_resolver: resolver_slot.clone(),
                ..Default::default()
            };
            Arc::new(DirectOutbound::new(
                format!("{tag_prefix}-{}", ifaces[0]),
                opts,
            ))
        } else {
            let per_candidate = failover_candidate_timeout(cfg, ifaces.len());
            let candidates: Vec<OutboundRef> = ifaces
                .into_iter()
                .map(|iface| {
                    let opts = DialOptions {
                        routing_mark: cfg.routing_mark,
                        bind_interface: Some(iface.clone()),
                        connect_timeout: per_candidate,
                        domain_resolver: resolver_slot.clone(),
                        ..Default::default()
                    };
                    Arc::new(DirectOutbound::new(format!("{tag_prefix}-{iface}"), opts))
                        as OutboundRef
                })
                .collect();
            Arc::new(FailoverOutbound {
                tag: format!("{tag_prefix}-failover"),
                per_candidate_timeout: per_candidate,
                candidates,
            })
        }
    };

    if !cfg.bypass_lan && !cfg.sync_firc_fakeip_dnat && dns_forward_target.is_none() {
        return Ok(primary);
    }

    let plain_direct: OutboundRef = Arc::new(DirectOutbound::new(
        format!("{tag_prefix}-plain-direct"),
        DialOptions {
            routing_mark: None,
            bind_interface: None,
            connect_timeout,
            domain_resolver: if cfg.bypass_local_dns {
                None
            } else {
                resolver_slot
            },
            ..Default::default()
        },
    ));

    Ok(Arc::new(ServerEgressOutbound {
        tag: format!("{tag_prefix}-egress"),
        primary,
        primary_is_socks,
        plain_direct,
        dns_cfg,
        dns_forward_target,
        bypass_lan: cfg.bypass_lan,
        sync_firc_fakeip_dnat: cfg.sync_firc_fakeip_dnat,
        dnat_sync: FircFakeIpDnatSync::new(),
    }))
}

fn merge_max_ips(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

fn merge_vless_fp_guard_specs_from(
    vless_clients: &[VlessClientSpec],
    fp_specs: Vec<ClientSpec>,
) -> Vec<ClientSpec> {
    let mut by_id: HashMap<String, u32> =
        HashMap::with_capacity(vless_clients.len() + fp_specs.len());
    for c in vless_clients {
        let id = c.canonical_id();
        by_id
            .entry(id)
            .and_modify(|cur| *cur = merge_max_ips(*cur, c.max_ips))
            .or_insert(c.max_ips);
    }
    for spec in fp_specs {
        by_id
            .entry(spec.id)
            .and_modify(|cur| *cur = merge_max_ips(*cur, spec.max_ips))
            .or_insert(spec.max_ips);
    }
    by_id
        .into_iter()
        .map(|(id, max_ips)| ClientSpec { id, max_ips })
        .collect()
}

fn merge_vless_fp_guard_specs(
    vless_clients: &[VlessClientSpec],
    fp_cfg: &FpServerConfig,
) -> Result<Vec<ClientSpec>> {
    let fp_specs = FpServer::build_guard_specs(fp_cfg)?;
    Ok(merge_vless_fp_guard_specs_from(vless_clients, fp_specs))
}

fn collect_standalone_tg_web_specs(tg_webs: &[ParsedTgWeb]) -> Vec<ClientSpec> {
    let mut by_id: HashMap<String, u32> = HashMap::new();
    for tw in tg_webs {
        for p in &tw.profiles {
            if let Some(ref uid) = p.user_id {
                by_id
                    .entry(uid.clone())
                    .and_modify(|cur| *cur = merge_max_ips(*cur, p.max_ips))
                    .or_insert(p.max_ips);
            }
        }
    }
    by_id
        .into_iter()
        .map(|(id, max_ips)| ClientSpec { id, max_ips })
        .collect()
}

/// Merge active `telegram` user guard specs with `tg_web` / `tg_web_extra` profile specs:
/// - External-TCP `tg_web` profiles (`backend_addr.is_some()`) are registered even if their
///   `user_id` is not present in `telegram.users` (so they never silently 404 with `UnknownClient`).
/// - For any overlapping `user_id`, the strictest positive `max_ips` wins via `merge_max_ips`.
/// - In-process `tg_web` profiles (`backend_addr.is_none()`) whose `user_id` is disabled/absent
///   in `telegram.users` are NOT added (staying fail-closed).
fn merge_telegram_tg_web_guard_specs(
    tg_users: &[TelegramUserSpec],
    tg_webs: &[ParsedTgWeb],
) -> Vec<ClientSpec> {
    let mut by_id: HashMap<String, u32> = HashMap::with_capacity(tg_users.len());
    for spec in TelegramProxyServer::active_guard_specs(tg_users) {
        by_id
            .entry(spec.id)
            .and_modify(|cur| *cur = merge_max_ips(*cur, spec.max_ips))
            .or_insert(spec.max_ips);
    }
    let active_tg_ids: HashSet<String> = by_id.keys().cloned().collect();
    for tw in tg_webs {
        for p in &tw.profiles {
            let Some(ref uid) = p.user_id else {
                continue;
            };
            if p.backend_addr.is_none() && !active_tg_ids.contains(uid) {
                continue;
            }
            by_id
                .entry(uid.clone())
                .and_modify(|cur| *cur = merge_max_ips(*cur, p.max_ips))
                .or_insert(p.max_ips);
        }
    }
    by_id
        .into_iter()
        .map(|(id, max_ips)| ClientSpec { id, max_ips })
        .collect()
}

fn collect_tg_web_blocked_ids(tg_webs: &[ParsedTgWeb]) -> HashSet<String> {
    let mut out = HashSet::new();
    for tw in tg_webs {
        out.extend(tw.blocked_ids.iter().cloned());
    }
    out
}

/// Stream wrapper that replays a sniffed HTTP head prefix before reading from `inner`,
/// freeing the prefix allocation immediately once drained.
struct RewindStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> RewindStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    fn into_parts(self) -> (Vec<u8>, S) {
        let rem = if self.pos < self.prefix.len() {
            self.prefix[self.pos..].to_vec()
        } else {
            Vec::new()
        };
        (rem, self.inner)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RewindStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RewindStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

fn find_http_head_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + 1 < buf.len() {
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some(i + 4);
        }
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some(i + 2);
        }
        i += 1;
    }
    None
}

/// Inspect a raw HTTP/1.1 header block to decide whether the request targets FiniteProto (`FP01`).
/// Matches `c-core/xhttpd` dispatch: any `X-FP-Version` or `X-FP-Auth` header routes to `FpServer`.
fn is_finiteproto_http_head(head: &[u8]) -> bool {
    let Some(first_nl) = head.iter().position(|&b| b == b'\n') else {
        return false;
    };
    let mut rest = &head[first_nl + 1..];
    while !rest.is_empty() {
        let (line, tail) = match rest.iter().position(|&b| b == b'\n') {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[][..]),
        };
        rest = tail;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            if name.eq_ignore_ascii_case(b"x-fp-version") || name.eq_ignore_ascii_case(b"x-fp-auth")
            {
                return true;
            }
        }
    }
    false
}

/// Serve both `VlessXhttpServer` and `FpServer` on a single shared HTTP/1.1 TCP listener,
/// sniffing each connection's HTTP request headers (`X-FP-Version` / `X-FP-Auth`) and
/// rewinding the exact bytes into the chosen handler with zero data loss.
async fn serve_shared_vless_fp_listener(
    listener: TcpListener,
    vless_srv: Arc<VlessXhttpServer>,
    fp_srv: Arc<FpServer>,
    shutdown: CancellationToken,
) -> Result<()> {
    let conn_sem = Arc::new(Semaphore::new(SHARED_HTTP_MAX_CONNS));
    let head_peek_sem = Arc::new(Semaphore::new(SHARED_HTTP_MAX_HEAD_PEEK));

    let vless_prune = Arc::clone(&vless_srv);
    let fp_reap = Arc::clone(&fp_srv);
    let reaper_sd = shutdown.clone();
    let reaper = tokio::spawn(async move {
        let mut fp_tick = tokio::time::interval(Duration::from_secs(2));
        fp_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut vl_tick = tokio::time::interval(Duration::from_secs(5));
        vl_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = reaper_sd.cancelled() => break,
                _ = fp_tick.tick() => fp_reap.reap_stale_sessions(),
                _ = vl_tick.tick() => vless_prune.prune_expired_sessions(),
            }
        }
    });

    loop {
        let accepted = tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            res = listener.accept() => res,
        };
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(_) => {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(SHARED_HTTP_ACCEPT_BACKOFF) => continue,
                }
            }
        };
        let _ = stream.set_nodelay(true);
        let Ok(conn_permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let vl = Arc::clone(&vless_srv);
        let fp = Arc::clone(&fp_srv);
        let peek_sem = Arc::clone(&head_peek_sem);
        let conn_sd = shutdown.clone();
        tokio::spawn(async move {
            let _conn_permit = conn_permit;
            dispatch_shared_vless_fp_conn(stream, peer, vl, fp, peek_sem, conn_sd).await;
        });
    }

    reaper.abort();
    fp_srv.close_all_sessions();
    Ok(())
}

/// Finish accumulating a partial HTTP/1.1 head under bounded pre-auth concurrency
/// (`head_peek_sem`) and `SHARED_HTTP_HEAD_TIMEOUT` (never across keep-alive idle waits),
/// scanning incrementally in strictly `O(N)` time.
async fn read_remaining_shared_http_head(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
    head_peek_sem: &Arc<Semaphore>,
    shutdown: &CancellationToken,
) -> Option<usize> {
    let Ok(peek_permit) = Arc::clone(head_peek_sem).try_acquire_owned() else {
        return None;
    };

    let mut scan_from = 0usize;
    let res = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return None,
        r = timeout(SHARED_HTTP_HEAD_TIMEOUT, async {
            let mut chunk = vec![0u8; 4096];
            loop {
                let search_len = pending.len().min(SHARED_HTTP_HEAD_MAX_BYTES);
                if let Some(rel_end) = find_http_head_end(&pending[scan_from..search_len]) {
                    return Ok::<Option<usize>, io::Error>(Some(scan_from + rel_end));
                }
                if pending.len() >= SHARED_HTTP_HEAD_MAX_BYTES {
                    return Ok(None);
                }
                scan_from = search_len.saturating_sub(3);
                let max_read = chunk.len().min(SHARED_HTTP_HEAD_MAX_BYTES - pending.len());
                let n = stream.read(&mut chunk[..max_read]).await?;
                if n == 0 {
                    return Ok(Some(pending.len()));
                }
                pending.extend_from_slice(&chunk[..n]);
            }
        }) => r,
    };

    match res {
        Ok(Ok(Some(end))) => Some(end),
        Ok(Ok(None)) => {
            // Release pre-auth peek permit and large buffer BEFORE writing 431 response.
            pending.clear();
            pending.shrink_to(0);
            drop(peek_permit);
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {}
                _ = timeout(
                    Duration::from_secs(2),
                    async {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.shutdown().await;
                    },
                ) => {}
            }
            None
        }
        Ok(Err(_)) | Err(_) => None,
    }
}

async fn dispatch_shared_vless_fp_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    vless_srv: Arc<VlessXhttpServer>,
    fp_srv: Arc<FpServer>,
    head_peek_sem: Arc<Semaphore>,
    shutdown: CancellationToken,
) {
    let mut pending: Vec<u8> = Vec::new();
    let mut first_req = true;

    loop {
        let idle_timeout = if first_req {
            SHARED_HTTP_HEAD_TIMEOUT
        } else {
            FP_KEEPALIVE_IDLE_TIMEOUT
        };
        first_req = false;

        // Fast path 1: pipelined bytes already in `pending` hold a complete HTTP head.
        let initial_search_len = pending.len().min(SHARED_HTTP_HEAD_MAX_BYTES);
        let head_end = if let Some(end) = find_http_head_end(&pending[..initial_search_len]) {
            end
        } else {
            // Fast path 2: wait for first byte while idle WITHOUT holding `head_peek_sem`
            // or keeping a 4 KiB buffer alive across keep-alive requests, so idle pooled
            // connections can never starve pre-auth header peeking.
            let mut fast_end = None;
            if pending.is_empty() {
                let idle_deadline = tokio::time::Instant::now() + idle_timeout;
                loop {
                    let ready = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return,
                        res = tokio::time::timeout_at(idle_deadline, stream.readable()) => res,
                    };
                    if !matches!(ready, Ok(Ok(()))) {
                        return;
                    }
                    // Declared strictly after `.await` so the 4 KiB buffer is never captured
                    // in the async generator state across idle keep-alive suspensions.
                    let mut first_buf = [0u8; 4096];
                    match stream.try_read(&mut first_buf) {
                        Ok(0) => return,
                        Ok(n) => {
                            pending.extend_from_slice(&first_buf[..n]);
                            let search_len = pending.len().min(SHARED_HTTP_HEAD_MAX_BYTES);
                            fast_end = find_http_head_end(&pending[..search_len]);
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(_) => return,
                    }
                }
            }

            if let Some(end) = fast_end {
                end
            } else {
                match read_remaining_shared_http_head(
                    &mut stream,
                    &mut pending,
                    &head_peek_sem,
                    &shutdown,
                )
                .await
                {
                    Some(end) => end,
                    None => return,
                }
            }
        };

        if pending.is_empty() {
            return;
        }

        let is_fp = is_finiteproto_http_head(&pending[..head_end.min(pending.len())]);
        let rewind = RewindStream::new(pending, stream);
        if !is_fp {
            let _ = Box::pin(vless_srv.handle_http_conn(rewind, peer.ip(), shutdown)).await;
            return;
        }

        // Dispatch exactly ONE FiniteProto HTTP/1.1 request, preserving any keep-alive
        // socket and pipelined bytes so subsequent requests (including pooled VLESS XHTTP
        // requests from reverse proxies like Caddy/nginx/cloudflared) re-enter sniffing.
        let mut reader = BufReader::with_capacity(8192, rewind);
        let keep_alive = Box::pin(fp_srv.handle_one_http_request(
            &mut reader,
            peer,
            SHARED_HTTP_HEAD_TIMEOUT,
            &shutdown,
        ))
        .await;
        if !keep_alive {
            return;
        }
        let buffered = reader.buffer().to_vec();
        let (rem_prefix, inner_stream) = reader.into_inner().into_parts();
        pending = if rem_prefix.is_empty() {
            buffered
        } else {
            let mut combined = Vec::with_capacity(buffered.len() + rem_prefix.len());
            combined.extend_from_slice(&buffered);
            combined.extend_from_slice(&rem_prefix);
            combined
        };
        stream = inner_stream;
    }
}

struct ReloadState {
    config_path: PathBuf,
    env_token: Option<Zeroizing<String>>,
    bindings: StaticBindings,
    ctrl_token: Option<Arc<RwLock<String>>>,
    tg: Option<(
        Arc<TelegramProxyServer>,
        Arc<ServerClientGuard>,
        Arc<SwappableOutbound>,
    )>,
    tg_web: Vec<Arc<TgWebProxyServer>>,
    tg_web_standalone_guard: Option<Arc<ServerClientGuard>>,
    vless: Option<(
        Arc<VlessXhttpServer>,
        Arc<ServerClientGuard>,
        Arc<SwappableOutbound>,
    )>,
    reality: Option<(
        Arc<RealityVlessServer>,
        Arc<ServerClientGuard>,
        Arc<SwappableOutbound>,
    )>,
    finiteproto: Option<(
        Arc<FpServer>,
        Arc<ServerClientGuard>,
        Arc<SwappableOutbound>,
    )>,
}

impl ReloadState {
    fn reload(&mut self) -> Result<()> {
        // Phase 1 (Prepare): perform ALL fallible parsing, compilation, and validation
        // BEFORE mutating logger, guards, outbounds, or any running server.
        let mut next = load_servers_config_file(
            &self.config_path,
            self.env_token.as_deref().map(String::as_str),
        )?;
        if next.bindings != self.bindings {
            bail!("listener configuration changed; restart required");
        }

        let tg_web_blocked = collect_tg_web_blocked_ids(&next.tg_web);
        let prepared_tg_web: Vec<PreparedTgWebProfiles> = if !self.tg_web.is_empty() {
            let in_process_tg = self.tg.as_ref().map(|(s, _, _)| s);
            let mut out = Vec::with_capacity(self.tg_web.len());
            for (srv, tw_next) in self.tg_web.iter().zip(next.tg_web.iter()) {
                let rt_profiles = tw_next.build_runtime_profiles(in_process_tg)?;
                out.push(srv.prepare_profiles(&rt_profiles)?);
            }
            out
        } else {
            Vec::new()
        };

        let standalone_tg_web_specs = if self.tg.is_none() && self.tg_web_standalone_guard.is_some()
        {
            Some(collect_standalone_tg_web_specs(&next.tg_web))
        } else {
            None
        };

        struct PreparedSharedVlessFp {
            merged_specs: Vec<ClientSpec>,
            all_blocked: HashSet<String>,
            vl_cfg: VlessXhttpConfig,
            fp_prep: PreparedFpReload,
            vl_ob: OutboundRef,
            fp_ob: OutboundRef,
        }

        let prepared_shared_vless_fp = if self.bindings.shared_vless_fp {
            if let (Some(_), Some(_), Some(vl_next), Some(fp_next)) = (
                self.vless.as_ref(),
                self.finiteproto.as_ref(),
                next.vless.take(),
                next.finiteproto.take(),
            ) {
                let fp_prep = FpServer::prepare_reload(fp_next.config)?;
                let merged_specs =
                    merge_vless_fp_guard_specs_from(&vl_next.config.clients, fp_prep.guard_specs());
                let mut all_blocked = vl_next.blocked_ids;
                all_blocked.extend(fp_next.blocked_ids);
                let vl_ob = build_egress_outbound("vless", &vl_next.egress)?;
                let fp_ob = build_egress_outbound("fp", &fp_next.egress)?;
                Some(PreparedSharedVlessFp {
                    merged_specs,
                    all_blocked,
                    vl_cfg: vl_next.config,
                    fp_prep,
                    vl_ob,
                    fp_ob,
                })
            } else {
                None
            }
        } else {
            None
        };

        let prepared_vless_standalone = if !self.bindings.shared_vless_fp {
            if let (Some(_), Some(vl_next)) = (self.vless.as_ref(), next.vless.take()) {
                let ob = build_egress_outbound("vless", &vl_next.egress)?;
                Some((vl_next.config, vl_next.blocked_ids, ob))
            } else {
                None
            }
        } else {
            None
        };

        let prepared_fp_standalone = if !self.bindings.shared_vless_fp {
            if let (Some(_), Some(fp_next)) = (self.finiteproto.as_ref(), next.finiteproto.take()) {
                let fp_prep = FpServer::prepare_reload(fp_next.config)?;
                let ob = build_egress_outbound("fp", &fp_next.egress)?;
                Some((fp_prep, fp_next.blocked_ids, ob))
            } else {
                None
            }
        } else {
            None
        };

        let prepared_reality: Option<(PreparedRealityReload, HashSet<String>, OutboundRef)> =
            if let (Some(_), Some(r_next)) = (self.reality.as_ref(), next.reality.take()) {
                let r_prep = RealityVlessServer::prepare_reload(r_next.config)?;
                let ob = build_egress_outbound("reality", &r_next.egress)?;
                Some((r_prep, r_next.blocked_ids, ob))
            } else {
                None
            };

        let prepared_tg =
            if let (Some(_), Some(mut tg_next)) = (self.tg.as_ref(), next.telegram.take()) {
                let merged_tg_specs =
                    merge_telegram_tg_web_guard_specs(&tg_next.config.users, &next.tg_web);
                tg_next.blocked_ids.extend(tg_web_blocked.iter().cloned());
                let ob = build_egress_outbound("tg", &tg_next.egress)?;
                Some((tg_next.config, merged_tg_specs, tg_next.blocked_ids, ob))
            } else {
                None
            };

        // Phase 2 (Commit): strictly infallible mutations only — zero early error returns.
        crate::init_logger(&next.log_level, false);

        if let (Some((srv, guard, ob)), Some((tg_cfg, merged_tg_specs, blocked_ids, next_ob))) =
            (self.tg.as_ref(), prepared_tg)
        {
            guard.set_cooldown(next.evict_cooldown);
            ob.swap(next_ob);
            for id in &blocked_ids {
                guard.set_client_blocked(id, true);
            }
            guard.sync_clients(&merged_tg_specs);
            srv.reload_config_without_guard_sync(tg_cfg);
            guard.set_blocked_clients(&blocked_ids);
        } else if let (Some(guard), Some(specs)) = (
            self.tg_web_standalone_guard.as_ref(),
            standalone_tg_web_specs,
        ) {
            guard.set_cooldown(next.evict_cooldown);
            for id in &tg_web_blocked {
                guard.set_client_blocked(id, true);
            }
            guard.sync_clients(&specs);
            guard.set_blocked_clients(&tg_web_blocked);
        }

        for (srv, prepared) in self.tg_web.iter().zip(prepared_tg_web) {
            srv.apply_prepared_profiles(prepared);
        }

        if let (
            Some((vl_srv, shared_guard, vl_ob)),
            Some((fp_srv, _, fp_ob)),
            Some(PreparedSharedVlessFp {
                merged_specs,
                all_blocked,
                vl_cfg,
                fp_prep,
                vl_ob: next_vl_ob,
                fp_ob: next_fp_ob,
            }),
        ) = (
            self.vless.as_ref(),
            self.finiteproto.as_ref(),
            prepared_shared_vless_fp,
        ) {
            shared_guard.set_cooldown(next.evict_cooldown);
            vl_ob.swap(next_vl_ob);
            fp_ob.swap(next_fp_ob);
            for id in &all_blocked {
                shared_guard.set_client_blocked(id, true);
            }
            shared_guard.sync_clients(&merged_specs);
            vl_srv.reload_config_without_guard_sync(vl_cfg);
            fp_srv.apply_prepared_reload(fp_prep, false);
            shared_guard.set_blocked_clients(&all_blocked);
        } else {
            if let (Some((srv, guard, ob)), Some((vl_cfg, blocked_ids, next_ob))) =
                (self.vless.as_ref(), prepared_vless_standalone)
            {
                guard.set_cooldown(next.evict_cooldown);
                ob.swap(next_ob);
                for id in &blocked_ids {
                    guard.set_client_blocked(id, true);
                }
                srv.reload_config(vl_cfg);
                guard.set_blocked_clients(&blocked_ids);
            }
            if let (Some((srv, guard, ob)), Some((fp_prep, blocked_ids, next_ob))) =
                (self.finiteproto.as_ref(), prepared_fp_standalone)
            {
                guard.set_cooldown(next.evict_cooldown);
                ob.swap(next_ob);
                for id in &blocked_ids {
                    guard.set_client_blocked(id, true);
                }
                srv.apply_prepared_reload(fp_prep, true);
                guard.set_blocked_clients(&blocked_ids);
            }
        }

        if let (Some((srv, guard, ob)), Some((r_prep, blocked_ids, next_ob))) =
            (self.reality.as_ref(), prepared_reality)
        {
            guard.set_cooldown(next.evict_cooldown);
            ob.swap(next_ob);
            for id in &blocked_ids {
                guard.set_client_blocked(id, true);
            }
            srv.apply_prepared_reload(r_prep);
            guard.set_blocked_clients(&blocked_ids);
        }

        if let (Some(token_slot), Some(mut ctrl_next)) =
            (self.ctrl_token.as_ref(), next.control.take())
        {
            let mut w = token_slot.write().unwrap_or_else(|e| e.into_inner());
            w.zeroize();
            *w = std::mem::take(&mut *ctrl_next.token);
        }
        Ok(())
    }
}

fn parse_servers_args(args: &[String]) -> Result<(bool, PathBuf)> {
    let mut check_only = false;
    let mut rest = args;
    if let Some(first) = args.first()
        && first == "check"
    {
        check_only = true;
        rest = &args[1..];
    }

    let mut config_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "-c" | "--config" => {
                let Some(val) = rest.get(i + 1) else {
                    bail!("flag '{}' requires a file path", rest[i]);
                };
                if val.is_empty() || val.starts_with('-') {
                    bail!(
                        "flag '{}' requires a non-empty file path (got '{val}')",
                        rest[i]
                    );
                }
                if config_path.is_some() {
                    bail!("duplicate config path argument");
                }
                config_path = Some(PathBuf::from(val));
                i += 2;
            }
            s if s.starts_with("--config=") => {
                let val = &s["--config=".len()..];
                if val.is_empty() {
                    bail!("flag '--config=' requires a non-empty file path");
                }
                if config_path.is_some() {
                    bail!("duplicate config path argument");
                }
                config_path = Some(PathBuf::from(val));
                i += 1;
            }
            other => {
                bail!(
                    "servers: unknown argument '{other}' (usage: awgm-core servers [check] -c <servers.json>)"
                );
            }
        }
    }

    let Some(path) = config_path else {
        bail!("usage: awgm-core servers [check] -c <servers.json>");
    };
    Ok((check_only, path))
}

pub fn cmd_servers_sync(args: &[String], version: &str) -> Result<()> {
    let (check_only, config_path) = parse_servers_args(args)?;
    let env_token = std::env::var("AWGM_SERVERS_TOKEN").ok().and_then(|raw| {
        let raw = Zeroizing::new(raw);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(Zeroizing::new(trimmed.to_string()))
        }
    });
    let validated =
        load_servers_config_file(&config_path, env_token.as_deref().map(String::as_str))?;

    if check_only {
        let tg_users = validated
            .telegram
            .as_ref()
            .map(|t| t.config.users.len())
            .unwrap_or(0);
        let vl_clients = validated
            .vless
            .as_ref()
            .map(|v| v.config.clients.len())
            .unwrap_or(0);
        let reality_clients = validated
            .reality
            .as_ref()
            .map(|r| r.config.clients.len())
            .unwrap_or(0);
        let fp_creds = validated
            .finiteproto
            .as_ref()
            .map(|f| f.config.credentials.len())
            .unwrap_or(0);
        let tg_web_profiles: usize = validated.tg_web.iter().map(|t| t.profiles.len()).sum();
        println!(
            "OK: telegram={} ({} users), tg_web={} ({} profiles), vless={} ({} clients), reality={} ({} clients), finiteproto={} ({} creds), control={}",
            validated.telegram.is_some(),
            tg_users,
            !validated.tg_web.is_empty(),
            tg_web_profiles,
            validated.vless.is_some(),
            vl_clients,
            validated.reality.is_some(),
            reality_clients,
            validated.finiteproto.is_some(),
            fp_creds,
            validated.control.is_some()
        );
        return Ok(());
    }

    crate::init_logger(&validated.log_level, false);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let res = rt.block_on(run_servers_daemon(
        config_path,
        env_token,
        validated,
        version,
    ));
    // Bound blocking-pool teardown so a stalled flash I/O reload never hangs SIGTERM shutdown.
    rt.shutdown_timeout(SHUTDOWN_DRAIN_TIMEOUT);
    res
}

fn canonicalize_vless_client_id(raw: &str) -> Result<String> {
    let uuid = Uuid::parse_str(raw.trim())
        .with_context(|| format!("invalid vless client_id uuid '{raw}'"))?;
    Ok(uuid.hyphenated().to_string())
}

fn canonicalize_vless_or_fp_client_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("client_id must not be empty");
    }
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return Ok(uuid.hyphenated().to_string());
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
        bail!("invalid finiteproto client_id '{raw}'");
    }
    Ok(normalize_client_id(trimmed))
}

async fn run_servers_daemon(
    config_path: PathBuf,
    env_token: Option<Zeroizing<String>>,
    mut validated: ValidatedServersConfig,
    version: &str,
) -> Result<()> {
    let shutdown = CancellationToken::new();
    let _shutdown_guard = shutdown.clone().drop_guard();

    // Bind ALL configured listeners BEFORE spawning any task so any startup bind failure
    // exits cleanly with zero leaked tasks or transiently accepted traffic.
    let tg_direct_lis = match validated.telegram.as_ref().and_then(|t| t.direct_listen) {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind telegram.direct_listen {addr}"))?,
        ),
        None => None,
    };
    let tg_raw_lis = match validated.telegram.as_ref().and_then(|t| t.raw_listen) {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind telegram.raw_listen {addr}"))?,
        ),
        None => None,
    };
    let vless_lis = match validated.vless.as_ref() {
        Some(vl) => Some(
            TcpListener::bind(vl.listen)
                .await
                .with_context(|| format!("bind vless.listen {}", vl.listen))?,
        ),
        None => None,
    };
    let fp_lis = if !validated.bindings.shared_vless_fp {
        match validated.finiteproto.as_ref() {
            Some(fp) => Some(
                TcpListener::bind(fp.listen)
                    .await
                    .with_context(|| format!("bind finiteproto.listen {}", fp.listen))?,
            ),
            None => None,
        }
    } else {
        None
    };
    let reality_lis = match validated.reality.as_ref() {
        Some(r) => Some(
            TcpListener::bind(r.listen)
                .await
                .with_context(|| format!("bind reality.listen {}", r.listen))?,
        ),
        None => None,
    };
    let mut tg_web_listeners = Vec::with_capacity(validated.tg_web.len());
    for tw in &validated.tg_web {
        let label = &tw.label;
        let lis = TcpListener::bind(tw.listen)
            .await
            .with_context(|| format!("bind {label}.listen {}", tw.listen))?;
        let admin_lis = match tw.admin_listen {
            Some(addr) => Some(
                TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("bind {label}.admin_listen {addr}"))?,
            ),
            None => None,
        };
        tg_web_listeners.push((lis, admin_lis));
    }
    let ctrl_lis = match validated.control.as_ref() {
        Some(c) => Some(
            TcpListener::bind(c.listen)
                .await
                .with_context(|| format!("bind control.listen {}", c.listen))?,
        ),
        None => None,
    };

    let mut handles = Vec::new();

    // Consume `validated.control` immediately so the startup control token does not linger
    // unzeroized in `run_servers_daemon`'s async frame after subsequent hot-reload rotations.
    let mut ctrl_api = validated
        .control
        .take()
        .map(|mut c| ServersControlApi::new(std::mem::take(&mut *c.token)));

    let tg_web_blocked = collect_tg_web_blocked_ids(&validated.tg_web);
    let tg_state = if let Some(mut tg) = validated.telegram {
        tg.blocked_ids.extend(tg_web_blocked.iter().cloned());
        let guard = ServerClientGuard::new(validated.evict_cooldown);
        let merged_tg_specs =
            merge_telegram_tg_web_guard_specs(&tg.config.users, &validated.tg_web);
        guard.sync_clients(&merged_tg_specs);
        guard.set_blocked_clients(&tg.blocked_ids);
        let egress = SwappableOutbound::new("tg", build_egress_outbound("tg", &tg.egress)?);
        let srv = TelegramProxyServer::new_without_guard_sync(
            Arc::clone(&egress) as OutboundRef,
            Arc::clone(&guard),
            tg.config,
        );
        if let Some(api) = ctrl_api.as_mut() {
            api.register_guard("telegram", Arc::clone(&guard));
        }

        if let Some(lis) = tg_direct_lis {
            let srv_run = Arc::clone(&srv);
            let sd = shutdown.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = srv_run.serve_direct_listener(lis, sd).await {
                    log::error!("telegram direct listener stopped: {e:#}");
                }
            }));
        }
        if let Some(lis) = tg_raw_lis {
            let srv_run = Arc::clone(&srv);
            let sd = shutdown.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = srv_run.serve_raw_web_listener(lis, sd).await {
                    log::error!("telegram raw listener stopped: {e:#}");
                }
            }));
        }
        Some((srv, guard, egress))
    } else {
        None
    };

    let mut tg_web_servers = Vec::with_capacity(validated.tg_web.len());
    let mut tg_web_standalone_guard: Option<Arc<ServerClientGuard>> = None;
    if !validated.tg_web.is_empty() {
        let tw_guard = if let Some((_, ref shared_tg_guard, _)) = tg_state {
            Arc::clone(shared_tg_guard)
        } else {
            let g = ServerClientGuard::new(validated.evict_cooldown);
            let specs = collect_standalone_tg_web_specs(&validated.tg_web);
            g.sync_clients(&specs);
            g.set_blocked_clients(&tg_web_blocked);
            tg_web_standalone_guard = Some(Arc::clone(&g));
            g
        };
        if let Some(api) = ctrl_api.as_mut() {
            api.register_guard("tg_web", Arc::clone(&tw_guard));
        }
        let in_process_tg = tg_state.as_ref().map(|(s, _, _)| s);
        for (tw, (lis, admin_lis)) in validated.tg_web.into_iter().zip(tg_web_listeners) {
            let rt_cfg = tw.into_runtime_config(in_process_tg)?;
            let srv = TgWebProxyServer::new(rt_cfg, Some(Arc::clone(&tw_guard)))?;
            let srv_run = Arc::clone(&srv);
            let sd = shutdown.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = srv_run.serve_listener(lis, sd).await {
                    log::error!("tg_web listener stopped: {e:#}");
                }
            }));
            if let Some(a_lis) = admin_lis {
                let srv_adm = Arc::clone(&srv);
                let sd_adm = shutdown.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) = srv_adm.serve_admin_listener(a_lis, sd_adm).await {
                        log::error!("tg_web admin listener stopped: {e:#}");
                    }
                }));
            }
            tg_web_servers.push(srv);
        }
    }

    let (vless_state, fp_state) = if validated.bindings.shared_vless_fp {
        let vl = validated.vless.expect("shared_vless_fp requires vless");
        let fp = validated
            .finiteproto
            .expect("shared_vless_fp requires finiteproto");
        let shared_guard = ServerClientGuard::new(validated.evict_cooldown);
        let merged_specs = merge_vless_fp_guard_specs(&vl.config.clients, &fp.config)?;
        shared_guard.sync_clients(&merged_specs);
        let mut all_blocked = vl.blocked_ids;
        all_blocked.extend(fp.blocked_ids);
        shared_guard.set_blocked_clients(&all_blocked);

        let vl_egress =
            SwappableOutbound::new("vless", build_egress_outbound("vless", &vl.egress)?);
        let fp_egress = SwappableOutbound::new("fp", build_egress_outbound("fp", &fp.egress)?);
        let vl_srv = VlessXhttpServer::new_without_guard_sync(
            Arc::clone(&vl_egress) as OutboundRef,
            Arc::clone(&shared_guard),
            vl.config,
        );
        let fp_srv = FpServer::new_without_guard_sync(
            fp.config,
            Arc::clone(&shared_guard),
            Arc::clone(&fp_egress) as OutboundRef,
        )?;
        if let Some(api) = ctrl_api.as_mut() {
            api.register_guard_with_canonicalizer(
                "vless",
                Arc::clone(&shared_guard),
                Arc::new(canonicalize_vless_client_id),
            );
            api.register_guard_with_canonicalizer(
                "finiteproto",
                Arc::clone(&shared_guard),
                Arc::new(canonicalize_vless_or_fp_client_id),
            );
        }
        if let Some(lis) = vless_lis {
            let vl_run = Arc::clone(&vl_srv);
            let fp_run = Arc::clone(&fp_srv);
            let sd = shutdown.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = serve_shared_vless_fp_listener(lis, vl_run, fp_run, sd).await {
                    log::error!("shared vless+finiteproto listener stopped: {e:#}");
                }
            }));
        }
        (
            Some((vl_srv, Arc::clone(&shared_guard), vl_egress)),
            Some((fp_srv, shared_guard, fp_egress)),
        )
    } else {
        let vl_st = if let Some(vl) = validated.vless {
            let guard = ServerClientGuard::new(validated.evict_cooldown);
            guard.set_blocked_clients(&vl.blocked_ids);
            let egress =
                SwappableOutbound::new("vless", build_egress_outbound("vless", &vl.egress)?);
            let srv = VlessXhttpServer::new(
                Arc::clone(&egress) as OutboundRef,
                Arc::clone(&guard),
                vl.config,
            );
            if let Some(api) = ctrl_api.as_mut() {
                api.register_guard_with_canonicalizer(
                    "vless",
                    Arc::clone(&guard),
                    Arc::new(canonicalize_vless_client_id),
                );
            }
            if let Some(lis) = vless_lis {
                let srv_run = Arc::clone(&srv);
                let sd = shutdown.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) = srv_run.serve_listener(lis, sd).await {
                        log::error!("vless xhttp listener stopped: {e:#}");
                    }
                }));
            }
            Some((srv, guard, egress))
        } else {
            None
        };

        let fp_st = if let Some(fp) = validated.finiteproto {
            let guard = ServerClientGuard::new(validated.evict_cooldown);
            guard.set_blocked_clients(&fp.blocked_ids);
            let egress = SwappableOutbound::new("fp", build_egress_outbound("fp", &fp.egress)?);
            let srv = FpServer::new(
                fp.config,
                Arc::clone(&guard),
                Arc::clone(&egress) as OutboundRef,
            )?;
            if let Some(api) = ctrl_api.as_mut() {
                api.register_guard_with_canonicalizer(
                    "finiteproto",
                    Arc::clone(&guard),
                    Arc::new(canonicalize_vless_or_fp_client_id),
                );
            }
            if let Some(lis) = fp_lis {
                let srv_run = Arc::clone(&srv);
                let sd = shutdown.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) = srv_run.serve_listener(lis, sd).await {
                        log::error!("finiteproto listener stopped: {e:#}");
                    }
                }));
            }
            Some((srv, guard, egress))
        } else {
            None
        };
        (vl_st, fp_st)
    };

    let reality_state = if let Some(r) = validated.reality {
        let guard = ServerClientGuard::new(validated.evict_cooldown);
        guard.set_blocked_clients(&r.blocked_ids);
        let egress =
            SwappableOutbound::new("reality", build_egress_outbound("reality", &r.egress)?);
        let srv = RealityVlessServer::new(
            r.config,
            Arc::clone(&guard),
            Arc::clone(&egress) as OutboundRef,
        )?;
        if let Some(api) = ctrl_api.as_mut() {
            api.register_guard_with_canonicalizer(
                "reality",
                Arc::clone(&guard),
                Arc::new(canonicalize_vless_client_id),
            );
        }
        if let Some(lis) = reality_lis {
            let srv_run = Arc::clone(&srv);
            let sd = shutdown.clone();
            handles.push(tokio::spawn(async move {
                if let Err(e) = srv_run.serve_listener(lis, sd).await {
                    log::error!("reality listener stopped: {e:#}");
                }
            }));
        }
        Some((srv, guard, egress))
    } else {
        None
    };

    let reload_mu = Arc::new(tokio::sync::Mutex::new(()));
    let ctrl_token = ctrl_api.as_ref().map(ServersControlApi::token_handle);

    let reload_state = Arc::new(Mutex::new(ReloadState {
        config_path,
        env_token,
        bindings: validated.bindings,
        ctrl_token,
        tg: tg_state,
        tg_web: tg_web_servers,
        tg_web_standalone_guard,
        vless: vless_state,
        reality: reality_state,
        finiteproto: fp_state,
    }));

    if let (Some(lis), Some(mut api)) = (ctrl_lis, ctrl_api) {
        api.set_reload_lock(Arc::clone(&reload_mu));
        let rs_cb = Arc::clone(&reload_state);
        api.set_reload_callback(Arc::new(move || {
            let mut st = rs_cb.lock().unwrap_or_else(|e| e.into_inner());
            st.reload()
        }));
        let api = Arc::new(api);
        let sd = shutdown.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = api.serve_listener(lis, sd).await {
                log::error!("servers control API stopped: {e:#}");
            }
        }));
    }

    log::info!("awgm-core {version} servers started");

    wait_for_signals_with_reload(reload_state, reload_mu, shutdown.clone()).await;

    log::info!("shutdown signal received, stopping awgm-core servers...");
    shutdown.cancel();
    for h in handles {
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, h).await;
    }
    Ok(())
}

async fn wait_for_signals_with_reload(
    reload_state: Arc<Mutex<ReloadState>>,
    reload_mu: Arc<tokio::sync::Mutex<()>>,
    shutdown: CancellationToken,
) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut sighup = signal(SignalKind::hangup()).expect("install SIGHUP handler");
        loop {
            tokio::select! {
                _ = sigint.recv() => break,
                _ = sigterm.recv() => break,
                _ = shutdown.cancelled() => break,
                res = sighup.recv() => {
                    if res.is_none() {
                        break;
                    }
                    let rs = Arc::clone(&reload_state);
                    let mu = Arc::clone(&reload_mu);
                    let reload_fut = async move {
                        let reload_guard = tokio::time::timeout(RELOAD_TIMEOUT, mu.lock_owned())
                            .await
                            .map_err(|_| anyhow::anyhow!("reload lock timeout"))?;
                        tokio::time::timeout(
                            RELOAD_TIMEOUT,
                            tokio::task::spawn_blocking(move || {
                                let _guard = reload_guard;
                                let mut st = rs.lock().unwrap_or_else(|e| e.into_inner());
                                st.reload()
                            }),
                        )
                        .await
                        .map_err(|_| anyhow::anyhow!("reload execution timeout"))?
                        .map_err(|e| anyhow::anyhow!("reload task failed: {e}"))?
                    };
                    tokio::select! {
                        biased;
                        _ = sigint.recv() => break,
                        _ = sigterm.recv() => break,
                        _ = shutdown.cancelled() => break,
                        r = reload_fut => match r {
                            Ok(()) => log::info!("awgm-core servers config reloaded via SIGHUP"),
                            Err(e) => log::warn!("awgm-core servers SIGHUP reload rejected: {e:#}"),
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (reload_state, reload_mu);
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = shutdown.cancelled() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[test]
    fn servers_config_validation_enforces_loopback_token_and_uniqueness() {
        let raw = r#"{
            "control": { "listen": "127.0.0.1:9099", "token": "tok-1" },
            "telegram": {
                "direct_listen": "0.0.0.0:8443",
                "users": [
                    { "id": "alice", "secret": "ee00112233445566778899aabbccddeeff79612e7275", "allow_mtproto": true, "max_ips": 2 }
                ]
            },
            "vless": {
                "listen": "127.0.0.1:9008",
                "clients": [
                    { "uuid": "11111111-1111-1111-1111-111111111111", "max_ips": 3 }
                ],
                "trusted_proxies": ["127.0.0.1"]
            }
        }"#;
        let parsed: ServersDaemonConfig = serde_json::from_str(raw).unwrap();
        let ok = validate_servers_config(parsed, None).unwrap();
        assert!(ok.control.is_some());
        assert_eq!(ok.telegram.as_ref().unwrap().config.users.len(), 1);
        assert_eq!(ok.vless.as_ref().unwrap().config.clients.len(), 1);

        // Non-loopback control rejected by default
        let bad_ctrl: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "control": { "listen": "0.0.0.0:9099", "token": "tok" },
                "vless": { "listen": "127.0.0.1:9008" }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(bad_ctrl, None).is_err());

        // Missing token rejected unless provided via env
        let env_tok_cfg: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "control": { "listen": "127.0.0.1:9099" },
                "vless": { "listen": "127.0.0.1:9008" }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(env_tok_cfg.clone(), None).is_err());
        let ok_env = validate_servers_config(env_tok_cfg, Some("env-secret")).unwrap();
        assert_eq!(ok_env.control.unwrap().token.as_str(), "env-secret");

        // Neither server enabled -> rejected
        let empty_cfg: ServersDaemonConfig = serde_json::from_str(r#"{}"#).unwrap();
        assert!(validate_servers_config(empty_cfg, None).is_err());

        // Duplicate normalized telegram user id -> rejected
        let dup_tg: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "telegram": {
                    "direct_listen": "127.0.0.1:8443",
                    "users": [
                        { "id": "Alice", "secret": "00112233445566778899aabbccddeeff" },
                        { "id": "alice", "secret": "ffeeddccbbaa99887766554433221100" }
                    ]
                }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(dup_tg, None).is_err());

        // R1-4 regression: vless.blocked_ids canonicalizes unhyphenated UUIDs and rejects invalid ones
        let unhyphenated_block: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "vless": {
                    "listen": "127.0.0.1:9008",
                    "clients": [{ "uuid": "11111111-1111-1111-1111-111111111111" }],
                    "blocked_ids": ["11111111111111111111111111111111"]
                }
            }"#,
        )
        .unwrap();
        let parsed_blk = validate_servers_config(unhyphenated_block, None).unwrap();
        assert!(
            parsed_blk
                .vless
                .unwrap()
                .blocked_ids
                .contains("11111111-1111-1111-1111-111111111111")
        );

        let bad_block: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "vless": {
                    "listen": "127.0.0.1:9008",
                    "blocked_ids": ["not-a-uuid"]
                }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(bad_block, None).is_err());

        // R1-9, R4-1 & R5-1 regression: dc_overrides rejects empty host, port 0, bare IPv6, signed ports, malformed hosts
        for bad_dc in [
            ":443",
            "[]:443",
            "149.154.167.51:0",
            "149.154.167.51:+443",
            "example.com:+443",
            "   ",
            "::1",
            "2001:67c:4e8:f002::1",
            "2001:db8::1:2",
            "a:b:443",
            "bad host:443",
            "[example.com:443",
        ] {
            let dc_cfg: ServersDaemonConfig = serde_json::from_str(&format!(
                r#"{{
                    "telegram": {{
                        "direct_listen": "127.0.0.1:8443",
                        "dc_overrides": {{ "2": ["{bad_dc}"] }}
                    }}
                }}"#
            ))
            .unwrap();
            assert!(
                validate_servers_config(dc_cfg, None).is_err(),
                "expected invalid dc_override rejected: {bad_dc:?}"
            );
        }
        let trim_dc: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "telegram": {
                    "direct_listen": "127.0.0.1:8443",
                    "dc_overrides": { "2": [" 149.154.167.51:443 ", "[2001:67c:4e8:f002::a]:443"] }
                }
            }"#,
        )
        .unwrap();
        let ok_dc = validate_servers_config(trim_dc, None).unwrap();
        assert_eq!(
            ok_dc.telegram.unwrap().config.dc_overrides[&2],
            vec!["149.154.167.51:443", "[2001:67c:4e8:f002::a]:443"]
        );

        // R4-2 regression: vless.path_prefixes rejects empty/whitespace/invalid entries without turning into "/"
        for bad_prefix in ["", "   ", "/bad path/", "/xhttp/?q=1", "/xhttp/#frag"] {
            let p_cfg: ServersDaemonConfig = serde_json::from_str(&format!(
                r#"{{
                    "vless": {{
                        "listen": "127.0.0.1:9008",
                        "path_prefixes": ["{bad_prefix}"]
                    }}
                }}"#
            ))
            .unwrap();
            assert!(
                validate_servers_config(p_cfg, None).is_err(),
                "expected invalid path_prefix rejected: {bad_prefix:?}"
            );
        }
        let explicit_root: ServersDaemonConfig = serde_json::from_str(
            r#"{ "vless": { "listen": "127.0.0.1:9008", "path_prefixes": ["/"] } }"#,
        )
        .unwrap();
        assert!(validate_servers_config(explicit_root, None).is_ok());

        // R1-5 regression: multi-interface failover budgets per-candidate timeout below 5s cap
        let multi_egress = EgressConfig {
            bind_interfaces: vec!["nwg0".to_string(), "eth3".to_string()],
            ..Default::default()
        };
        let per_cand = failover_candidate_timeout(&multi_egress, 2);
        assert!(per_cand < Duration::from_millis(2500));
        assert!(per_cand >= Duration::from_secs(1));

        // R2-3 regression: blank bind_interfaces falls back to bind_interface, and duplicates collapse
        let blank_list = EgressConfig {
            bind_interface: Some("nwg0".to_string()),
            bind_interfaces: vec!["".to_string(), "   ".to_string()],
            ..Default::default()
        };
        assert_eq!(resolve_egress_interfaces(&blank_list), vec!["nwg0"]);

        let dup_list = EgressConfig {
            bind_interfaces: vec![" nwg0 ".to_string(), "nwg0".to_string(), "eth3".to_string()],
            ..Default::default()
        };
        assert_eq!(resolve_egress_interfaces(&dup_list), vec!["nwg0", "eth3"]);

        // R2-4 regression: disabled vless section does not require `listen`
        let disabled_vless: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "telegram": { "direct_listen": "127.0.0.1:8443" },
                "vless": { "enabled": false }
            }"#,
        )
        .unwrap();
        let parsed_dv = validate_servers_config(disabled_vless, None).unwrap();
        assert!(parsed_dv.telegram.is_some());
        assert!(parsed_dv.vless.is_none());

        let missing_vless_listen: ServersDaemonConfig =
            serde_json::from_str(r#"{ "vless": { "enabled": true } }"#).unwrap();
        assert!(validate_servers_config(missing_vless_listen, None).is_err());

        // R3-2 regression: control token containing ASCII control chars must be rejected
        let bad_tok_cfg: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "control": { "listen": "127.0.0.1:9099", "token": "bad\ntoken" },
                "vless": { "listen": "127.0.0.1:9008" }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(bad_tok_cfg, None).is_err());

        // R3-3 regression: duplicate 16-byte Telegram secret across different encodings must be rejected
        let dup_secret_cfg: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "telegram": {
                    "direct_listen": "127.0.0.1:8443",
                    "users": [
                        { "id": "alice", "secret": "00112233445566778899aabbccddeeff" },
                        { "id": "bob", "secret": "ee00112233445566778899aabbccddeeff79612e7275" }
                    ]
                }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(dup_secret_cfg, None).is_err());

        // R3-4 regression: duplicate or wildcard-conflicting listener addresses must be rejected
        let dup_listen: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "control": { "listen": "127.0.0.1:9008", "token": "tok" },
                "vless": { "listen": "127.0.0.1:9008" }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(dup_listen, None).is_err());

        let wild_conflict: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "telegram": { "direct_listen": "0.0.0.0:8443", "raw_listen": "127.0.0.1:8443" }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(wild_conflict, None).is_err());

        // R5-2 regression: telegram.tls_domain rejects host:port / URLs / spaces, allows empty or bare host/IP
        for bad_tls in ["ya.ru:443", "https://ya.ru", "bad host", "[::1]"] {
            let t_cfg: ServersDaemonConfig = serde_json::from_str(&format!(
                r#"{{ "telegram": {{ "direct_listen": "127.0.0.1:8443", "tls_domain": "{bad_tls}" }} }}"#
            ))
            .unwrap();
            assert!(
                validate_servers_config(t_cfg, None).is_err(),
                "expected invalid tls_domain rejected: {bad_tls:?}"
            );
        }
        for ok_tls in ["", "ya.ru", "1.1.1.1"] {
            let t_cfg: ServersDaemonConfig = serde_json::from_str(&format!(
                r#"{{ "telegram": {{ "direct_listen": "127.0.0.1:8443", "tls_domain": "{ok_tls}" }} }}"#
            ))
            .unwrap();
            assert!(
                validate_servers_config(t_cfg, None).is_ok(),
                "expected valid tls_domain accepted: {ok_tls:?}"
            );
        }
    }

    #[tokio::test]
    async fn servers_reload_state_hot_reloads_users_blocks_and_rejects_listen_change() {
        let dir = std::env::temp_dir().join(format!("awgm-srv-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("servers.json");

        let v1 = r#"{
            "control": { "listen": "127.0.0.1:19099", "token": "tok" },
            "vless": {
                "listen": "127.0.0.1:19008",
                "clients": [
                    { "uuid": "11111111-1111-1111-1111-111111111111", "max_ips": 2, "blocked": false }
                ]
            }
        }"#;
        std::fs::write(&cfg_path, v1).unwrap();
        let parsed = load_servers_config_file(&cfg_path, None).unwrap();
        let vl = parsed.vless.unwrap();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let egress =
            SwappableOutbound::new("vless", build_egress_outbound("vless", &vl.egress).unwrap());
        let srv = VlessXhttpServer::new(
            Arc::clone(&egress) as OutboundRef,
            Arc::clone(&guard),
            vl.config,
        );

        // Wire real ServersControlApi over loopback and drive reload via HTTP POST /v1/servers/reload
        let mut api = ServersControlApi::new("tok".to_string());
        api.register_guard_with_canonicalizer(
            "vless",
            Arc::clone(&guard),
            Arc::new(canonicalize_vless_client_id),
        );
        let token_handle = api.token_handle();
        let rs = Arc::new(Mutex::new(ReloadState {
            config_path: cfg_path.clone(),
            env_token: None,
            bindings: parsed.bindings,
            ctrl_token: Some(token_handle),
            tg: None,
            tg_web: Vec::new(),
            tg_web_standalone_guard: None,
            vless: Some((srv, Arc::clone(&guard), egress)),
            reality: None,
            finiteproto: None,
        }));
        let rs_cb = Arc::clone(&rs);
        api.set_reload_callback(Arc::new(move || {
            let mut st = rs_cb.lock().unwrap_or_else(|e| e.into_inner());
            st.reload()
        }));
        let api = Arc::new(api);
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_addr = lis.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let api_run = Arc::clone(&api);
        let sd = shutdown.clone();
        tokio::spawn(async move {
            let _ = api_run.serve_listener(lis, sd).await;
        });

        // Write v2 blocking client 1, adding client 2, rotating control.token, and changing evict_cooldown_secs
        let v2 = r#"{
            "evict_cooldown_secs": 3,
            "control": { "listen": "127.0.0.1:19099", "token": "tok-rotated" },
            "vless": {
                "listen": "127.0.0.1:19008",
                "clients": [
                    { "uuid": "11111111-1111-1111-1111-111111111111", "max_ips": 1, "blocked": true },
                    { "uuid": "22222222-2222-2222-2222-222222222222", "max_ips": 4, "blocked": false }
                ]
            }
        }"#;
        std::fs::write(&cfg_path, v2).unwrap();

        let mut c = TcpStream::connect(ctrl_addr).await.unwrap();
        c.write_all(
            b"POST /v1/servers/reload HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: tok\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");

        // R1-6 regression: evict_cooldown_secs updated live on guard
        assert_eq!(guard.cooldown(), Duration::from_secs(3));

        // R1-1 regression: old revoked token immediately returns 401 while rotated token succeeds
        let mut c_old = TcpStream::connect(ctrl_addr).await.unwrap();
        c_old
            .write_all(
                b"GET /v1/servers/stats HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: tok\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp_old = String::new();
        c_old.read_to_string(&mut resp_old).await.unwrap();
        assert!(
            resp_old.starts_with("HTTP/1.1 401 Unauthorized"),
            "old token must be rejected after reload, got: {resp_old}"
        );

        let mut c_new = TcpStream::connect(ctrl_addr).await.unwrap();
        c_new
            .write_all(
                b"GET /v1/servers/stats HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: tok-rotated\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp_new = String::new();
        c_new.read_to_string(&mut resp_new).await.unwrap();
        assert!(
            resp_new.starts_with("HTTP/1.1 200 OK"),
            "rotated token must succeed, got: {resp_new}"
        );

        let snaps = guard.snapshot_stats();
        assert_eq!(snaps.len(), 2);
        let c1 = snaps
            .iter()
            .find(|s| s.id == "11111111-1111-1111-1111-111111111111")
            .unwrap();
        assert!(c1.blocked);
        assert_eq!(c1.max_ips, 1);

        // Write v3 changing vless.listen -> must fail with 400 and preserve running state
        let v3 = r#"{
            "control": { "listen": "127.0.0.1:19099", "token": "tok-rotated" },
            "vless": {
                "listen": "127.0.0.1:19999",
                "clients": []
            }
        }"#;
        std::fs::write(&cfg_path, v3).unwrap();
        let mut c2 = TcpStream::connect(ctrl_addr).await.unwrap();
        c2.write_all(
            b"POST /v1/servers/reload HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: tok-rotated\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp2 = String::new();
        c2.read_to_string(&mut resp2).await.unwrap();
        assert!(
            resp2.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {resp2}"
        );
        assert!(resp2.contains("restart required"));
        // Running clients remain intact after failed reload
        assert_eq!(guard.snapshot_stats().len(), 2);

        // R2-5 regression: unhyphenated UUID in POST /v1/servers/kick canonicalizes to match client 2,
        // while an invalid VLESS UUID returns 400 Bad Request.
        let kick_unhyph =
            r#"{"server":"vless","client_id":"22222222222222222222222222222222","block":true}"#;
        let mut c_k1 = TcpStream::connect(ctrl_addr).await.unwrap();
        c_k1.write_all(
            format!(
                "POST /v1/servers/kick HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: tok-rotated\r\nContent-Length: {}\r\n\r\n{}",
                kick_unhyph.len(),
                kick_unhyph
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut rk1 = String::new();
        c_k1.read_to_string(&mut rk1).await.unwrap();
        assert!(rk1.starts_with("HTTP/1.1 200 OK"), "got: {rk1}");
        let c2_snap = guard
            .snapshot_stats()
            .into_iter()
            .find(|s| s.id == "22222222-2222-2222-2222-222222222222")
            .unwrap();
        assert!(
            c2_snap.blocked,
            "unhyphenated kick must block canonical UUID"
        );

        let kick_bad = r#"{"server":"vless","client_id":"not-a-uuid","block":true}"#;
        let mut c_k2 = TcpStream::connect(ctrl_addr).await.unwrap();
        c_k2.write_all(
            format!(
                "POST /v1/servers/kick HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Awgm-Token: tok-rotated\r\nContent-Length: {}\r\n\r\n{}",
                kick_bad.len(),
                kick_bad
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut rk2 = String::new();
        c_k2.read_to_string(&mut rk2).await.unwrap();
        assert!(rk2.starts_with("HTTP/1.1 400 Bad Request"), "got: {rk2}");

        // R2-2 regression: FailoverOutbound enforces outer per_candidate_timeout against stalled primary
        struct StallOutbound;
        impl Outbound for StallOutbound {
            fn tag(&self) -> &str {
                "stall"
            }
            fn kind(&self) -> &'static str {
                "Stall"
            }
            fn dial_tcp<'a>(&'a self, _t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async { std::future::pending().await })
            }
        }
        struct OkOutbound;
        impl Outbound for OkOutbound {
            fn tag(&self) -> &str {
                "backup"
            }
            fn kind(&self) -> &'static str {
                "Ok"
            }
            fn dial_tcp<'a>(&'a self, _t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async {
                    let (a, _b) = tokio::io::duplex(64);
                    Ok(Box::new(a) as ProxyStream)
                })
            }
        }
        let failover = FailoverOutbound {
            tag: "test-failover".to_string(),
            per_candidate_timeout: Duration::from_millis(50),
            candidates: vec![Arc::new(StallOutbound), Arc::new(OkOutbound)],
        };
        let target = TargetAddr::from_host_port("example.com", 443);
        let dialed = tokio::time::timeout(Duration::from_secs(1), failover.dial_tcp(&target))
            .await
            .expect("failover must enforce outer per_candidate_timeout on stalled primary");
        assert!(dialed.is_ok(), "backup candidate must succeed");

        // R1-2 regression: oversized config (> 2 MiB) is rejected before reading full file
        let big_path = dir.join("oversized.json");
        std::fs::write(
            &big_path,
            vec![b' '; (MAX_SERVERS_CONFIG_BYTES + 64) as usize],
        )
        .unwrap();
        assert!(load_servers_config_file(&big_path, None).is_err());

        shutdown.cancel();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase6_servers_validation_covers_reality_tgweb_and_shared_vless_fp() {
        // 1. REALITY + shared VLESS/FiniteProto + in-process TgWeb + Telegram without direct/raw
        let ok_raw = r#"{
            "control": { "listen": "127.0.0.1:19199", "token": "tok-p6" },
            "telegram": {
                "users": [
                    { "id": "alice", "secret": "00112233445566778899aabbccddeeff", "allow_web": true, "max_ips": 2 }
                ]
            },
            "tg_web": {
                "listen": "127.0.0.1:18084",
                "admin_listen": "127.0.0.1:18086",
                "public_hostname": "tg.example.com",
                "token_key": "1111111111111111111111111111111111111111111111111111111111111111",
                "cover_mode": "builtin",
                "limits": { "carrier_batch_bytes": 524288, "max_sessions_global": 16 },
                "timeouts": { "long_poll_secs": 20, "reconnect_grace_secs": 90 },
                "profiles": [
                    { "name": "alice", "user_id": "alice", "secret": "00112233445566778899aabbccddeeff", "carrier_mode": "https" }
                ]
            },
            "vless": {
                "listen": "127.0.0.1:19008",
                "path_prefixes": ["/cdn-bridge"],
                "clients": [{ "uuid": "11111111-1111-1111-1111-111111111111", "max_ips": 3 }]
            },
            "finiteproto": {
                "listen": "127.0.0.1:19008",
                "path_prefixes": ["/cdn-bridge"],
                "credentials": [{
                    "client_id": "fp_0102030405060708",
                    "secret_hex": "2222222222222222222222222222222222222222222222222222222222222222",
                    "owner_uuid": "11111111-1111-1111-1111-111111111111"
                }],
                "vless_clients": [{ "uuid": "11111111-1111-1111-1111-111111111111", "max_ips": 3 }]
            },
            "reality": {
                "listen": "0.0.0.0:2053",
                "private_key": "3333333333333333333333333333333333333333333333333333333333333333",
                "short_ids": ["a1b2c3d4"],
                "server_names": ["www.microsoft.com"],
                "dest": "www.microsoft.com:443",
                "clients": [{ "uuid": "11111111-1111-1111-1111-111111111111", "max_ips": 2 }]
            }
        }"#;
        let parsed: ServersDaemonConfig = serde_json::from_str(ok_raw).unwrap();
        let val = validate_servers_config(parsed, None).unwrap();
        assert!(val.bindings.shared_vless_fp);
        assert!(val.telegram.is_some());
        assert_eq!(val.tg_web.len(), 1);
        assert!(val.reality.is_some());
        assert!(val.finiteproto.is_some());
        assert_eq!(val.tg_web[0].limits.carrier_batch_bytes, 524_288);
        assert_eq!(val.tg_web[0].limits.max_sessions_global, 16);
        assert_eq!(val.tg_web[0].timeouts.long_poll, Duration::from_secs(20));

        // 2. Standalone tg_web omitting backend_addr must be rejected
        let bad_tw: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "tg_web": {
                    "listen": "127.0.0.1:18084",
                    "public_hostname": "tg.example.com",
                    "profiles": [{ "name": "p1", "secret": "00112233445566778899aabbccddeeff" }]
                }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(bad_tw, None).is_err());

        // 3. tg_web self-loop cover_upstream == listen must be rejected
        let self_loop_tw: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "tg_web": {
                    "listen": "127.0.0.1:18084",
                    "public_hostname": "tg.example.com",
                    "cover_mode": "upstream",
                    "cover_upstream": "127.0.0.1:18084",
                    "profiles": [{ "name": "p1", "secret": "00112233445566778899aabbccddeeff", "backend_addr": "127.0.0.1:8444" }]
                }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(self_loop_tw, None).is_err());

        // 4. Conflicting reality + tg_web port must be rejected
        let port_conflict: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "reality": {
                    "listen": "0.0.0.0:18084",
                    "private_key": "3333333333333333333333333333333333333333333333333333333333333333",
                    "short_ids": ["a1b2c3d4"],
                    "dest": "www.microsoft.com:443"
                },
                "tg_web": {
                    "listen": "127.0.0.1:18084",
                    "public_hostname": "tg.example.com",
                    "profiles": [{ "name": "p1", "secret": "00112233445566778899aabbccddeeff", "backend_addr": "127.0.0.1:8444" }]
                }
            }"#,
        )
        .unwrap();
        assert!(validate_servers_config(port_conflict, None).is_err());
    }

    #[tokio::test]
    async fn shared_vless_fp_listener_multiplexes_xhttp_and_finiteproto_on_one_port() {
        let uuid = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let egress: OutboundRef = Arc::new(DirectOutbound::new(
            "test-direct".to_string(),
            DialOptions::default(),
        ));
        let vless_cfg = VlessXhttpConfig {
            path_prefixes: vec!["/cdn-bridge/".to_string()],
            clients: vec![VlessClientSpec { uuid, max_ips: 4 }],
            ..Default::default()
        };
        let fp_cfg = FpServerJsonConfig {
            listen: None,
            path_prefixes: vec!["/cdn-bridge".to_string()],
            credentials: vec![FpCredentialJson {
                client_id: "fp_test1".to_string(),
                secret_hex: "44".repeat(32),
                owner_uuid: Some(uuid.hyphenated().to_string()),
                max_ips: 0,
            }],
            vless_clients: vec![ServersVlessClientJson {
                uuid: uuid.hyphenated().to_string(),
                max_ips: 4,
            }],
            acl: DestinationAclJson::default(),
            trusted_proxies: vec!["127.0.0.1".to_string()],
            trust_cf_connecting_ip: false,
            skip_dns_acl: false,
            idle_timeout_secs: None,
            max_sessions: None,
            max_global_buf_bytes: None,
        }
        .into_runtime()
        .unwrap();

        let merged = merge_vless_fp_guard_specs(&vless_cfg.clients, &fp_cfg).unwrap();
        guard.sync_clients(&merged);
        let vl_srv = VlessXhttpServer::new_without_guard_sync(
            Arc::clone(&egress),
            Arc::clone(&guard),
            vless_cfg,
        );
        let fp_srv =
            FpServer::new_without_guard_sync(fp_cfg, Arc::clone(&guard), Arc::clone(&egress))
                .unwrap();

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let sd = CancellationToken::new();
        let sd_run = sd.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_shared_vless_fp_listener(lis, vl_srv, fp_srv, sd_run).await;
        });

        // 1. FiniteProto request (carrying X-FP-Version + bad X-FP-Auth) must route to FpServer
        //    and respond with 401 + X-FP-Resp header!
        let mut c_fp = TcpStream::connect(addr).await.unwrap();
        c_fp.write_all(
            b"POST /cdn-bridge/fp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-FP-Version: fp/1\r\nX-FP-Auth: fp_test1:1:0123456789abcdef:deadbeef\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp_fp = String::new();
        c_fp.read_to_string(&mut resp_fp).await.unwrap();
        assert!(
            resp_fp.starts_with("HTTP/1.1 401 Unauthorized") && resp_fp.contains("X-FP-Resp:"),
            "expected FiniteProto 401 + X-FP-Resp, got: {resp_fp}"
        );

        // 2. Plain XHTTP request without X-FP-* headers must route to VlessXhttpServer!
        let mut c_vl = TcpStream::connect(addr).await.unwrap();
        c_vl.write_all(
            b"POST /cdn-bridge/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 18\r\nConnection: close\r\n\r\n\x00\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x00",
        )
        .await
        .unwrap();
        let mut resp_vl = String::new();
        c_vl.read_to_string(&mut resp_vl).await.unwrap();
        assert!(
            resp_vl.starts_with("HTTP/1.1 403 Forbidden") && !resp_vl.contains("X-FP-Resp:"),
            "expected VlessXhttpServer 403 Unauthorized response, got: {resp_vl}"
        );

        sd.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn phase6_reload_state_hot_reloads_reality_tgweb_and_shared_fp() {
        let dir = std::env::temp_dir().join(format!("awgm-p6-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("servers.json");

        let v1 = r#"{
            "telegram": {
                "users": [
                    { "id": "alice", "secret": "00112233445566778899aabbccddeeff", "allow_web": true, "max_ips": 2 }
                ]
            },
            "tg_web": {
                "listen": "127.0.0.1:0",
                "admin_listen": "127.0.0.1:0",
                "public_hostname": "tg.example.com",
                "token_key": "1111111111111111111111111111111111111111111111111111111111111111",
                "profiles": [
                    { "name": "alice", "user_id": "alice", "secret": "00112233445566778899aabbccddeeff", "carrier_mode": "https" }
                ]
            },
            "reality": {
                "listen": "127.0.0.1:0",
                "private_key": "3333333333333333333333333333333333333333333333333333333333333333",
                "short_ids": ["a1b2c3d4"],
                "dest": "www.microsoft.com:443",
                "clients": [{ "uuid": "11111111-1111-1111-1111-111111111111", "max_ips": 2 }]
            }
        }"#;
        std::fs::write(&cfg_path, v1).unwrap();
        let parsed = load_servers_config_file(&cfg_path, None).unwrap();

        let tg_parsed = parsed.telegram.unwrap();
        let tg_guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let tg_ob = SwappableOutbound::new(
            "tg",
            build_egress_outbound("tg", &tg_parsed.egress).unwrap(),
        );
        let tg_srv = TelegramProxyServer::new(
            Arc::clone(&tg_ob) as OutboundRef,
            Arc::clone(&tg_guard),
            tg_parsed.config,
        );
        let tw_parsed = parsed.tg_web.into_iter().next().unwrap();
        let tw_cfg = tw_parsed.into_runtime_config(Some(&tg_srv)).unwrap();
        let tw_srv = TgWebProxyServer::new(tw_cfg, Some(Arc::clone(&tg_guard))).unwrap();

        let r_parsed = parsed.reality.unwrap();
        let r_guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let r_ob = SwappableOutbound::new(
            "reality",
            build_egress_outbound("reality", &r_parsed.egress).unwrap(),
        );
        let r_srv = RealityVlessServer::new(
            r_parsed.config,
            Arc::clone(&r_guard),
            Arc::clone(&r_ob) as OutboundRef,
        )
        .unwrap();

        let mut rs = ReloadState {
            config_path: cfg_path.clone(),
            env_token: None,
            bindings: parsed.bindings,
            ctrl_token: None,
            tg: Some((tg_srv, Arc::clone(&tg_guard), tg_ob)),
            tg_web: vec![tw_srv],
            tg_web_standalone_guard: None,
            vless: None,
            reality: Some((r_srv, Arc::clone(&r_guard), r_ob)),
            finiteproto: None,
        };

        // Hot-reload adds bob to telegram + tg_web and a 2nd client to reality without restart
        let v2 = r#"{
            "telegram": {
                "users": [
                    { "id": "alice", "secret": "00112233445566778899aabbccddeeff", "allow_web": true, "max_ips": 2 },
                    { "id": "bob", "secret": "ffeeddccbbaa99887766554433221100", "allow_web": true, "max_ips": 1 }
                ]
            },
            "tg_web": {
                "listen": "127.0.0.1:0",
                "admin_listen": "127.0.0.1:0",
                "public_hostname": "tg.example.com",
                "token_key": "1111111111111111111111111111111111111111111111111111111111111111",
                "profiles": [
                    { "name": "alice", "user_id": "alice", "secret": "00112233445566778899aabbccddeeff", "carrier_mode": "https" },
                    { "name": "bob", "user_id": "bob", "secret": "ffeeddccbbaa99887766554433221100", "carrier_mode": "websocket" }
                ]
            },
            "reality": {
                "listen": "127.0.0.1:0",
                "private_key": "3333333333333333333333333333333333333333333333333333333333333333",
                "short_ids": ["a1b2c3d4", "deadbeef"],
                "dest": "www.apple.com:443",
                "clients": [
                    { "uuid": "11111111-1111-1111-1111-111111111111", "max_ips": 2, "blocked": true },
                    { "uuid": "22222222-2222-2222-2222-222222222222", "max_ips": 4 }
                ]
            }
        }"#;
        std::fs::write(&cfg_path, v2).unwrap();
        rs.reload()
            .expect("hot-reload of reality + tg_web must succeed");
        assert_eq!(tg_guard.snapshot_stats().len(), 2);
        let r_snaps = r_guard.snapshot_stats();
        assert_eq!(r_snaps.len(), 2);
        assert!(
            r_snaps
                .iter()
                .find(|s| s.id == "11111111-1111-1111-1111-111111111111")
                .unwrap()
                .blocked
        );

        // Changing tg_web.public_hostname must require restart!
        let v3 = v2.replace("tg.example.com", "other.example.com");
        std::fs::write(&cfg_path, v3).unwrap();
        let err = rs.reload().unwrap_err();
        assert!(
            err.to_string().contains("restart required"),
            "expected restart required, got: {err:#}"
        );

        // Equivalent canonical tg_web forms (limits: {}, timeouts: {}, cover_mode: "builtin")
        // must NOT trigger a false "restart required".
        let v2_equiv = r#"{
            "telegram": {
                "users": [
                    { "id": "alice", "secret": "00112233445566778899aabbccddeeff", "allow_web": true, "max_ips": 2 }
                ]
            },
            "tg_web": {
                "listen": "127.0.0.1:0",
                "admin_listen": "127.0.0.1:0",
                "public_hostname": "tg.example.com",
                "cover_mode": "BUILTIN",
                "limits": {},
                "timeouts": {},
                "token_key": "1111111111111111111111111111111111111111111111111111111111111111",
                "profiles": [
                    { "name": "alice", "user_id": "alice", "secret": "00112233445566778899aabbccddeeff", "carrier_mode": "https" }
                ]
            },
            "reality": {
                "listen": "127.0.0.1:0",
                "private_key": "3333333333333333333333333333333333333333333333333333333333333333",
                "short_ids": ["a1b2c3d4"],
                "dest": "www.apple.com:443",
                "clients": [
                    { "uuid": "11111111-1111-1111-1111-111111111111", "max_ips": 2 }
                ]
            }
        }"#;
        std::fs::write(&cfg_path, v2_equiv).unwrap();
        rs.reload().expect(
            "canonical-equivalent limits/timeouts/cover_mode must hot-reload without restart",
        );

        // Changing token_key, limits, timeouts, or reality.max_concurrent_conns MUST require restart.
        for drift_case in [
            v2.replace(
                "1111111111111111111111111111111111111111111111111111111111111111",
                "2222222222222222222222222222222222222222222222222222222222222222",
            ),
            v2.replace(
                "\"public_hostname\": \"tg.example.com\",",
                "\"public_hostname\": \"tg.example.com\", \"limits\": {\"max_sessions_global\": 64},",
            ),
            v2.replace(
                "\"public_hostname\": \"tg.example.com\",",
                "\"public_hostname\": \"tg.example.com\", \"timeouts\": {\"long_poll_secs\": 15},",
            ),
            v2.replace(
                "\"dest\": \"www.apple.com:443\",",
                "\"dest\": \"www.apple.com:443\", \"max_concurrent_conns\": 64,",
            ),
        ] {
            std::fs::write(&cfg_path, &drift_case).unwrap();
            let err = rs.reload().unwrap_err();
            assert!(
                err.to_string().contains("restart required"),
                "expected restart required for static binding drift, got: {err:#}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shared_vless_fp_keepalive_reuses_socket_for_vless_and_returns_431_on_oversized_head() {
        let uuid = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let egress: OutboundRef = Arc::new(DirectOutbound::new(
            "test-direct".to_string(),
            DialOptions::default(),
        ));
        let vless_cfg = VlessXhttpConfig {
            path_prefixes: vec!["/cdn-bridge/".to_string()],
            clients: vec![VlessClientSpec { uuid, max_ips: 4 }],
            ..Default::default()
        };
        let fp_cfg = FpServerJsonConfig {
            listen: None,
            path_prefixes: vec!["/cdn-bridge".to_string()],
            credentials: vec![FpCredentialJson {
                client_id: "fp_test1".to_string(),
                secret_hex: "44".repeat(32),
                owner_uuid: Some(uuid.hyphenated().to_string()),
                max_ips: 0,
            }],
            vless_clients: vec![ServersVlessClientJson {
                uuid: uuid.hyphenated().to_string(),
                max_ips: 4,
            }],
            acl: DestinationAclJson::default(),
            trusted_proxies: vec!["127.0.0.1".to_string()],
            trust_cf_connecting_ip: false,
            skip_dns_acl: false,
            idle_timeout_secs: None,
            max_sessions: None,
            max_global_buf_bytes: None,
        }
        .into_runtime()
        .unwrap();

        let merged = merge_vless_fp_guard_specs(&vless_cfg.clients, &fp_cfg).unwrap();
        guard.sync_clients(&merged);
        let vl_srv = VlessXhttpServer::new_without_guard_sync(
            Arc::clone(&egress),
            Arc::clone(&guard),
            vless_cfg,
        );
        let fp_srv =
            FpServer::new_without_guard_sync(fp_cfg, Arc::clone(&guard), Arc::clone(&egress))
                .unwrap();

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let sd = CancellationToken::new();
        let sd_run = sd.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_shared_vless_fp_listener(lis, vl_srv, fp_srv, sd_run).await;
        });

        // 1. Keep-alive connection reuse: send FP request (Connection: keep-alive) then VLESS
        //    XHTTP request over the EXACT SAME TCP connection (reverse-proxy pooling scenario).
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(
            b"POST /cdn-bridge/fp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-FP-Version: fp/1\r\nX-FP-Auth: fp_test1:1:0123456789abcdef:deadbeef\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp1 = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = timeout(Duration::from_secs(2), conn.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "keep-alive FP socket closed unexpectedly");
            resp1.extend_from_slice(&tmp[..n]);
            if find_http_head_end(&resp1).is_some() {
                break;
            }
        }
        let resp1_s = String::from_utf8_lossy(&resp1);
        assert!(
            resp1_s.starts_with("HTTP/1.1 401 Unauthorized") && resp1_s.contains("X-FP-Resp:"),
            "expected keep-alive FP 401 + X-FP-Resp, got: {resp1_s}"
        );

        // Now send a VLESS XHTTP request on the SAME keep-alive TCP socket!
        conn.write_all(
            b"POST /cdn-bridge/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 18\r\nConnection: close\r\n\r\n\x00\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x00",
        )
        .await
        .unwrap();
        let mut resp2 = String::new();
        timeout(Duration::from_secs(2), conn.read_to_string(&mut resp2))
            .await
            .unwrap()
            .unwrap();
        assert!(
            resp2.starts_with("HTTP/1.1 403 Forbidden") && !resp2.contains("X-FP-Resp:"),
            "expected VlessXhttpServer 403 on reused keep-alive socket, got: {resp2}"
        );

        // 2. Oversized HTTP header (>= 64 KiB without header terminator) returns 431.
        let mut big_conn = TcpStream::connect(addr).await.unwrap();
        let mut oversized = Vec::with_capacity(SHARED_HTTP_HEAD_MAX_BYTES);
        oversized.extend_from_slice(b"GET /cdn-bridge/ HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ");
        oversized.resize(SHARED_HTTP_HEAD_MAX_BYTES, b'a');
        big_conn.write_all(&oversized).await.unwrap();
        let mut resp431 = String::new();
        timeout(
            Duration::from_secs(2),
            big_conn.read_to_string(&mut resp431),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            resp431.starts_with("HTTP/1.1 431"),
            "expected 431 on oversized HTTP headers, got: {resp431}"
        );

        // 3. Single-write pipelining (FP keep-alive + VLESS XHTTP in one write) preserves all bytes.
        let mut pipe_conn = TcpStream::connect(addr).await.unwrap();
        let mut pipelined = Vec::new();
        pipelined.extend_from_slice(
            b"POST /cdn-bridge/fp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-FP-Version: fp/1\r\nX-FP-Auth: fp_test1:1:0123456789abcdef:deadbeef\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
        );
        pipelined.extend_from_slice(
            b"POST /cdn-bridge/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 18\r\nConnection: close\r\n\r\n\x00\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x00",
        );
        pipe_conn.write_all(&pipelined).await.unwrap();
        let mut pipe_resp = String::new();
        timeout(
            Duration::from_secs(2),
            pipe_conn.read_to_string(&mut pipe_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            pipe_resp.starts_with("HTTP/1.1 401 Unauthorized")
                && pipe_resp.contains("X-FP-Resp:")
                && pipe_resp.contains("HTTP/1.1 403 Forbidden"),
            "expected both FP 401 and pipelined VLESS 403 responses, got: {pipe_resp}"
        );

        // 4. More than SHARED_HTTP_MAX_HEAD_PEEK idle keep-alive FP connections must NOT
        //    starve `head_peek_sem` or block subsequent VLESS requests!
        let mut idle_conns = Vec::with_capacity(SHARED_HTTP_MAX_HEAD_PEEK + 8);
        for _ in 0..(SHARED_HTTP_MAX_HEAD_PEEK + 8) {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-FP-Version: fp/1\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
            let mut rbuf = Vec::new();
            let mut b = [0u8; 512];
            loop {
                let n = timeout(Duration::from_secs(2), c.read(&mut b))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(n > 0);
                rbuf.extend_from_slice(&b[..n]);
                if find_http_head_end(&rbuf).is_some() {
                    break;
                }
            }
            idle_conns.push(c);
        }
        // Now send a brand-new fragmented VLESS request (forcing `read_remaining_shared_http_head`
        // to acquire `head_peek_sem`) while all idle keep-alive sockets remain open.
        let mut fresh_vl = TcpStream::connect(addr).await.unwrap();
        fresh_vl
            .write_all(b"POST /cdn-bridge/ HTTP/1.1\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        fresh_vl
            .write_all(
                b"Host: 127.0.0.1\r\nContent-Length: 18\r\nConnection: close\r\n\r\n\x00\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x99\x00",
            )
            .await
            .unwrap();
        let mut fresh_resp = String::new();
        timeout(
            Duration::from_secs(2),
            fresh_vl.read_to_string(&mut fresh_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            fresh_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "idle keep-alive sockets must not starve head_peek_sem, got: {fresh_resp}"
        );
        drop(idle_conns);

        sd.cancel();
        let _ = srv_task.await;
    }

    #[test]
    fn shared_vless_fp_reload_kicks_removed_vless_without_killing_fp_and_enforces_strict_max_ips() {
        use awgm_servers::guard::ConnKind;

        let u1 = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let u1_id = u1.hyphenated().to_string();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let egress: OutboundRef = Arc::new(DirectOutbound::new(
            "test-direct".to_string(),
            DialOptions::default(),
        ));

        let vl_cfg = VlessXhttpConfig {
            path_prefixes: vec!["/xhttp/".to_string()],
            clients: vec![VlessClientSpec {
                uuid: u1,
                max_ips: 0, // unlimited on VLESS
            }],
            ..Default::default()
        };
        let fp_cfg = FpServerJsonConfig {
            listen: None,
            path_prefixes: vec!["/xhttp".to_string()],
            credentials: vec![FpCredentialJson {
                client_id: "fp_u1".to_string(),
                secret_hex: "55".repeat(32),
                owner_uuid: Some(u1_id.clone()),
                max_ips: 2, // stricter limit on FP must win!
            }],
            vless_clients: vec![ServersVlessClientJson {
                uuid: u1_id.clone(),
                max_ips: 5,
            }],
            acl: DestinationAclJson::default(),
            trusted_proxies: vec![],
            trust_cf_connecting_ip: false,
            skip_dns_acl: false,
            idle_timeout_secs: None,
            max_sessions: None,
            max_global_buf_bytes: None,
        }
        .into_runtime()
        .unwrap();

        let merged = merge_vless_fp_guard_specs(&vl_cfg.clients, &fp_cfg).unwrap();
        assert_eq!(merged.len(), 1);
        assert_eq!(
            merged[0].max_ips, 2,
            "strictest positive max_ips across VLESS and FP must win"
        );
        guard.sync_clients(&merged);

        let vl_srv = VlessXhttpServer::new_without_guard_sync(
            Arc::clone(&egress),
            Arc::clone(&guard),
            vl_cfg,
        );
        let direct_lease = guard
            .acquire(&u1_id, "203.0.113.10", ConnKind::Direct)
            .unwrap();
        let web_lease = guard
            .acquire(&u1_id, "203.0.113.10", ConnKind::Web)
            .unwrap();

        // Reload VLESS removing u1 while u1 remains in shared guard via FiniteProto:
        // VLESS Direct lease MUST be cancelled, while FP Web lease stays alive.
        vl_srv.reload_config_without_guard_sync(VlessXhttpConfig {
            path_prefixes: vec!["/xhttp/".to_string()],
            clients: vec![],
            ..Default::default()
        });
        assert!(
            direct_lease.cancel_token().is_cancelled(),
            "removed VLESS client Direct lease must be kicked even when shared guard keeps client for FP"
        );
        assert!(
            !web_lease.cancel_token().is_cancelled(),
            "FP Web lease must NOT be kicked when only VLESS removes the client"
        );
    }

    #[test]
    fn phase6_security_guards_admin_loopback_cover_selfloop_fp_uuid_and_debug_redaction() {
        // 1. Non-loopback tg_web.admin_listen is rejected.
        let bad_admin: ServersDaemonConfig = serde_json::from_str(
            r#"{
                "tg_web": {
                    "listen": "127.0.0.1:8084",
                    "admin_listen": "0.0.0.0:8086",
                    "public_hostname": "tg.example.com",
                    "profiles": [
                        { "name": "p1", "secret": "00112233445566778899aabbccddeeff", "backend_addr": "127.0.0.1:8443" }
                    ]
                }
            }"#,
        )
        .unwrap();
        assert!(
            validate_servers_config(bad_admin, None).is_err(),
            "non-loopback tg_web.admin_listen must be rejected"
        );

        // 2. Wildcard/dual-stack/IPv4-mapped/unspecified cover_upstream self-loops are rejected.
        for (lis, up) in [
            ("0.0.0.0:8084", "127.0.0.1:8084"),
            ("[::]:8084", "127.0.0.1:8084"),
            ("127.0.0.1:8084", "[::ffff:127.0.0.1]:8084"),
            ("0.0.0.0:8084", "[::ffff:127.0.0.1]:8084"),
            ("127.0.0.1:8084", "0.0.0.0:8084"),
            ("[::1]:8084", "[::]:8084"),
            ("127.0.0.1:8084", "0.0.0.0:8888"),
        ] {
            let bad_cover: ServersDaemonConfig = serde_json::from_str(&format!(
                r#"{{
                    "tg_web": {{
                        "listen": "{lis}",
                        "public_hostname": "tg.example.com",
                        "cover_mode": "upstream",
                        "cover_upstream": "{up}",
                        "profiles": [
                            {{ "name": "p1", "secret": "00112233445566778899aabbccddeeff", "backend_addr": "127.0.0.1:8443" }}
                        ]
                    }}
                }}"#
            ))
            .unwrap();
            assert!(
                validate_servers_config(bad_cover, None).is_err(),
                "expected cover_upstream self-loop/unspecified rejection for listen={lis} upstream={up}"
            );
        }

        // 3. Standalone FP credential with unhyphenated UUID canonicalizes identically to blocked_ids.
        let fp_cfg = FpServerJsonConfig {
            listen: None,
            path_prefixes: vec!["/fp".to_string()],
            credentials: vec![FpCredentialJson {
                client_id: "11111111222233334444555555555555".to_string(),
                secret_hex: "66".repeat(32),
                owner_uuid: None,
                max_ips: 3,
            }],
            vless_clients: vec![],
            acl: DestinationAclJson::default(),
            trusted_proxies: vec![],
            trust_cf_connecting_ip: false,
            skip_dns_acl: false,
            idle_timeout_secs: None,
            max_sessions: None,
            max_global_buf_bytes: None,
        }
        .into_runtime()
        .unwrap();
        let fp_specs = FpServer::build_guard_specs(&fp_cfg).unwrap();
        assert_eq!(fp_specs.len(), 1);
        assert_eq!(
            fp_specs[0].id,
            canonicalize_vless_or_fp_client_id("11111111222233334444555555555555").unwrap()
        );

        // 4. ControlSectionConfig and TelegramUserJson redact secrets in Debug output.
        let ctrl = ControlSectionConfig {
            listen: "127.0.0.1:9099".to_string(),
            token: "super-secret-control-token-xyz".to_string(),
            allow_non_loopback: false,
        };
        let ctrl_dbg = format!("{ctrl:?}");
        assert!(!ctrl_dbg.contains("super-secret-control-token"));
        assert!(ctrl_dbg.contains("[REDACTED]"));

        let tg_u = TelegramUserJson {
            id: "alice".to_string(),
            secret: "ee00112233445566778899aabbccddeeff".to_string(),
            allow_mtproto: true,
            allow_web: true,
            max_ips: 2,
            blocked: false,
        };
        let u_dbg = format!("{tg_u:?}");
        assert!(!u_dbg.contains("0011223344556677"));
        assert!(u_dbg.contains("[REDACTED]"));

        // 5. Listener conflict detection catches dual-stack `[::]` vs IPv4 and IPv4-mapped IPv6.
        for (a, b) in [
            ("[::]:9008", "0.0.0.0:9008"),
            ("[::]:9008", "127.0.0.1:9008"),
            ("[::ffff:127.0.0.1]:9008", "127.0.0.1:9008"),
            ("0.0.0.0:9008", "[::ffff:127.0.0.1]:9008"),
        ] {
            let conflict_cfg: ServersDaemonConfig = serde_json::from_str(&format!(
                r#"{{
                    "vless": {{ "listen": "{a}" }},
                    "reality": {{
                        "listen": "{b}",
                        "private_key": "3333333333333333333333333333333333333333333333333333333333333333",
                        "short_ids": ["a1b2c3d4"],
                        "dest": "www.microsoft.com:443"
                    }}
                }}"#
            ))
            .unwrap();
            assert!(
                validate_servers_config(conflict_cfg, None).is_err(),
                "expected listener conflict between {a} and {b}"
            );
        }
    }

    #[tokio::test]
    async fn shared_http_mux_and_fp_conn_futures_stay_compact_for_128mb_routers() {
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let egress: OutboundRef = Arc::new(DirectOutbound::new(
            "test-direct".to_string(),
            DialOptions::default(),
        ));
        let vl_srv = VlessXhttpServer::new_without_guard_sync(
            Arc::clone(&egress),
            Arc::clone(&guard),
            VlessXhttpConfig::default(),
        );
        let fp_srv = FpServer::new_without_guard_sync(
            FpServerConfig::default(),
            Arc::clone(&guard),
            Arc::clone(&egress),
        )
        .unwrap();
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let c_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (srv_stream1, peer) = lis.accept().await.unwrap();
        let _c1 = c_task.await.unwrap();
        let c_task2 = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (srv_stream2, _) = lis.accept().await.unwrap();
        let _c2 = c_task2.await.unwrap();

        let shared_fut = dispatch_shared_vless_fp_conn(
            srv_stream1,
            peer,
            vl_srv,
            Arc::clone(&fp_srv),
            Arc::new(Semaphore::new(4)),
            CancellationToken::new(),
        );
        let fp_fut = fp_srv.handle_http_conn(srv_stream2, peer, CancellationToken::new());

        let shared_sz = std::mem::size_of_val(&shared_fut);
        let fp_sz = std::mem::size_of_val(&fp_fut);
        assert!(
            shared_sz < 4096,
            "dispatch_shared_vless_fp_conn future too large for 128 MiB routers: {shared_sz} bytes"
        );
        assert!(
            fp_sz < 4096,
            "FpServer::handle_http_conn future too large for 128 MiB routers: {fp_sz} bytes"
        );
    }

    #[tokio::test]
    async fn external_tcp_tg_web_user_and_stricter_max_ips_work_alongside_telegram_on_start_and_reload()
     {
        let dir = std::env::temp_dir().join(format!("awgm-p6-ext-tgweb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("servers.json");

        // Startup: `alice` is in telegram (max_ips=0) and tg_web (max_ips=2 -> stricter wins);
        // `ext_bob` exists ONLY in tg_web with explicit external `backend_addr` (must be admitted!).
        let v1 = r#"{
            "telegram": {
                "users": [
                    { "id": "alice", "secret": "00112233445566778899aabbccddeeff", "allow_web": true, "max_ips": 0 }
                ]
            },
            "tg_web": {
                "listen": "127.0.0.1:0",
                "public_hostname": "tg.example.com",
                "token_key": "1111111111111111111111111111111111111111111111111111111111111111",
                "profiles": [
                    { "name": "alice", "user_id": "alice", "secret": "00112233445566778899aabbccddeeff", "carrier_mode": "https", "max_ips": 2 },
                    { "name": "ext_bob", "user_id": "ext_bob", "secret": "ffeeddccbbaa99887766554433221100", "carrier_mode": "https", "backend_addr": "127.0.0.1:2399", "max_ips": 1 }
                ]
            }
        }"#;
        std::fs::write(&cfg_path, v1).unwrap();
        let parsed = load_servers_config_file(&cfg_path, None).unwrap();
        let tg_parsed = parsed.telegram.unwrap();
        let tg_guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let merged = merge_telegram_tg_web_guard_specs(&tg_parsed.config.users, &parsed.tg_web);
        tg_guard.sync_clients(&merged);
        let tg_ob = SwappableOutbound::new(
            "tg",
            build_egress_outbound("tg", &tg_parsed.egress).unwrap(),
        );
        let tg_srv = TelegramProxyServer::new_without_guard_sync(
            Arc::clone(&tg_ob) as OutboundRef,
            Arc::clone(&tg_guard),
            tg_parsed.config,
        );
        let tw_parsed = parsed.tg_web.into_iter().next().unwrap();
        let tw_cfg = tw_parsed.into_runtime_config(Some(&tg_srv)).unwrap();
        let tw_srv = TgWebProxyServer::new(tw_cfg, Some(Arc::clone(&tg_guard))).unwrap();

        let snaps = tg_guard.snapshot_stats();
        let alice = snaps
            .iter()
            .find(|s| s.id == "alice")
            .expect("alice in guard");
        let bob = snaps
            .iter()
            .find(|s| s.id == "ext_bob")
            .expect("external-TCP ext_bob must be in shared guard");
        assert_eq!(
            alice.max_ips, 2,
            "stricter tg_web max_ips must win for alice"
        );
        assert_eq!(
            bob.max_ips, 1,
            "external-TCP ext_bob max_ips must be enforced"
        );
        assert!(tg_guard.is_admissible("ext_bob", "203.0.113.5").is_ok());

        let mut rs = ReloadState {
            config_path: cfg_path.clone(),
            env_token: None,
            bindings: parsed.bindings,
            ctrl_token: None,
            tg: Some((tg_srv, Arc::clone(&tg_guard), tg_ob)),
            tg_web: vec![tw_srv],
            tg_web_standalone_guard: None,
            vless: None,
            reality: None,
            finiteproto: None,
        };

        // Hot-reload adds another external-TCP user `ext_carol` and tightens `alice` to max_ips=1.
        let v2 = r#"{
            "telegram": {
                "users": [
                    { "id": "alice", "secret": "00112233445566778899aabbccddeeff", "allow_web": true, "max_ips": 4 }
                ]
            },
            "tg_web": {
                "listen": "127.0.0.1:0",
                "public_hostname": "tg.example.com",
                "token_key": "1111111111111111111111111111111111111111111111111111111111111111",
                "profiles": [
                    { "name": "alice", "user_id": "alice", "secret": "00112233445566778899aabbccddeeff", "carrier_mode": "https", "max_ips": 1 },
                    { "name": "ext_carol", "user_id": "ext_carol", "secret": "11223344556677889900aabbccddeeff", "carrier_mode": "https", "backend_addr": "127.0.0.1:2399", "max_ips": 3 }
                ]
            }
        }"#;
        std::fs::write(&cfg_path, v2).unwrap();
        rs.reload().expect("hot-reload must succeed");

        let snaps2 = tg_guard.snapshot_stats();
        assert_eq!(
            snaps2.iter().find(|s| s.id == "alice").unwrap().max_ips,
            1,
            "reloaded stricter tg_web max_ips must apply to alice"
        );
        assert_eq!(
            snaps2.iter().find(|s| s.id == "ext_carol").unwrap().max_ips,
            3,
            "reloaded external-TCP ext_carol must be registered in shared guard"
        );
        assert!(
            tg_guard.is_admissible("ext_bob", "203.0.113.5").is_err(),
            "removed external-TCP ext_bob must be dropped from shared guard on reload"
        );
        assert!(tg_guard.is_admissible("ext_carol", "203.0.113.6").is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn egress_config_validation_redaction_and_firc_dnat_parser() {
        let ok_raw = r#"{
            "vless": {
                "listen": "127.0.0.1:0",
                "allow_private": true,
                "allow_fakeip": true,
                "egress": {
                    "routing_mark": 61932,
                    "socks_addr": "127.0.0.1:1080",
                    "socks_username": "alice",
                    "socks_password": "super-secret-password",
                    "dns_server": "127.0.0.1:3553",
                    "dns_servers": ["127.0.0.1:40500"],
                    "dns_forward_port53": true,
                    "domain_strategy": "ipv4_only",
                    "bypass_lan": true,
                    "bypass_local_dns": true,
                    "sync_firc_fakeip_dnat": true
                }
            }
        }"#;
        let parsed: ServersDaemonConfig = serde_json::from_str(ok_raw).unwrap();
        let dbg = format!("{:?}", parsed.vless.as_ref().unwrap().egress);
        assert!(
            !dbg.contains("super-secret-password") && dbg.contains("[REDACTED]"),
            "socks_password must be redacted in Debug output: {dbg}"
        );
        let validated = validate_servers_config(parsed, None).unwrap();
        let vl = validated.vless.unwrap();
        assert_eq!(vl.config.resolve_opts.dns.servers.len(), 2);
        assert_eq!(
            vl.config.resolve_opts.dns_forward_port53,
            Some("127.0.0.1:3553".parse().unwrap())
        );
        assert_eq!(
            vl.config.resolve_opts.dns.strategy,
            DomainStrategy::Ipv4Only
        );
        assert!(vl.config.resolve_opts.sniff_override);

        // Invalid socks_addr, dns_server, domain_strategy must fail upfront validation.
        for bad_egress in [
            r#"{ "socks_addr": "127.0.0.1" }"#,
            r#"{ "socks_addr": "127.0.0.1:0" }"#,
            r#"{ "socks_addr": "[::1:1080" }"#,
            r#"{ "dns_server": "dns.example.com:53" }"#,
            r#"{ "dns_server": "127.0.0.1:0" }"#,
            r#"{ "dns_servers": [""] }"#,
            r#"{ "domain_strategy": "bogus_mode" }"#,
        ] {
            let raw =
                format!(r#"{{ "vless": {{ "listen": "127.0.0.1:0", "egress": {bad_egress} }} }}"#);
            let cfg: ServersDaemonConfig = serde_json::from_str(&raw).unwrap();
            assert!(
                validate_servers_config(cfg, None).is_err(),
                "expected egress {bad_egress} to be rejected"
            );
        }

        // FIRC_DNAT / FEXT_DNAT parser parity check.
        let fake_ip: Ipv4Addr = "198.18.0.42".parse().unwrap();
        let firc_rules = "\
-N FIRC_DNAT\n\
-A FIRC_DNAT -d 198.18.0.42/32 -p udp -j DNAT --to-destination 127.0.0.1:9999\n\
-A FIRC_DNAT -d 198.18.0.42/32 -p tcp -j DNAT --to-destination 127.0.0.1:12345\n";
        assert_eq!(
            parse_firc_dnat_target(firc_rules, fake_ip).as_deref(),
            Some("127.0.0.1:12345")
        );

        let fext_rules = "\
-N FEXT_DNAT\n\
-A FEXT_DNAT -d 198.18.0.42/32 -p udp -m mark --mark 0x40000000/0x40000000 -j DNAT --to-destination 127.0.0.1:12345\n\
-A FEXT_DNAT -d 198.18.0.42/32 -p tcp -m mark --mark 0x40000000/0x40000000 -j DNAT --to-destination 127.0.0.1:12345\n\
-A FEXT_DNAT -d 198.18.0.42/32 -p tcp -m mark --mark 0x40000000/0x40000000 -j DNAT --to-destination 127.0.0.1:11111\n\
-A FEXT_DNAT -d 198.18.0.42/32 -p tcp -j DNAT --to-destination 127.0.0.1:22222\n";
        let (present, stale) = parse_fext_dnat_state(fext_rules, fake_ip, "127.0.0.1:12345");
        assert!(present);
        assert_eq!(
            stale,
            vec![
                (true, "127.0.0.1:11111".to_string()),
                (false, "127.0.0.1:22222".to_string()),
            ]
        );
        // Unmarked TCP rule for same target + marked UDP rule must not trigger false already_present
        // or delete the newly inserted marked TCP rule.
        let unmarked_and_udp = "\
-A FEXT_DNAT -d 198.18.0.42/32 -p udp -m mark --mark 0x40000000/0x40000000 -j DNAT --to-destination 127.0.0.1:12345\n\
-A FEXT_DNAT -d 198.18.0.42/32 -p tcp -j DNAT --to-destination 127.0.0.1:12345\n";
        let (present2, stale2) =
            parse_fext_dnat_state(unmarked_and_udp, fake_ip, "127.0.0.1:12345");
        assert!(!present2);
        assert_eq!(stale2, vec![(false, "127.0.0.1:12345".to_string())]);
    }

    async fn spawn_mock_socks5_server(
        tcp_hits: Arc<std::sync::atomic::AtomicUsize>,
        udp_hits: Arc<std::sync::atomic::AtomicUsize>,
        domain_redirect: SocketAddr,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use std::sync::atomic::Ordering;
        use tokio::net::UdpSocket;

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut cli, _)) = lis.accept().await else {
                    break;
                };
                let tcp_hits = Arc::clone(&tcp_hits);
                let udp_hits = Arc::clone(&udp_hits);
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    if cli.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                        return;
                    }
                    let mut methods = vec![0u8; hdr[1] as usize];
                    if cli.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    if cli.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let mut req = [0u8; 4];
                    if cli.read_exact(&mut req).await.is_err() || req[0] != 0x05 {
                        return;
                    }
                    let cmd = req[1];
                    let atyp = req[3];
                    let dst: SocketAddr = match atyp {
                        0x01 => {
                            let mut b = [0u8; 6];
                            if cli.read_exact(&mut b).await.is_err() {
                                return;
                            }
                            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                            let port = u16::from_be_bytes([b[4], b[5]]);
                            SocketAddr::new(IpAddr::V4(ip), port)
                        }
                        0x03 => {
                            let mut len = [0u8; 1];
                            if cli.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let mut host = vec![0u8; len[0] as usize + 2];
                            if cli.read_exact(&mut host).await.is_err() {
                                return;
                            }
                            domain_redirect
                        }
                        _ => return,
                    };

                    if cmd == 0x01 {
                        // TCP CONNECT
                        tcp_hits.fetch_add(1, Ordering::Relaxed);
                        let Ok(mut up) = TcpStream::connect(dst).await else {
                            let _ = cli
                                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                .await;
                            return;
                        };
                        let _ = cli
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut cli, &mut up).await;
                    } else if cmd == 0x03 {
                        // UDP ASSOCIATE
                        udp_hits.fetch_add(1, Ordering::Relaxed);
                        let Ok(relay) = UdpSocket::bind("127.0.0.1:0").await else {
                            return;
                        };
                        let rport = relay.local_addr().unwrap().port();
                        let mut rep = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
                        rep.extend_from_slice(&rport.to_be_bytes());
                        if cli.write_all(&rep).await.is_err() {
                            return;
                        }
                        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                        let mut buf = [0u8; 2048];
                        if let Ok((n, client_udp)) =
                            timeout(Duration::from_secs(3), relay.recv_from(&mut buf))
                                .await
                                .unwrap_or(Err(io::Error::other("timeout")))
                            && n >= 10
                        {
                            let parsed = if buf[3] == 0x01 {
                                let dip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
                                let dport = u16::from_be_bytes([buf[8], buf[9]]);
                                Some((SocketAddr::new(IpAddr::V4(dip), dport), &buf[10..n]))
                            } else if buf[3] == 0x03 {
                                let dlen = buf[4] as usize;
                                if n >= 7 + dlen {
                                    let dport = u16::from_be_bytes([buf[5 + dlen], buf[6 + dlen]]);
                                    Some((
                                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dport),
                                        &buf[7 + dlen..n],
                                    ))
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            if let Some((target_sa, payload)) = parsed {
                                let _ = up.send_to(payload, target_sa).await;
                                let mut rbuf = [0u8; 2048];
                                if let Ok((rn, from_sa)) =
                                    timeout(Duration::from_secs(3), up.recv_from(&mut rbuf))
                                        .await
                                        .unwrap_or(Err(io::Error::other("timeout")))
                                    && let SocketAddr::V4(v4) = from_sa
                                {
                                    let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
                                    pkt.extend_from_slice(&v4.ip().octets());
                                    pkt.extend_from_slice(&v4.port().to_be_bytes());
                                    pkt.extend_from_slice(&rbuf[..rn]);
                                    let _ = relay.send_to(&pkt, client_udp).await;
                                }
                            }
                        }
                        let mut hold = [0u8; 8];
                        let _ = timeout(Duration::from_millis(200), cli.read(&mut hold)).await;
                    }
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn egress_socks5_tcp_and_udp_and_lan_bypass_end_to_end() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UdpSocket;

        // TCP echo backend
        let tcp_echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_addr = tcp_echo_lis.local_addr().unwrap();
        let tcp_echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo_lis.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // UDP echo backend
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_addr = udp_echo.local_addr().unwrap();
        let udp_echo_task = tokio::spawn(async move {
            let mut b = [0u8; 1024];
            while let Ok((n, from)) = udp_echo.recv_from(&mut b).await {
                let _ = udp_echo.send_to(&b[..n], from).await;
            }
        });

        let tcp_hits = Arc::new(AtomicUsize::new(0));
        let udp_hits = Arc::new(AtomicUsize::new(0));
        let (socks_addr, socks_task) =
            spawn_mock_socks5_server(Arc::clone(&tcp_hits), Arc::clone(&udp_hits), tcp_echo_addr)
                .await;

        // 1. SOCKS5 without bypass_lan: both TCP & UDP go through SOCKS5.
        let cfg_socks = EgressConfig {
            socks_addr: Some(socks_addr.to_string()),
            ..Default::default()
        };
        let ob = build_egress_outbound("test", &cfg_socks).unwrap();
        assert!(ob.supports_udp());
        let mut s = ob.dial_tcp(&TargetAddr::Ip(tcp_echo_addr)).await.unwrap();
        s.write_all(b"hello-socks-tcp").await.unwrap();
        let mut got = [0u8; 15];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello-socks-tcp");
        assert_eq!(tcp_hits.load(Ordering::Relaxed), 1);

        let udp_target = TargetAddr::Ip(udp_echo_addr);
        let ps = ob.dial_udp(&udp_target).await.unwrap();
        ps.send_to(b"hello-socks-udp", &udp_target).await.unwrap();
        let mut ubuf = [0u8; 64];
        let (un, _) = timeout(Duration::from_secs(3), ps.recv_from(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..un], b"hello-socks-udp");
        assert_eq!(udp_hits.load(Ordering::Relaxed), 1);

        // 2. SOCKS5 WITH bypass_lan: loopback TCP/UDP bypass SOCKS5, remote domains still use
        //    SOCKS5, and udp_multiplexes_targets() stays true via per-packet routing on a single
        //    multiplexed ServerEgressPacketStream (propagated through SwappableOutbound).
        let cfg_bypass = EgressConfig {
            socks_addr: Some(socks_addr.to_string()),
            bypass_lan: true,
            ..Default::default()
        };
        let ob_bypass = build_egress_outbound("test", &cfg_bypass).unwrap();
        let swappable = SwappableOutbound::new("test", ob_bypass);
        assert!(
            swappable.udp_multiplexes_targets(),
            "per-packet ServerEgressPacketStream preserves cross-target UDP multiplexing"
        );
        let mut lan_s = swappable
            .dial_tcp(&TargetAddr::Ip(tcp_echo_addr))
            .await
            .unwrap();
        lan_s.write_all(b"direct-lan").await.unwrap();
        let mut lgot = [0u8; 10];
        lan_s.read_exact(&mut lgot).await.unwrap();
        assert_eq!(&lgot, b"direct-lan");
        assert_eq!(
            tcp_hits.load(Ordering::Relaxed),
            1,
            "LAN loopback IP must bypass SOCKS5 when bypass_lan=true"
        );

        let mut dom_s = swappable
            .dial_tcp(&TargetAddr::Domain("remote.example.com".to_string(), 80))
            .await
            .unwrap();
        dom_s.write_all(b"via-socks").await.unwrap();
        let mut dgot = [0u8; 9];
        dom_s.read_exact(&mut dgot).await.unwrap();
        assert_eq!(&dgot, b"via-socks");
        assert_eq!(
            tcp_hits.load(Ordering::Relaxed),
            2,
            "external domain must still traverse SOCKS5 when bypass_lan=true"
        );

        // Single multiplexed UDP stream routes LAN directly and remote domain via SOCKS5.
        let mux_ps = swappable
            .dial_udp(&TargetAddr::Ip(udp_echo_addr))
            .await
            .unwrap();
        mux_ps
            .send_to(b"direct-lan-udp", &TargetAddr::Ip(udp_echo_addr))
            .await
            .unwrap();
        let (un_lan, _) = timeout(Duration::from_secs(3), mux_ps.recv_from(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..un_lan], b"direct-lan-udp");
        assert_eq!(
            udp_hits.load(Ordering::Relaxed),
            1,
            "LAN UDP must bypass SOCKS5 on multiplexed stream"
        );

        let remote_udp = TargetAddr::Domain("remote.example.com".to_string(), udp_echo_addr.port());
        mux_ps.send_to(b"via-socks-udp", &remote_udp).await.unwrap();
        let (un_rem, _) = timeout(Duration::from_secs(3), mux_ps.recv_from(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..un_rem], b"via-socks-udp");
        assert_eq!(
            udp_hits.load(Ordering::Relaxed),
            2,
            "external domain UDP must traverse SOCKS5 on the same multiplexed stream"
        );

        socks_task.abort();
        tcp_echo_task.abort();
        udp_echo_task.abort();
    }

    #[tokio::test]
    async fn egress_custom_dns_port53_forward_and_vless_hot_reload() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UdpSocket;

        // Mock custom DNS server returning 127.0.0.1 for any A query.
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_sock.local_addr().unwrap();
        let dns_hits = Arc::new(AtomicUsize::new(0));
        let dns_hits_bg = Arc::clone(&dns_hits);
        let dns_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = dns_sock.recv_from(&mut buf).await {
                if n < 12 {
                    continue;
                }
                dns_hits_bg.fetch_add(1, Ordering::Relaxed);
                let mut resp = Vec::with_capacity(n + 16);
                resp.extend_from_slice(&buf[..2]); // TxID
                resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1
                resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                resp.extend_from_slice(&buf[12..n]);
                resp.extend_from_slice(&[
                    0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 127, 0,
                    0, 1,
                ]);
                let _ = dns_sock.send_to(&resp, from).await;
            }
        });

        // TCP echo backend
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_lis.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_lis.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("awgm-egress-dns-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("servers.json");
        let uuid_str = "11111111-1111-1111-1111-111111111111";
        let uuid = Uuid::parse_str(uuid_str).unwrap();

        let v1 = format!(
            r#"{{
                "vless": {{
                    "listen": "127.0.0.1:0",
                    "path_prefixes": ["/xhttp/"],
                    "allow_private": true,
                    "clients": [{{ "uuid": "{uuid_str}", "max_ips": 4 }}],
                    "egress": {{
                        "dns_server": "{dns_addr}",
                        "dns_forward_port53": true,
                        "domain_strategy": "ipv4_only",
                        "bypass_lan": true
                    }}
                }}
            }}"#
        );
        std::fs::write(&cfg_path, &v1).unwrap();
        let parsed = load_servers_config_file(&cfg_path, None).unwrap();
        let vl = parsed.vless.unwrap();
        let guard = ServerClientGuard::new(DEFAULT_EVICT_COOLDOWN);
        let egress =
            SwappableOutbound::new("vless", build_egress_outbound("vless", &vl.egress).unwrap());
        let srv = VlessXhttpServer::new(
            Arc::clone(&egress) as OutboundRef,
            Arc::clone(&guard),
            vl.config,
        );

        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = lis.local_addr().unwrap();
        let sd = CancellationToken::new();
        let sd_run = sd.clone();
        let srv_run = Arc::clone(&srv);
        let srv_task = tokio::spawn(async move {
            let _ = srv_run.serve_listener(lis, sd_run).await;
        });

        // 1. VLESS XHTTP TCP to custom domain "custom.test" resolves through mock custom DNS -> 127.0.0.1.
        {
            let mut body = vec![0x00];
            body.extend_from_slice(uuid.as_bytes());
            body.push(0x00); // addons_len
            body.push(0x01); // TCP
            body.extend_from_slice(&echo_port.to_be_bytes());
            body.push(0x02); // DOMAIN
            body.push(11);
            body.extend_from_slice(b"custom.test");
            body.extend_from_slice(b"DNS-OK");

            let mut cli = TcpStream::connect(srv_addr).await.unwrap();
            let req = format!(
                "POST /xhttp/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            cli.write_all(req.as_bytes()).await.unwrap();
            cli.write_all(&body).await.unwrap();
            cli.flush().await.unwrap();

            let mut raw = Vec::new();
            let mut tmp = [0u8; 512];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                let n = timeout(Duration::from_secs(2), cli.read(&mut tmp))
                    .await
                    .unwrap()
                    .unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if raw.windows(6).any(|w| w == b"DNS-OK") {
                    break;
                }
            }
            assert!(
                raw.windows(6).any(|w| w == b"DNS-OK"),
                "expected custom DNS TCP echo 'DNS-OK', got: {:?}",
                String::from_utf8_lossy(&raw)
            );
            assert!(
                dns_hits.load(Ordering::Relaxed) >= 1,
                "custom DNS server must have been queried"
            );
        }

        // 2. VLESS XHTTP UDP targeting 8.8.8.8:53 must forward directly to mock custom DNS server!
        {
            let hits_before = dns_hits.load(Ordering::Relaxed);
            // Minimal valid DNS A query for "a.test"
            let dns_query: [u8; 24] = [
                0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'a',
                0x04, b't', b'e', b's', b't', 0x00, 0x00, 0x01, 0x00, 0x01,
            ];
            let mut body = vec![0x00];
            body.extend_from_slice(uuid.as_bytes());
            body.push(0x00); // addons
            body.push(0x02); // UDP
            body.extend_from_slice(&53u16.to_be_bytes());
            body.push(0x01); // IPv4
            body.extend_from_slice(&[8, 8, 8, 8]);
            body.extend_from_slice(&(dns_query.len() as u16).to_be_bytes());
            body.extend_from_slice(&dns_query);

            let mut cli = TcpStream::connect(srv_addr).await.unwrap();
            let req = format!(
                "POST /xhttp/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            cli.write_all(req.as_bytes()).await.unwrap();
            cli.write_all(&body).await.unwrap();
            cli.flush().await.unwrap();

            let mut raw = Vec::new();
            let mut tmp = [0u8; 512];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                let n = timeout(Duration::from_secs(2), cli.read(&mut tmp))
                    .await
                    .unwrap()
                    .unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if raw.windows(2).any(|w| w == [0xab, 0xcd]) {
                    break;
                }
            }
            assert!(
                raw.windows(2).any(|w| w == [0xab, 0xcd]),
                "port-53 UDP query must be forwarded to custom DNS proxy"
            );
            assert!(
                dns_hits.load(Ordering::Relaxed) > hits_before,
                "custom DNS proxy must receive forwarded port-53 query"
            );
        }

        // 3. Hot-reload swapping egress to SOCKS5 without restart must succeed!
        let mut rs = ReloadState {
            config_path: cfg_path.clone(),
            env_token: None,
            bindings: parsed.bindings,
            ctrl_token: None,
            tg: None,
            tg_web: Vec::new(),
            tg_web_standalone_guard: None,
            vless: Some((Arc::clone(&srv), Arc::clone(&guard), Arc::clone(&egress))),
            reality: None,
            finiteproto: None,
        };
        let v2 = format!(
            r#"{{
                "vless": {{
                    "listen": "127.0.0.1:0",
                    "path_prefixes": ["/xhttp/"],
                    "allow_private": false,
                    "clients": [{{ "uuid": "{uuid_str}", "max_ips": 4 }}],
                    "egress": {{
                        "socks_addr": "127.0.0.1:1080",
                        "bypass_lan": false
                    }}
                }}
            }}"#
        );
        std::fs::write(&cfg_path, &v2).unwrap();
        rs.reload()
            .expect("hot-reload switching egress to SOCKS5 must succeed");
        assert_eq!(egress.current().kind(), "Socks5");

        sd.cancel();
        let _ = srv_task.await;
        dns_task.abort();
        echo_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn egress_multitarget_udp_mux_and_socks_sniff_and_large_iptables_capture() {
        use tokio::net::UdpSocket;
        use tokio::time::timeout;

        // 1. SOCKS5 egress enables SNI/Host sniffing parity.
        let socks_cfg = EgressConfig {
            socks_addr: Some("127.0.0.1:1080".to_string()),
            ..Default::default()
        };
        let socks_opts = validate_egress_config(&socks_cfg, "vless").unwrap();
        assert!(
            socks_opts.sniff_override,
            "SOCKS5 egress must enable sniff_override"
        );

        // 2. ServerEgressOutbound preserves multi-target UDP multiplexing (XUDP) even when
        //    both `dns_forward_port53` and `bypass_lan` are enabled, and rewrites forwarded
        //    port-53 reply sources back to the original client destination.
        let fake_dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fake_dns_addr = fake_dns.local_addr().unwrap();
        let dns_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = fake_dns.recv_from(&mut buf).await
                && n >= 2
            {
                let mut resp = vec![buf[0], buf[1], 0x81, 0x80];
                resp.extend_from_slice(b"dns-ok");
                let _ = fake_dns.send_to(&resp, peer).await;
            }
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_addr = udp_echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        let egress_cfg = EgressConfig {
            dns_server: Some(fake_dns_addr.to_string()),
            dns_forward_port53: true,
            bypass_lan: true,
            ..Default::default()
        };
        let ob = build_egress_outbound("reality", &egress_cfg).unwrap();
        assert!(
            ob.udp_multiplexes_targets(),
            "ServerEgressOutbound must keep udp_multiplexes_targets()=true for REALITY XUDP"
        );

        let pkt = ob.dial_udp(&TargetAddr::Ip(udp_echo_addr)).await.unwrap();
        // Send to LAN echo target AND to 8.8.8.8:53 on the SAME PacketStream.
        pkt.send_to(b"lan-ping", &TargetAddr::Ip(udp_echo_addr))
            .await
            .unwrap();
        let dns_dst = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53));
        pkt.send_to(&[0x42, 0x99, 0x01, 0x00], &dns_dst)
            .await
            .unwrap();

        let mut got_lan = false;
        let mut got_dns = false;
        let mut rbuf = [0u8; 512];
        for _ in 0..2 {
            let (n, src) = timeout(Duration::from_secs(3), pkt.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
            if src == TargetAddr::Ip(udp_echo_addr) && &rbuf[..n] == b"lan-ping" {
                got_lan = true;
            } else if src == dns_dst && &rbuf[..n] == b"\x42\x99\x81\x80dns-ok" {
                got_dns = true;
            }
        }
        assert!(
            got_lan,
            "must receive LAN UDP echo reply on multiplexed stream"
        );
        assert!(
            got_dns,
            "must receive forwarded port-53 reply with source translated back to 8.8.8.8:53"
        );
        dns_task.abort();
        echo_task.abort();

        // 3. Large (>128 KiB) iptables output must drain cleanly without SIGPIPE and still match tail rules.
        #[cfg(target_os = "linux")]
        {
            let script = "i=0; while [ $i -lt 2200 ]; do printf -- '-A FIRC_DNAT -d 198.18.1.%d/32 -p tcp -j DNAT --to-destination 93.184.216.34\\n' $((i % 250)); i=$((i+1)); done; printf -- '-A FIRC_DNAT -d 198.18.0.77/32 -p tcp -j DNAT --to-destination 1.2.3.4\\n'";
            let captured =
                run_iptables_capture("/bin/sh", &["-c", script], true, Some("198.18.0.77/32"))
                    .expect("large iptables output must not fail with SIGPIPE");
            assert_eq!(
                parse_firc_dnat_target(&captured, Ipv4Addr::new(198, 18, 0, 77)).as_deref(),
                Some("1.2.3.4")
            );
        }

        // 4. FircFakeIpDnatSync::invalidate must only invalidate the target FakeIP, preserving others.
        let dnat = FircFakeIpDnatSync::new();
        let ip_a = Ipv4Addr::new(198, 18, 0, 10);
        let ip_b = Ipv4Addr::new(198, 18, 0, 11);
        {
            let mut st = dnat.cache.lock().unwrap();
            st.entries.insert(
                ip_a,
                DnatEntry {
                    generation: 0,
                    synced_at: Some(Instant::now()),
                },
            );
            st.entries.insert(
                ip_b,
                DnatEntry {
                    generation: 0,
                    synced_at: Some(Instant::now()),
                },
            );
        }
        assert!(dnat.is_fresh(ip_a));
        assert!(dnat.is_fresh(ip_b));
        dnat.invalidate(ip_a);
        assert!(!dnat.is_fresh(ip_a));
        assert!(
            dnat.is_fresh(ip_b),
            "invalidating one FakeIP must not evict unrelated healthy FakeIP DNAT entries"
        );
        // Eviction under capacity pressure must advance evict_epoch to prevent ABA races.
        let epoch_before = dnat.cache.lock().unwrap().evict_epoch;
        {
            let mut st = dnat.cache.lock().unwrap();
            for i in 0..DNAT_CACHE_MAX {
                let ip = Ipv4Addr::new(198, 18, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
                st.entries.insert(
                    ip,
                    DnatEntry {
                        generation: 1,
                        synced_at: None,
                    },
                );
            }
        }
        dnat.invalidate(Ipv4Addr::new(198, 18, 255, 250));
        assert_ne!(
            dnat.cache.lock().unwrap().evict_epoch,
            epoch_before,
            "eviction during invalidate must advance evict_epoch"
        );
    }
}
