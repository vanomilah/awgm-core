//! Declarative JSON configuration schemas and strict validators for all native
//! server protocols in `awgm-servers` (`reality_server`, `tg_web`, `fp_server`).

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::acl::DestinationAcl;
use crate::fp_server::{
    FP_MAX_GLOBAL_BUF, FP_MAX_SESSIONS, FpCredential, FpServerConfig, parse_fp_secret_hex,
    validate_fp_config,
};
use crate::reality_server::{RealityServerConfig, parse_reality_short_id};
use crate::tg_mtproto::TelegramProxyServer;
use crate::tg_web::{
    CarrierMode, PublicCoverMode, TgWebBackend, TgWebConfig, TgWebLimits, TgWebProfile,
    TgWebTimeouts, TokenSigner, decode_profile_secret, default_trusted_proxies, validate_base_path,
    validate_public_hostname,
};
use crate::util::{SecretKey32, TargetResolveOptions};
use crate::vless::VlessClientSpec;

fn default_true() -> bool {
    true
}

/// JSON representation of an authorized VLESS client.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VlessClientJson {
    pub uuid: String,
    #[serde(default)]
    pub max_ips: u32,
}

impl VlessClientJson {
    pub fn into_spec(self) -> Result<VlessClientSpec> {
        let uuid = Uuid::parse_str(self.uuid.trim())
            .with_context(|| format!("invalid VLESS client UUID '{}'", self.uuid))?;
        Ok(VlessClientSpec {
            uuid,
            max_ips: self.max_ips,
        })
    }
}

/// JSON representation of [`DestinationAcl`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DestinationAclJson {
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub allow_fakeip: bool,
}

impl From<DestinationAclJson> for DestinationAcl {
    fn from(j: DestinationAclJson) -> Self {
        Self {
            allow_private: j.allow_private,
            allow_fakeip: j.allow_fakeip,
        }
    }
}

/// Decode a 32-byte key encoded as 64 hex chars or standard/URL-safe base64 (with or without padding).
pub fn decode_key32(raw: &str) -> Result<SecretKey32> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("32-byte key must not be empty");
    }
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let v = Zeroizing::new(hex::decode(s).context("invalid 32-byte hex key")?);
        let arr: [u8; 32] = v
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("key must be 32 bytes"))?;
        return Ok(SecretKey32::new(arr));
    }
    for engine in [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD_NO_PAD, &STANDARD] {
        if let Ok(v) = engine.decode(s) {
            let v = Zeroizing::new(v);
            if v.len() == 32 {
                let arr: [u8; 32] = v.as_slice().try_into().unwrap();
                return Ok(SecretKey32::new(arr));
            }
        }
    }
    bail!("key must be 32 bytes encoded as 64-char hex or base64/base64url")
}

/// Parse a `MAJOR.MINOR.PATCH` REALITY client version string (e.g. `"1.8.0"`).
pub fn parse_reality_version(raw: &str) -> Result<[u8; 3]> {
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.len() != 3 {
        bail!("REALITY version must be MAJOR.MINOR.PATCH, got '{raw}'");
    }
    let maj = parts[0]
        .parse::<u8>()
        .with_context(|| format!("invalid major version in '{raw}'"))?;
    let min = parts[1]
        .parse::<u8>()
        .with_context(|| format!("invalid minor version in '{raw}'"))?;
    let pat = parts[2]
        .parse::<u8>()
        .with_context(|| format!("invalid patch version in '{raw}'"))?;
    Ok([maj, min, pat])
}

/// Declarative JSON config for [`crate::reality_server::RealityVlessServer`].
#[derive(Clone, Serialize, Deserialize)]
pub struct RealityServerJsonConfig {
    #[serde(default)]
    pub listen: Option<String>,
    /// 32-byte X25519 private key (base64url, base64, or 64-char hex).
    pub private_key: String,
    #[serde(default)]
    pub short_ids: Vec<String>,
    #[serde(default)]
    pub server_names: Vec<String>,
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
    pub acl: DestinationAclJson,
    #[serde(default)]
    pub skip_dns_acl: bool,
    #[serde(default)]
    pub max_concurrent_conns: Option<usize>,
}

impl fmt::Debug for RealityServerJsonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityServerJsonConfig")
            .field("listen", &self.listen)
            .field("private_key", &"[REDACTED]")
            .field("short_ids", &self.short_ids)
            .field("server_names", &self.server_names)
            .field("dest", &self.dest)
            .field("max_time_diff_secs", &self.max_time_diff_secs)
            .field("min_client_ver", &self.min_client_ver)
            .field("max_client_ver", &self.max_client_ver)
            .field("allow_vision", &self.allow_vision)
            .field("reject_udp_443", &self.reject_udp_443)
            .field("clients", &self.clients)
            .field("acl", &self.acl)
            .field("skip_dns_acl", &self.skip_dns_acl)
            .field("max_concurrent_conns", &self.max_concurrent_conns)
            .finish()
    }
}

impl Drop for RealityServerJsonConfig {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

impl RealityServerJsonConfig {
    pub fn into_runtime(mut self) -> Result<RealityServerConfig> {
        let private_key = decode_key32(&self.private_key).context("reality private_key")?;
        let mut short_ids = Vec::with_capacity(self.short_ids.len());
        for s in &self.short_ids {
            short_ids.push(parse_reality_short_id(s)?);
        }
        let min_client_ver = match self.min_client_ver.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(parse_reality_version(s)?),
            _ => None,
        };
        let max_client_ver = match self.max_client_ver.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(parse_reality_version(s)?),
            _ => None,
        };
        let raw_clients = std::mem::take(&mut self.clients);
        let mut clients = Vec::with_capacity(raw_clients.len());
        for c in raw_clients {
            clients.push(c.into_spec()?);
        }
        RealityServerConfig {
            private_key,
            short_ids,
            server_names: std::mem::take(&mut self.server_names),
            dest: std::mem::take(&mut self.dest),
            max_time_diff_secs: self.max_time_diff_secs,
            min_client_ver,
            max_client_ver,
            allow_vision: self.allow_vision,
            reject_udp_443: self.reject_udp_443,
            clients,
            acl: std::mem::take(&mut self.acl).into(),
            skip_dns_acl: self.skip_dns_acl,
            resolve_opts: TargetResolveOptions::default(),
            max_concurrent_conns: self.max_concurrent_conns.unwrap_or(512),
        }
        .normalized()
    }
}

/// Declarative JSON config for one Telegram Web Proxy profile.
#[derive(Clone, Serialize, Deserialize)]
pub struct TgWebProfileJson {
    pub name: String,
    #[serde(default)]
    pub user_id: Option<String>,
    /// 16-byte or 17-byte (`dd...`) MTProto secret encoded as hex or base64url.
    pub secret: String,
    #[serde(default = "default_carrier_mode")]
    pub carrier_mode: String,
    /// Optional external TCP backend address (`"127.0.0.1:8443"`). When omitted, binds
    /// in-process to the provided `TelegramProxyServer`.
    #[serde(default)]
    pub backend_addr: Option<String>,
    #[serde(default)]
    pub carrier_batch_bytes: Option<usize>,
    /// Optional per-user IP limit (enforced standalone and merged via strictest-limit when alongside `telegram`).
    #[serde(default)]
    pub max_ips: u32,
}

impl fmt::Debug for TgWebProfileJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TgWebProfileJson")
            .field("name", &self.name)
            .field("user_id", &self.user_id)
            .field("secret", &"[REDACTED]")
            .field("carrier_mode", &self.carrier_mode)
            .field("backend_addr", &self.backend_addr)
            .field("carrier_batch_bytes", &self.carrier_batch_bytes)
            .field("max_ips", &self.max_ips)
            .finish()
    }
}

impl Drop for TgWebProfileJson {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

fn default_carrier_mode() -> String {
    "https".to_string()
}

fn default_cover_mode() -> String {
    "builtin".to_string()
}

/// Optional buffer/session limit overrides for [`crate::tg_web::TgWebProxyServer`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TgWebLimitsJson {
    #[serde(default)]
    pub carrier_batch_bytes: Option<usize>,
    #[serde(default)]
    pub max_streams_per_session: Option<usize>,
    #[serde(default)]
    pub max_sessions_global: Option<usize>,
    #[serde(default)]
    pub max_streams_global: Option<usize>,
    #[serde(default)]
    pub max_pending_per_session: Option<usize>,
    #[serde(default)]
    pub max_pending_global: Option<usize>,
    #[serde(default)]
    pub max_bootstraps_global: Option<usize>,
}

/// Optional timeout overrides (in seconds) for [`crate::tg_web::TgWebProxyServer`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TgWebTimeoutsJson {
    #[serde(default)]
    pub backend_dial_secs: Option<u64>,
    #[serde(default)]
    pub long_poll_secs: Option<u64>,
    #[serde(default)]
    pub reconnect_grace_secs: Option<u64>,
    #[serde(default)]
    pub bootstrap_lifetime_secs: Option<u64>,
    #[serde(default)]
    pub read_header_secs: Option<u64>,
}

/// Declarative JSON config for [`crate::tg_web::TgWebProxyServer`].
#[derive(Clone, Serialize, Deserialize)]
pub struct TgWebServerJsonConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub admin_listen: Option<String>,
    pub public_hostname: String,
    #[serde(default)]
    pub base_path: String,
    /// Optional 32-byte `token.key` (hex or base64url). Generates a random ephemeral key if omitted.
    #[serde(default)]
    pub token_key: Option<String>,
    /// `"builtin"` (default), `"not_found"`, or `"upstream"`.
    #[serde(default = "default_cover_mode")]
    pub cover_mode: String,
    /// Required when `cover_mode == "upstream"`.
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
}

impl fmt::Debug for TgWebServerJsonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TgWebServerJsonConfig")
            .field("listen", &self.listen)
            .field("admin_listen", &self.admin_listen)
            .field("public_hostname", &self.public_hostname)
            .field("base_path", &self.base_path)
            .field("token_key", &self.token_key.as_ref().map(|_| "[REDACTED]"))
            .field("cover_mode", &self.cover_mode)
            .field("cover_upstream", &self.cover_upstream)
            .field("self_hop_label", &self.self_hop_label)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("trust_cf_connecting_ip", &self.trust_cf_connecting_ip)
            .field("limits", &self.limits)
            .field("timeouts", &self.timeouts)
            .field("profiles", &self.profiles)
            .finish()
    }
}

impl Drop for TgWebServerJsonConfig {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.token_key {
            k.zeroize();
        }
    }
}

impl TgWebServerJsonConfig {
    pub fn into_runtime(
        mut self,
        in_process_mtproto: Option<Arc<TelegramProxyServer>>,
    ) -> Result<TgWebConfig> {
        let public_hostname = self.public_hostname.trim().to_ascii_lowercase();
        validate_public_hostname(&public_hostname)?;
        let base_path_raw = self.base_path.trim();
        let base_path = if base_path_raw.is_empty() || base_path_raw == "/" {
            String::new()
        } else {
            let s = base_path_raw.strip_prefix('/').unwrap_or(base_path_raw);
            let stripped = s.strip_suffix('/').unwrap_or(s);
            if stripped.is_empty() {
                bail!("invalid tg_web base_path '{}'", self.base_path);
            }
            stripped.to_string()
        };
        validate_base_path(&base_path)?;
        let token_signer = match self.token_key.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let key = decode_key32(raw).context("tg_web token_key")?;
                if key.is_all_zero() {
                    bail!("tg_web token_key must not be all-zero");
                }
                TokenSigner::new(key)?
            }
            _ => TokenSigner::random()?,
        };

        let cover = match self.cover_mode.trim().to_ascii_lowercase().as_str() {
            "" | "builtin" => PublicCoverMode::Builtin,
            "not_found" | "not-found" | "404" => PublicCoverMode::NotFound,
            "upstream" => {
                let addr_str = self
                    .cover_upstream
                    .as_deref()
                    .ok_or_else(|| anyhow!("cover_upstream is required for cover_mode=upstream"))?;
                let sa: SocketAddr = addr_str
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid cover_upstream '{addr_str}'"))?;
                if sa.port() == 0 {
                    bail!("cover_upstream port must be non-zero");
                }
                PublicCoverMode::Upstream(sa)
            }
            other => bail!("unsupported tg_web cover_mode '{other}'"),
        };

        let raw_profiles = std::mem::take(&mut self.profiles);
        let mut profiles = Vec::with_capacity(raw_profiles.len());
        for mut p in raw_profiles {
            let secret = decode_profile_secret(&p.secret)
                .with_context(|| format!("tg_web profile '{}' secret", p.name))?;
            let carrier_mode = CarrierMode::parse(&p.carrier_mode)
                .with_context(|| format!("tg_web profile '{}' carrier_mode", p.name))?;
            let backend = match p.backend_addr.as_deref() {
                Some(addr_str) if !addr_str.trim().is_empty() => {
                    let sa: SocketAddr = addr_str
                        .trim()
                        .parse()
                        .with_context(|| format!("invalid backend_addr '{addr_str}'"))?;
                    if sa.port() == 0 {
                        bail!(
                            "tg_web profile '{}' backend_addr port must be non-zero",
                            p.name
                        );
                    }
                    TgWebBackend::Tcp(sa)
                }
                _ => {
                    let mt = in_process_mtproto.as_ref().ok_or_else(|| {
                        anyhow!(
                            "tg_web profile '{}' omits backend_addr and no in-process TelegramProxyServer was supplied",
                            p.name
                        )
                    })?;
                    TgWebBackend::InProcess(Arc::clone(mt))
                }
            };
            profiles.push(TgWebProfile {
                name: std::mem::take(&mut p.name),
                user_id: p.user_id.take(),
                secret,
                carrier_mode,
                backend,
                carrier_batch_bytes: p.carrier_batch_bytes.unwrap_or(0),
            });
        }

        let self_hop_label = match self.self_hop_label.take() {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim().to_string();
                if trimmed.len() > 280
                    || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b',')
                {
                    bail!("invalid tg_web self_hop_label '{raw}'");
                }
                trimmed
            }
            _ => format!("awgm-tgweb-{public_hostname}"),
        };

        let trusted_proxies = if self.trusted_proxies.is_empty() {
            default_trusted_proxies()
        } else {
            let mut out = Vec::with_capacity(self.trusted_proxies.len());
            for s in &self.trusted_proxies {
                let ip: IpAddr = s
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid tg_web trusted_proxies IP '{s}'"))?;
                out.push(ip);
            }
            out
        };

        let mut limits = TgWebLimits::default();
        if let Some(ref lim) = self.limits {
            if let Some(v) = lim.carrier_batch_bytes
                && v > 0
            {
                limits.carrier_batch_bytes =
                    v.clamp(16 * 1024, crate::tg_web::MAX_CARRIER_BATCH_BYTES);
            }
            if let Some(v) = lim.max_streams_per_session
                && v > 0
            {
                limits.max_streams_per_session = v.clamp(1, 1024);
            }
            if let Some(v) = lim.max_sessions_global
                && v > 0
            {
                limits.max_sessions_global = v.clamp(1, 4096);
            }
            if let Some(v) = lim.max_streams_global
                && v > 0
            {
                limits.max_streams_global = v.clamp(1, 32_768);
            }
            if let Some(v) = lim.max_pending_per_session
                && v > 0
            {
                limits.max_pending_per_session = v.clamp(64 * 1024, 64 * 1024 * 1024);
            }
            if let Some(v) = lim.max_pending_global
                && v > 0
            {
                limits.max_pending_global = v.clamp(128 * 1024, 256 * 1024 * 1024);
            }
            if let Some(v) = lim.max_bootstraps_global
                && v > 0
            {
                limits.max_bootstraps_global = v.clamp(1, 4096);
            }
        }
        let mut timeouts = TgWebTimeouts::default();
        if let Some(ref to) = self.timeouts {
            if let Some(s) = to.backend_dial_secs
                && s > 0
            {
                timeouts.backend_dial = Duration::from_secs(s.clamp(1, 60));
            }
            if let Some(s) = to.long_poll_secs
                && s > 0
            {
                timeouts.long_poll = Duration::from_secs(s.clamp(1, 120));
            }
            if let Some(s) = to.reconnect_grace_secs
                && s > 0
            {
                timeouts.reconnect_grace = Duration::from_secs(s.clamp(5, 600));
            }
            if let Some(s) = to.bootstrap_lifetime_secs
                && s > 0
            {
                timeouts.bootstrap_lifetime = Duration::from_secs(s.clamp(10, 600));
            }
            if let Some(s) = to.read_header_secs
                && s > 0
            {
                timeouts.read_header = Duration::from_secs(s.clamp(1, 60));
            }
        }

        Ok(TgWebConfig {
            public_hostname,
            base_path,
            token_signer,
            cover,
            limits,
            timeouts,
            profiles,
            self_hop_label,
            trusted_proxies,
            trust_cf_connecting_ip: self.trust_cf_connecting_ip,
        })
    }
}

/// Declarative JSON config for one FiniteProto v2 credential.
#[derive(Clone, Serialize, Deserialize)]
pub struct FpCredentialJson {
    pub client_id: String,
    /// 64-char hex 32-byte secret (strictly validated against the FP v2 UUID-derived secret ban).
    pub secret_hex: String,
    #[serde(default)]
    pub owner_uuid: Option<String>,
    #[serde(default)]
    pub max_ips: u32,
}

impl fmt::Debug for FpCredentialJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FpCredentialJson")
            .field("client_id", &self.client_id)
            .field("secret_hex", &"[REDACTED]")
            .field("owner_uuid", &self.owner_uuid)
            .field("max_ips", &self.max_ips)
            .finish()
    }
}

impl Drop for FpCredentialJson {
    fn drop(&mut self) {
        self.secret_hex.zeroize();
    }
}

/// Declarative JSON config for [`crate::fp_server::FpServer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FpServerJsonConfig {
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub credentials: Vec<FpCredentialJson>,
    #[serde(default)]
    pub vless_clients: Vec<VlessClientJson>,
    #[serde(default)]
    pub acl: DestinationAclJson,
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
}

impl FpServerJsonConfig {
    pub fn into_runtime(self) -> Result<FpServerConfig> {
        let mut credentials = Vec::with_capacity(self.credentials.len());
        for c in self.credentials {
            let secret = parse_fp_secret_hex(&c.secret_hex)
                .with_context(|| format!("FiniteProto credential '{}' secret_hex", c.client_id))?;
            let owner_uuid = match c.owner_uuid.as_deref() {
                Some(s) if !s.trim().is_empty() => Some(
                    Uuid::parse_str(s.trim())
                        .with_context(|| format!("invalid owner_uuid '{s}'"))?,
                ),
                _ => None,
            };
            credentials.push(FpCredential {
                client_id: c.client_id.trim().to_string(),
                secret,
                owner_uuid,
                max_ips: c.max_ips,
            });
        }
        let mut vless_clients = Vec::with_capacity(self.vless_clients.len());
        let mut seen_vless = HashSet::with_capacity(self.vless_clients.len());
        for vc in self.vless_clients {
            let spec = vc.into_spec()?;
            if !seen_vless.insert(spec.uuid) {
                bail!("duplicate FiniteProto vless_clients UUID '{}'", spec.uuid);
            }
            vless_clients.push(spec);
        }
        let path_prefixes = if self.path_prefixes.is_empty() {
            vec!["/fp".to_string()]
        } else {
            let mut out = Vec::with_capacity(self.path_prefixes.len());
            for raw in &self.path_prefixes {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.len() > 256
                    || trimmed
                        .bytes()
                        .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#')
                {
                    bail!("invalid FiniteProto path_prefix '{raw}'");
                }
                out.push(trimmed.to_string());
            }
            out
        };
        let trusted_proxies = if self.trusted_proxies.is_empty() {
            FpServerConfig::default().trusted_proxies
        } else {
            let mut out = Vec::with_capacity(self.trusted_proxies.len());
            for s in &self.trusted_proxies {
                let ip: IpAddr = s
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid trusted_proxies IP '{s}'"))?;
                out.push(ip);
            }
            out
        };

        let cfg = FpServerConfig {
            path_prefixes,
            credentials,
            vless_clients,
            acl: self.acl.into(),
            trusted_proxies,
            trust_cf_connecting_ip: self.trust_cf_connecting_ip,
            skip_dns_acl: self.skip_dns_acl,
            resolve_opts: TargetResolveOptions::default(),
            idle_timeout: Duration::from_secs(self.idle_timeout_secs.unwrap_or(120)),
            max_sessions: self.max_sessions.unwrap_or(FP_MAX_SESSIONS),
            max_global_buf_bytes: self.max_global_buf_bytes.unwrap_or(FP_MAX_GLOBAL_BUF),
        };
        validate_fp_config(&cfg)?;
        Ok(cfg)
    }
}

/// Optional combined JSON bundle for configuring Phase 6 server protocols together.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServersBundleJsonConfig {
    #[serde(default)]
    pub reality: Option<RealityServerJsonConfig>,
    #[serde(default)]
    pub tg_web: Option<TgWebServerJsonConfig>,
    #[serde(default)]
    pub finiteproto: Option<FpServerJsonConfig>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn test_decode_key32_hex_and_base64() {
        let mut raw = [0u8; 32];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(1);
        }
        let hex_s = hex::encode(raw);
        let b64u = URL_SAFE_NO_PAD.encode(raw);
        let b64s = STANDARD.encode(raw);
        assert_eq!(decode_key32(&hex_s).unwrap().as_bytes(), &raw);
        assert_eq!(decode_key32(&b64u).unwrap().as_bytes(), &raw);
        assert_eq!(decode_key32(&b64s).unwrap().as_bytes(), &raw);
        assert!(decode_key32("short").is_err());
    }

    #[test]
    fn test_reality_json_config_validation() {
        let priv_b64 = URL_SAFE_NO_PAD.encode([0x5au8; 32]);
        let json = serde_json::json!({
            "private_key": priv_b64,
            "short_ids": ["01020304"],
            "server_names": ["Example.COM"],
            "dest": "example.com:443",
            "min_client_ver": "1.8.0",
            "max_client_ver": "2.0.0",
            "clients": [{ "uuid": "11223344-5566-7788-99aa-bbccddeeff00", "max_ips": 2 }]
        });
        let parsed: RealityServerJsonConfig = serde_json::from_value(json).unwrap();
        let rt = parsed.into_runtime().unwrap();
        assert_eq!(rt.server_names, vec!["example.com"]);
        assert_eq!(rt.short_ids, vec![[1, 2, 3, 4, 0, 0, 0, 0]]);
        assert_eq!(rt.min_client_ver, Some([1, 8, 0]));
        assert_eq!(rt.max_client_ver, Some([2, 0, 0]));
        assert!(!rt.allow_vision);
        assert!(rt.reject_udp_443);
        assert_eq!(rt.clients.len(), 1);
    }

    #[test]
    fn test_fp_json_config_rejects_uuid_derived_secret() {
        let uuid = "11223344-5566-7788-99aa-bbccddeeff00";
        let derived = hex::encode(Sha256::digest(format!("awgm-fp-v1:{uuid}").as_bytes()));
        let json = serde_json::json!({
            "path_prefixes": ["/fp"],
            "credentials": [{
                "client_id": "c1",
                "secret_hex": derived,
                "owner_uuid": uuid
            }],
            "vless_clients": [{ "uuid": uuid, "max_ips": 1 }]
        });
        let parsed: FpServerJsonConfig = serde_json::from_value(json).unwrap();
        assert!(parsed.into_runtime().is_err());

        let good_hex = hex::encode([0x33u8; 32]);
        let good_json = serde_json::json!({
            "path_prefixes": ["/fp"],
            "credentials": [{
                "client_id": "c1",
                "secret_hex": good_hex,
                "owner_uuid": uuid,
                "max_ips": 2
            }]
        });
        let parsed_ok: FpServerJsonConfig = serde_json::from_value(good_json).unwrap();
        let rt = parsed_ok.into_runtime().unwrap();
        assert_eq!(rt.credentials.len(), 1);
        assert_eq!(rt.credentials[0].max_ips, 2);
    }

    #[test]
    fn test_tg_web_json_config_validation() {
        let json = serde_json::json!({
            "public_hostname": " Proxy.Example.COM ",
            "base_path": "/bridge",
            "cover_mode": "builtin",
            "self_hop_label": " edge-1 ",
            "profiles": [{
                "name": "main",
                "user_id": "u1",
                "secret": "dd00112233445566778899aabbccddeeff",
                "carrier_mode": "websocket-lanes",
                "backend_addr": "127.0.0.1:8443"
            }]
        });
        let parsed: TgWebServerJsonConfig = serde_json::from_value(json).unwrap();
        let rt = parsed.into_runtime(None).unwrap();
        assert_eq!(rt.public_hostname, "proxy.example.com");
        assert_eq!(rt.base_path, "bridge");
        assert_eq!(rt.self_hop_label, "edge-1");
        assert_eq!(rt.profiles.len(), 1);
        assert_eq!(rt.profiles[0].carrier_mode, CarrierMode::WebsocketLanes);
        // Must be accepted directly by `TgWebProxyServer::new` with zero mismatch!
        assert!(crate::tg_web::TgWebProxyServer::new(rt, None).is_ok());

        // Reject IP / localhost / trailing-dot hostnames, traversal/double-slash base_path, and CRLF/comma hop labels.
        for bad_host in ["127.0.0.1", "localhost", "example.com."] {
            let bad = serde_json::json!({ "public_hostname": bad_host });
            let p: TgWebServerJsonConfig = serde_json::from_value(bad).unwrap();
            assert!(
                p.into_runtime(None).is_err(),
                "expected {bad_host} rejected"
            );
        }
        for bad_path in ["//", "//bridge", "/a//b", "/../secret"] {
            let bad = serde_json::json!({
                "public_hostname": "proxy.example.com",
                "base_path": bad_path
            });
            let p: TgWebServerJsonConfig = serde_json::from_value(bad).unwrap();
            assert!(
                p.into_runtime(None).is_err(),
                "expected {bad_path} rejected"
            );
        }
        for bad_hop in ["bad\r\nX-Injected: 1", "hop1,hop2"] {
            let bad = serde_json::json!({
                "public_hostname": "proxy.example.com",
                "self_hop_label": bad_hop
            });
            let p: TgWebServerJsonConfig = serde_json::from_value(bad).unwrap();
            assert!(
                p.into_runtime(None).is_err(),
                "expected {bad_hop:?} rejected"
            );
        }

        // Port 0 rejected for cover_upstream and backend_addr.
        let bad_cover = serde_json::json!({
            "public_hostname": "proxy.example.com",
            "cover_mode": "upstream",
            "cover_upstream": "127.0.0.1:0"
        });
        assert!(
            serde_json::from_value::<TgWebServerJsonConfig>(bad_cover)
                .unwrap()
                .into_runtime(None)
                .is_err()
        );
        let bad_backend = serde_json::json!({
            "public_hostname": "proxy.example.com",
            "profiles": [{
                "name": "p1",
                "secret": "dd00112233445566778899aabbccddeeff",
                "backend_addr": "127.0.0.1:0"
            }]
        });
        assert!(
            serde_json::from_value::<TgWebServerJsonConfig>(bad_backend)
                .unwrap()
                .into_runtime(None)
                .is_err()
        );

        // Debug redacts all secrets across JSON config structs.
        let r_cfg: RealityServerJsonConfig = serde_json::from_value(serde_json::json!({
            "private_key": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "short_ids": ["abcd"],
            "dest": "example.com:443"
        }))
        .unwrap();
        let r_dbg = format!("{r_cfg:?}");
        assert!(!r_dbg.contains("0011223344556677"));
        assert!(r_dbg.contains("[REDACTED]"));

        let tw_cfg: TgWebServerJsonConfig = serde_json::from_value(serde_json::json!({
            "public_hostname": "proxy.example.com",
            "token_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "profiles": [{
                "name": "p1",
                "secret": "dd00112233445566778899aabbccddeeff",
                "backend_addr": "127.0.0.1:8443"
            }]
        }))
        .unwrap();
        let tw_dbg = format!("{tw_cfg:?}");
        assert!(!tw_dbg.contains("aaaaaaaaaaaaaaaa"));
        assert!(!tw_dbg.contains("dd00112233445566"));
        assert!(tw_dbg.contains("[REDACTED]"));

        // FiniteProto rejects invalid path_prefixes and duplicate vless_clients UUIDs, and redacts secret_hex.
        let fp_bad_prefix: FpServerJsonConfig = serde_json::from_value(serde_json::json!({
            "path_prefixes": ["/fp?bad=1"],
            "credentials": [{
                "client_id": "c1",
                "secret_hex": "11".repeat(32)
            }]
        }))
        .unwrap();
        let fp_dbg = format!("{fp_bad_prefix:?}");
        assert!(!fp_dbg.contains(&"11".repeat(16)));
        assert!(fp_dbg.contains("[REDACTED]"));
        assert!(fp_bad_prefix.into_runtime().is_err());

        let dup_uuid = "11111111-2222-3333-4444-555555555555";
        let fp_dup_vless: FpServerJsonConfig = serde_json::from_value(serde_json::json!({
            "credentials": [{
                "client_id": "c1",
                "secret_hex": "22".repeat(32)
            }],
            "vless_clients": [
                { "uuid": dup_uuid, "max_ips": 1 },
                { "uuid": dup_uuid, "max_ips": 2 }
            ]
        }))
        .unwrap();
        assert!(fp_dup_vless.into_runtime().is_err());

        // FiniteProto trims credential client_id so runtime auth matches guard normalization.
        let fp_trim: FpServerJsonConfig = serde_json::from_value(serde_json::json!({
            "credentials": [{
                "client_id": " alice ",
                "secret_hex": "33".repeat(32)
            }]
        }))
        .unwrap();
        let fp_rt = fp_trim.into_runtime().unwrap();
        assert_eq!(fp_rt.credentials[0].client_id, "alice");
    }

    #[test]
    fn test_tg_web_limits_timeouts_clamping_and_profile_max_ips() {
        let def_limits = TgWebLimits::default();
        let def_timeouts = TgWebTimeouts::default();

        // Zero values keep defaults; profile max_ips is parsed.
        let zero_json = serde_json::json!({
            "public_hostname": "proxy.example.com",
            "limits": {
                "carrier_batch_bytes": 0,
                "max_streams_per_session": 0,
                "max_sessions_global": 0,
                "max_streams_global": 0,
                "max_pending_per_session": 0,
                "max_pending_global": 0,
                "max_bootstraps_global": 0
            },
            "timeouts": {
                "backend_dial_secs": 0,
                "long_poll_secs": 0,
                "reconnect_grace_secs": 0,
                "bootstrap_lifetime_secs": 0,
                "read_header_secs": 0
            },
            "profiles": [{
                "name": "u1",
                "user_id": "u1",
                "secret": "dd00112233445566778899aabbccddeeff",
                "backend_addr": "127.0.0.1:8443",
                "max_ips": 3
            }]
        });
        let zero_parsed: TgWebServerJsonConfig = serde_json::from_value(zero_json).unwrap();
        assert_eq!(zero_parsed.profiles[0].max_ips, 3);
        let zero_rt = zero_parsed.into_runtime(None).unwrap();
        assert_eq!(zero_rt.limits, def_limits);
        assert_eq!(zero_rt.timeouts, def_timeouts);

        // Extreme low values clamp up to minimums.
        let low_json = serde_json::json!({
            "public_hostname": "proxy.example.com",
            "limits": {
                "carrier_batch_bytes": 1,
                "max_streams_per_session": 1,
                "max_sessions_global": 1,
                "max_streams_global": 1,
                "max_pending_per_session": 1,
                "max_pending_global": 1,
                "max_bootstraps_global": 1
            },
            "timeouts": {
                "backend_dial_secs": 1,
                "long_poll_secs": 1,
                "reconnect_grace_secs": 1,
                "bootstrap_lifetime_secs": 1,
                "read_header_secs": 1
            }
        });
        let low_rt = serde_json::from_value::<TgWebServerJsonConfig>(low_json)
            .unwrap()
            .into_runtime(None)
            .unwrap();
        assert_eq!(low_rt.limits.carrier_batch_bytes, 16 * 1024);
        assert_eq!(low_rt.limits.max_pending_per_session, 64 * 1024);
        assert_eq!(low_rt.limits.max_pending_global, 128 * 1024);
        assert_eq!(low_rt.timeouts.reconnect_grace, Duration::from_secs(5));
        assert_eq!(low_rt.timeouts.bootstrap_lifetime, Duration::from_secs(10));

        // Extreme high values clamp down to maximums.
        let high_json = serde_json::json!({
            "public_hostname": "proxy.example.com",
            "limits": {
                "carrier_batch_bytes": 999_999_999,
                "max_streams_per_session": 999_999,
                "max_sessions_global": 999_999,
                "max_streams_global": 999_999,
                "max_pending_per_session": 999_999_999,
                "max_pending_global": 999_999_999,
                "max_bootstraps_global": 999_999
            },
            "timeouts": {
                "backend_dial_secs": 9999,
                "long_poll_secs": 9999,
                "reconnect_grace_secs": 9999,
                "bootstrap_lifetime_secs": 9999,
                "read_header_secs": 9999
            }
        });
        let high_rt = serde_json::from_value::<TgWebServerJsonConfig>(high_json)
            .unwrap()
            .into_runtime(None)
            .unwrap();
        assert_eq!(
            high_rt.limits.carrier_batch_bytes,
            crate::tg_web::MAX_CARRIER_BATCH_BYTES
        );
        assert_eq!(high_rt.limits.max_streams_per_session, 1024);
        assert_eq!(high_rt.limits.max_sessions_global, 4096);
        assert_eq!(high_rt.limits.max_streams_global, 32_768);
        assert_eq!(high_rt.limits.max_pending_per_session, 64 * 1024 * 1024);
        assert_eq!(high_rt.limits.max_pending_global, 256 * 1024 * 1024);
        assert_eq!(high_rt.limits.max_bootstraps_global, 4096);
        assert_eq!(high_rt.timeouts.backend_dial, Duration::from_secs(60));
        assert_eq!(high_rt.timeouts.long_poll, Duration::from_secs(120));
        assert_eq!(high_rt.timeouts.reconnect_grace, Duration::from_secs(600));
        assert_eq!(
            high_rt.timeouts.bootstrap_lifetime,
            Duration::from_secs(600)
        );
        assert_eq!(high_rt.timeouts.read_header, Duration::from_secs(60));
    }
}
