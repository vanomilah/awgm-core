use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use ipnet::IpNet;
use lru::LruCache;
use serde::{Deserialize, Serialize};

use awgm_proto::Network;

use crate::ruleset::{normalize_host, normalize_suffix, parse_ip_or_cidr};

/// Current JSON snapshot schema version for persistence and API export/import.
pub const AUTOLIST_SNAPSHOT_VERSION: u32 = 1;

/// Maximum accepted manual or configured TTL (10 years in seconds) to avoid
/// millisecond overflow and unrealistic deadlines on 32-bit/64-bit platforms.
pub const MAX_AUTOLIST_TTL_SECS: u64 = 10 * 365 * 24 * 3600;

/// Maximum exponential anti-flapping backoff multiplier (2^3 = 8x base cooldown).
const MAX_ANTIFLAP_BACKOFF_SHIFT: u32 = 3;

/// Hard upper bound for anti-flapping cooldown after backoff (1 hour).
const MAX_ANTIFLAP_COOLDOWN_SECS: u64 = 3600;

/// Maximum number of per-suspect failure timestamps retained in the sliding window,
/// and upper bound for `failure_threshold` / `dns_poison_threshold`.
const MAX_EVENTS_PER_SUSPECT_CAP: usize = 128;

/// Minimum Unix timestamp (2020-01-01T00:00:00Z) considered NTP-synchronized for
/// wall-clock TTL calculations during snapshot import.
const MIN_SYNCED_UNIX_SECS: u64 = 1_577_836_800;

/// Hard upper bounds on LRU capacities (all `<= u16::MAX` and sized so even a 100%-full
/// worst-case snapshot fits well within `MAX_AUTOLIST_SNAPSHOT_BYTES` on 64 MiB MIPS32 routers).
pub const MAX_AUTOLIST_ACTIVE_DOMAINS: usize = 4_096;
pub const MAX_AUTOLIST_ACTIVE_IPS: usize = 2_048;
pub const MAX_AUTOLIST_SUSPECTS: usize = 4_096;
pub const MAX_AUTOLIST_COOLDOWNS: usize = 4_096;

/// Maximum length of an outbound tag string stored in autolist config or active entries.
pub const MAX_AUTOLIST_OUTBOUND_TAG_LEN: usize = 128;

/// Maximum JSON snapshot byte length accepted by `import_snapshot_json` (8 MiB; strictly above
/// worst-case serialized size at `MAX_AUTOLIST_*` caps with 253-byte domains and 128-byte tags).
pub const MAX_AUTOLIST_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;

fn validate_outbound_tag(raw: &str) -> Result<&str> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_AUTOLIST_OUTBOUND_TAG_LEN {
        bail!(
            "autolist outbound tag exceeds maximum length of {MAX_AUTOLIST_OUTBOUND_TAG_LEN} bytes"
        );
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("autolist outbound tag contains invalid control characters");
    }
    Ok(trimmed)
}

fn default_enabled() -> bool {
    true
}

fn default_target_outbound() -> String {
    "proxy".to_string()
}

fn default_window_secs() -> u64 {
    120
}

fn default_failure_threshold() -> u32 {
    3
}

fn default_dns_poison_threshold() -> u32 {
    2
}

fn default_auto_ttl_secs() -> u64 {
    24 * 3600
}

fn default_antiflap_cooldown_secs() -> u64 {
    60
}

fn default_success_demote_threshold() -> u32 {
    3
}

fn default_max_active_domains() -> usize {
    2048
}

fn default_max_active_ips() -> usize {
    512
}

fn default_max_suspects() -> usize {
    4096
}

fn default_max_cooldowns() -> usize {
    2048
}

fn default_match_subdomains() -> bool {
    true
}

fn default_early_rst_max_ms() -> u64 {
    5000
}

fn default_tls_stall_min_ms() -> u64 {
    1500
}

fn default_excluded_suffixes() -> Vec<String> {
    vec![
        "local".to_string(),
        "lan".to_string(),
        "home.arpa".to_string(),
        "localhost".to_string(),
        "arpa".to_string(),
    ]
}

/// Configuration for [`AutolistEngine`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutolistConfig {
    /// Master switch for dynamic autolist routing and automatic promotion.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Default outbound tag used for autolist-matched traffic (e.g. `"proxy"`, `"awg-main"`).
    #[serde(default = "default_target_outbound")]
    pub target_outbound: String,
    /// Sliding window length (seconds) for aggregating DPI failures per target.
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    /// Number of failures inside `window_secs` required to auto-promote a target.
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    /// Dedicated threshold for suspected DNS poisoning/bogon events inside `window_secs`.
    #[serde(default = "default_dns_poison_threshold")]
    pub dns_poison_threshold: u32,
    /// TTL (seconds) for auto-promoted entries. `0` means permanent (until evicted/removed).
    #[serde(default = "default_auto_ttl_secs")]
    pub auto_ttl_secs: u64,
    /// Default TTL (seconds) for manual additions when caller omits TTL (`0` = permanent).
    #[serde(default)]
    pub manual_default_ttl_secs: u64,
    /// Anti-flapping cooldown & minimum hold duration (seconds).
    /// After removal or demotion, automatic re-promotion is suppressed for at least this duration
    /// (with bounded exponential backoff on repeated flaps). Active auto entries are also held for
    /// at least this duration before direct-success demotion can take effect.
    #[serde(default = "default_antiflap_cooldown_secs")]
    pub antiflap_cooldown_secs: u64,
    /// Consecutive direct successes required to demote an active auto-promoted entry after hold.
    #[serde(default = "default_success_demote_threshold")]
    pub success_demote_threshold: u32,
    /// Minimum interval (ms) between distinct failure events counted toward the sliding window
    /// for the same target (`0` disables coalescing).
    #[serde(default)]
    pub min_event_interval_ms: u64,
    /// LRU capacity for active domain entries.
    #[serde(default = "default_max_active_domains")]
    pub max_active_domains: usize,
    /// LRU capacity for active IP entries.
    #[serde(default = "default_max_active_ips")]
    pub max_active_ips: usize,
    /// LRU capacity for tracked suspect targets inside the sliding window.
    #[serde(default = "default_max_suspects")]
    pub max_suspects: usize,
    /// LRU capacity for anti-flapping cooldown records.
    #[serde(default = "default_max_cooldowns")]
    pub max_cooldowns: usize,
    /// When `true`, an active domain `example.com` also matches subdomains (`*.example.com`).
    #[serde(default = "default_match_subdomains")]
    pub match_subdomains: bool,
    /// Maximum elapsed ms after ClientHello for a zero-byte TCP RST to count as DPI RST.
    #[serde(default = "default_early_rst_max_ms")]
    pub early_rst_max_ms: u64,
    /// Minimum elapsed ms for a zero-byte TLS handshake timeout/stall to count as DPI stall.
    #[serde(default = "default_tls_stall_min_ms")]
    pub tls_stall_min_ms: u64,
    /// Domain suffixes excluded from automatic DPI promotion (e.g. LAN/mDNS suffixes).
    #[serde(default = "default_excluded_suffixes")]
    pub excluded_suffixes: Vec<String>,
    /// Optional additional IP/CIDR ranges treated as DNS poisoning stubs (e.g. ISP blockpages).
    #[serde(default)]
    pub extra_poison_cidrs: Vec<String>,
}

impl Default for AutolistConfig {
    fn default() -> Self {
        Self {
            enabled: default_enabled(),
            target_outbound: default_target_outbound(),
            window_secs: default_window_secs(),
            failure_threshold: default_failure_threshold(),
            dns_poison_threshold: default_dns_poison_threshold(),
            auto_ttl_secs: default_auto_ttl_secs(),
            manual_default_ttl_secs: 0,
            antiflap_cooldown_secs: default_antiflap_cooldown_secs(),
            success_demote_threshold: default_success_demote_threshold(),
            min_event_interval_ms: 0,
            max_active_domains: default_max_active_domains(),
            max_active_ips: default_max_active_ips(),
            max_suspects: default_max_suspects(),
            max_cooldowns: default_max_cooldowns(),
            match_subdomains: default_match_subdomains(),
            early_rst_max_ms: default_early_rst_max_ms(),
            tls_stall_min_ms: default_tls_stall_min_ms(),
            excluded_suffixes: default_excluded_suffixes(),
            extra_poison_cidrs: Vec::new(),
        }
    }
}

/// Classification of DPI interference / autolist entry reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpiFailureKind {
    /// Early TCP RST immediately after TLS ClientHello with no server TLS response.
    TcpRstAfterClientHello,
    /// TLS handshake timeout or blackhole stall (DPI silently dropping packets).
    TlsTimeoutOrStall,
    /// Suspected DNS spoofing/poisoning (bogon, loopback, private, or ISP stub IP for public domain).
    DnsPoisoning,
    /// Explicit manual addition by operator or API client.
    Manual,
}

/// Origin of an active autolist entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntrySource {
    Auto,
    Manual,
}

/// Per-target failure counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureCounters {
    pub tcp_rst_after_client_hello: u32,
    pub tls_timeout_or_stall: u32,
    pub dns_poisoning: u32,
    pub total: u32,
}

impl FailureCounters {
    fn bump(&mut self, kind: DpiFailureKind) {
        match kind {
            DpiFailureKind::TcpRstAfterClientHello => {
                self.tcp_rst_after_client_hello = self.tcp_rst_after_client_hello.saturating_add(1);
                self.total = self.total.saturating_add(1);
            }
            DpiFailureKind::TlsTimeoutOrStall => {
                self.tls_timeout_or_stall = self.tls_timeout_or_stall.saturating_add(1);
                self.total = self.total.saturating_add(1);
            }
            DpiFailureKind::DnsPoisoning => {
                self.dns_poisoning = self.dns_poisoning.saturating_add(1);
                self.total = self.total.saturating_add(1);
            }
            DpiFailureKind::Manual => {}
        }
    }
}

/// Result of recording a DPI failure observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureOutcome {
    /// Observation ignored (disabled, invalid/excluded target, bogon IP target, or heuristic filter).
    Ignored,
    /// Failure arrived faster than `min_event_interval_ms` and was coalesced.
    Coalesced,
    /// Target is in anti-flapping cooldown; automatic promotion suppressed.
    CooldownSuppressed,
    /// Target is already in the active autolist; counters and auto-TTL refreshed.
    AlreadyActive,
    /// Recorded in the sliding window; threshold not yet reached.
    SuspectRecorded { window_count: u32, threshold: u32 },
    /// Threshold reached; target was promoted into the active autolist immediately.
    Promoted {
        target: String,
        reason: DpiFailureKind,
    },
}

/// Result of recording a clean direct connection success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuccessOutcome {
    Ignored,
    SuspectCleared,
    ActiveHeld,
    ActiveProgress { successes: u32, required: u32 },
    Demoted,
}

/// Result of matching a target against the runtime autolist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutolistMatch {
    pub matched_key: String,
    pub outbound: String,
    pub reason: DpiFailureKind,
    pub source: EntrySource,
}

/// Combined route-check outcome for `Router::route` in a single lock acquisition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutolistRouteCheck {
    Matched {
        hit: AutolistMatch,
        needs_sniff: bool,
    },
    NotMatched {
        needs_sniff: bool,
    },
}

/// Public view of an active domain entry (for API & JSON persistence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutolistEntryView {
    pub domain: String,
    pub source: EntrySource,
    pub reason: DpiFailureKind,
    pub outbound: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ip: Option<IpAddr>,
    pub failures: FailureCounters,
    pub hits: u64,
    pub added_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_remaining_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
}

/// Public view of an active IP entry (for API & JSON persistence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutolistIpEntryView {
    pub ip: IpAddr,
    pub source: EntrySource,
    pub reason: DpiFailureKind,
    pub outbound: String,
    pub failures: FailureCounters,
    pub hits: u64,
    pub added_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_remaining_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
}

/// Public view of a suspect target accumulating DPI failures in the sliding window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutolistSuspectView {
    pub target: String,
    pub is_ip: bool,
    pub window_failures: u32,
    pub failures: FailureCounters,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reason: Option<DpiFailureKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ip: Option<IpAddr>,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
}

/// Aggregate runtime counters for [`AutolistEngine`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutolistStats {
    pub active_domains: usize,
    pub active_ips: usize,
    pub tracked_suspects: usize,
    pub active_cooldowns: usize,
    pub total_failures_recorded: u64,
    pub total_tcp_rst: u64,
    pub total_tls_timeout: u64,
    pub total_dns_poisoning: u64,
    pub total_promotions: u64,
    pub total_manual_adds: u64,
    pub total_removals: u64,
    pub total_expirations: u64,
    pub total_evictions: u64,
    pub total_cooldown_suppressions: u64,
    pub total_route_hits: u64,
}

/// Engine status summary included in [`AutolistSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutolistStatus {
    pub enabled: bool,
    pub target_outbound: String,
    pub window_secs: u64,
    pub failure_threshold: u32,
    pub dns_poison_threshold: u32,
    pub auto_ttl_secs: u64,
    pub antiflap_cooldown_secs: u64,
    pub max_active_domains: usize,
    pub max_active_ips: usize,
    pub match_subdomains: bool,
}

/// Full JSON-serializable snapshot of [`AutolistEngine`] state (for `GET /v1/autolist` and persistence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutolistSnapshot {
    pub version: u32,
    pub generated_at_unix: u64,
    pub status: AutolistStatus,
    pub stats: AutolistStats,
    pub domains: Vec<AutolistEntryView>,
    #[serde(default)]
    pub ips: Vec<AutolistIpEntryView>,
    #[serde(default)]
    pub suspects: Vec<AutolistSuspectView>,
}

/// Summary returned by [`AutolistEngine::clear`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutolistClearResult {
    pub cleared_domains: usize,
    pub cleared_ips: usize,
    pub cleared_suspects: usize,
    pub cleared_cooldowns: usize,
}

/// Summary returned by [`AutolistEngine::import_snapshot`] / [`AutolistEngine::import_snapshot_json`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutolistImportReport {
    pub imported_domains: usize,
    pub imported_ips: usize,
    pub skipped_expired: usize,
    pub skipped_invalid: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TargetKey {
    Domain(String),
    Ip(IpAddr),
}

impl TargetKey {
    fn as_display_string(&self) -> String {
        match self {
            TargetKey::Domain(d) => d.clone(),
            TargetKey::Ip(ip) => ip.to_string(),
        }
    }

    fn is_ip(&self) -> bool {
        matches!(self, TargetKey::Ip(_))
    }
}

#[derive(Debug, Clone, Copy)]
struct FailureSample {
    mono_ms: u64,
    kind: DpiFailureKind,
}

#[derive(Debug, Clone)]
struct SuspectState {
    events: VecDeque<FailureSample>,
    failures: FailureCounters,
    last_reason: Option<DpiFailureKind>,
    last_ip: Option<IpAddr>,
    first_seen_unix: u64,
    last_seen_unix: u64,
    last_event_mono_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct ActiveEntry {
    source: EntrySource,
    reason: DpiFailureKind,
    outbound: Option<String>,
    last_ip: Option<IpAddr>,
    failures: FailureCounters,
    consecutive_direct_successes: u32,
    added_at_unix: u64,
    updated_at_unix: u64,
    added_at_mono_ms: u64,
    expires_at_mono_ms: Option<u64>,
    hits: u64,
}

impl ActiveEntry {
    fn is_expired(&self, now_mono_ms: u64) -> bool {
        self.expires_at_mono_ms
            .is_some_and(|exp| now_mono_ms >= exp)
    }

    fn remaining_ttl_secs(&self, now_mono_ms: u64) -> Option<u64> {
        self.expires_at_mono_ms
            .map(|exp| exp.saturating_sub(now_mono_ms).div_ceil(1000))
    }
}

#[derive(Debug, Clone, Copy)]
struct CooldownEntry {
    until_mono_ms: u64,
    flap_memory_until_mono_ms: u64,
    flap_count: u32,
}

#[derive(Debug, Clone)]
struct SanitizedConfig {
    target_outbound: String,
    window_ms: u64,
    window_secs: u64,
    failure_threshold: u32,
    dns_poison_threshold: u32,
    auto_ttl_secs: u64,
    manual_default_ttl_secs: u64,
    antiflap_cooldown_secs: u64,
    success_demote_threshold: u32,
    min_event_interval_ms: u64,
    max_active_domains: usize,
    max_active_ips: usize,
    max_suspects: usize,
    max_cooldowns: usize,
    match_subdomains: bool,
    early_rst_max_ms: u64,
    tls_stall_min_ms: u64,
    excluded_suffixes: Vec<String>,
    extra_poison_nets: Vec<IpNet>,
    max_events_per_suspect: usize,
}

impl SanitizedConfig {
    fn from_config(cfg: AutolistConfig, strict: bool) -> Result<Self> {
        let mut extra_poison_nets = Vec::with_capacity(cfg.extra_poison_cidrs.len());
        for raw in &cfg.extra_poison_cidrs {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            match parse_ip_or_cidr(trimmed) {
                Ok(net) => extra_poison_nets.push(normalize_poison_net(net)),
                Err(e) => {
                    if strict {
                        return Err(e);
                    }
                    log::warn!("autolist: ignoring invalid extra_poison_cidr '{trimmed}': {e}");
                }
            }
        }

        let target_outbound = cfg.target_outbound.trim().to_string();
        if strict {
            if target_outbound.is_empty() {
                bail!("autolist target_outbound cannot be empty");
            }
            validate_outbound_tag(&target_outbound)?;
        }
        let target_outbound =
            if target_outbound.is_empty() || validate_outbound_tag(&target_outbound).is_err() {
                default_target_outbound()
            } else {
                target_outbound
            };

        let max_thresh = MAX_EVENTS_PER_SUSPECT_CAP as u32;
        if strict {
            if cfg.window_secs == 0 || cfg.window_secs > MAX_AUTOLIST_TTL_SECS {
                bail!(
                    "autolist window_secs ({}) must be in 1..={MAX_AUTOLIST_TTL_SECS}",
                    cfg.window_secs
                );
            }
            if cfg.failure_threshold == 0 || cfg.failure_threshold > max_thresh {
                bail!(
                    "autolist failure_threshold ({}) must be in 1..={max_thresh}",
                    cfg.failure_threshold
                );
            }
            if cfg.dns_poison_threshold == 0 || cfg.dns_poison_threshold > max_thresh {
                bail!(
                    "autolist dns_poison_threshold ({}) must be in 1..={max_thresh}",
                    cfg.dns_poison_threshold
                );
            }
            if cfg.auto_ttl_secs > MAX_AUTOLIST_TTL_SECS {
                bail!(
                    "autolist auto_ttl_secs ({}) exceeds maximum ({MAX_AUTOLIST_TTL_SECS})",
                    cfg.auto_ttl_secs
                );
            }
            if cfg.manual_default_ttl_secs > MAX_AUTOLIST_TTL_SECS {
                bail!(
                    "autolist manual_default_ttl_secs ({}) exceeds maximum ({MAX_AUTOLIST_TTL_SECS})",
                    cfg.manual_default_ttl_secs
                );
            }
            if cfg.antiflap_cooldown_secs > MAX_ANTIFLAP_COOLDOWN_SECS {
                bail!(
                    "autolist antiflap_cooldown_secs ({}) exceeds maximum ({MAX_ANTIFLAP_COOLDOWN_SECS})",
                    cfg.antiflap_cooldown_secs
                );
            }
            if cfg.success_demote_threshold == 0 {
                bail!("autolist success_demote_threshold must be >= 1");
            }
            if cfg.max_active_domains == 0 || cfg.max_active_domains > MAX_AUTOLIST_ACTIVE_DOMAINS {
                bail!(
                    "autolist max_active_domains ({}) must be in 1..={MAX_AUTOLIST_ACTIVE_DOMAINS}",
                    cfg.max_active_domains
                );
            }
            if cfg.max_active_ips == 0 || cfg.max_active_ips > MAX_AUTOLIST_ACTIVE_IPS {
                bail!(
                    "autolist max_active_ips ({}) must be in 1..={MAX_AUTOLIST_ACTIVE_IPS}",
                    cfg.max_active_ips
                );
            }
            if cfg.max_suspects == 0 || cfg.max_suspects > MAX_AUTOLIST_SUSPECTS {
                bail!(
                    "autolist max_suspects ({}) must be in 1..={MAX_AUTOLIST_SUSPECTS}",
                    cfg.max_suspects
                );
            }
            if cfg.max_cooldowns == 0 || cfg.max_cooldowns > MAX_AUTOLIST_COOLDOWNS {
                bail!(
                    "autolist max_cooldowns ({}) must be in 1..={MAX_AUTOLIST_COOLDOWNS}",
                    cfg.max_cooldowns
                );
            }
        }

        let window_secs = cfg.window_secs.clamp(1, MAX_AUTOLIST_TTL_SECS);
        let window_ms = window_secs.saturating_mul(1000);
        if strict && cfg.min_event_interval_ms > window_ms {
            bail!(
                "autolist min_event_interval_ms ({}) cannot exceed window_secs ({window_secs}s)",
                cfg.min_event_interval_ms
            );
        }
        let min_event_interval_ms = cfg.min_event_interval_ms.min(window_ms);
        let failure_threshold = cfg.failure_threshold.clamp(1, max_thresh);
        let dns_poison_threshold = cfg.dns_poison_threshold.clamp(1, max_thresh);
        let auto_ttl_secs = cfg.auto_ttl_secs.min(MAX_AUTOLIST_TTL_SECS);
        let manual_default_ttl_secs = cfg.manual_default_ttl_secs.min(MAX_AUTOLIST_TTL_SECS);
        let antiflap_cooldown_secs = cfg.antiflap_cooldown_secs.min(MAX_ANTIFLAP_COOLDOWN_SECS);
        let success_demote_threshold = cfg.success_demote_threshold.max(1);
        let max_active_domains = cfg.max_active_domains.clamp(1, MAX_AUTOLIST_ACTIVE_DOMAINS);
        let max_active_ips = cfg.max_active_ips.clamp(1, MAX_AUTOLIST_ACTIVE_IPS);
        let max_suspects = cfg.max_suspects.clamp(1, MAX_AUTOLIST_SUSPECTS);
        let max_cooldowns = cfg.max_cooldowns.clamp(1, MAX_AUTOLIST_COOLDOWNS);

        let excluded_suffixes: Vec<String> = cfg
            .excluded_suffixes
            .iter()
            .map(|s| normalize_suffix(s))
            .filter(|s| !s.is_empty())
            .collect();

        let max_events_per_suspect = (failure_threshold.max(dns_poison_threshold) as usize)
            .saturating_mul(4)
            .clamp(16, MAX_EVENTS_PER_SUSPECT_CAP);

        Ok(Self {
            target_outbound,
            window_ms,
            window_secs,
            failure_threshold,
            dns_poison_threshold,
            auto_ttl_secs,
            manual_default_ttl_secs,
            antiflap_cooldown_secs,
            success_demote_threshold,
            min_event_interval_ms,
            max_active_domains,
            max_active_ips,
            max_suspects,
            max_cooldowns,
            match_subdomains: cfg.match_subdomains,
            early_rst_max_ms: cfg.early_rst_max_ms,
            tls_stall_min_ms: cfg.tls_stall_min_ms,
            excluded_suffixes,
            extra_poison_nets,
            max_events_per_suspect,
        })
    }

    fn is_excluded_domain(&self, domain: &str) -> bool {
        self.excluded_suffixes.iter().any(|suf| {
            domain == suf.as_str()
                || (domain.len() > suf.len()
                    && domain.ends_with(suf.as_str())
                    && domain.as_bytes()[domain.len() - suf.len() - 1] == b'.')
        })
    }

    fn is_poison_ip(&self, ip: IpAddr) -> bool {
        let unwrapped = unwrap_v4_mapped(ip);
        is_bogon_ip(unwrapped)
            || self
                .extra_poison_nets
                .iter()
                .any(|net| net.contains(&unwrapped))
    }

    fn effective_outbound<'a>(&'a self, entry_outbound: &'a Option<String>) -> &'a str {
        entry_outbound
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.target_outbound)
    }

    fn ttl_to_deadline_ms(&self, now_mono_ms: u64, ttl_secs: u64) -> Option<u64> {
        if ttl_secs == 0 {
            None
        } else {
            let capped = ttl_secs.min(MAX_AUTOLIST_TTL_SECS);
            Some(now_mono_ms.saturating_add(capped.saturating_mul(1000)))
        }
    }

    fn cooldown_duration_ms(&self, flap_count: u32) -> u64 {
        if self.antiflap_cooldown_secs == 0 {
            return 0;
        }
        let shift = flap_count.saturating_sub(1).min(MAX_ANTIFLAP_BACKOFF_SHIFT);
        let mult = 1u64 << shift;
        let secs = self
            .antiflap_cooldown_secs
            .saturating_mul(mult)
            .min(MAX_ANTIFLAP_COOLDOWN_SECS);
        secs.saturating_mul(1000)
    }
}

enum Clock {
    System {
        boot: Instant,
    },
    #[cfg(test)]
    Manual(Mutex<(u64, u64)>),
}

impl Clock {
    fn system() -> Self {
        Self::System {
            boot: Instant::now(),
        }
    }

    #[cfg(test)]
    fn manual(mono_ms: u64, unix_secs: u64) -> Self {
        Self::Manual(Mutex::new((mono_ms, unix_secs)))
    }

    fn now(&self) -> (u64, u64) {
        match self {
            Clock::System { boot } => {
                let mono_ms = boot.elapsed().as_millis().min(u64::MAX as u128) as u64;
                let unix_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                (mono_ms, unix_secs)
            }
            #[cfg(test)]
            Clock::Manual(m) => *m.lock().unwrap_or_else(|e| e.into_inner()),
        }
    }

    #[cfg(test)]
    fn advance_ms(&self, delta_ms: u64) {
        if let Clock::Manual(m) = self {
            let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
            let prev_sec = g.0 / 1000;
            g.0 = g.0.saturating_add(delta_ms);
            let next_sec = g.0 / 1000;
            g.1 = g.1.saturating_add(next_sec.saturating_sub(prev_sec));
        }
    }

    #[cfg(test)]
    fn set_unix_secs(&self, unix_secs: u64) {
        if let Clock::Manual(m) = self {
            let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
            g.1 = unix_secs;
        }
    }
}

struct AutolistInner {
    cfg: SanitizedConfig,
    active_domains: LruCache<String, ActiveEntry>,
    /// Keys in `active_domains` carrying a non-default per-entry outbound override
    /// (`entry.outbound.is_some()`), enabling O(1) / O(K) `needs_sniff` checks without walking
    /// default-outbound LRU entries when `current_outbound == target_outbound`.
    custom_domain_keys: HashSet<String>,
    active_ips: LruCache<IpAddr, ActiveEntry>,
    suspects: LruCache<TargetKey, SuspectState>,
    cooldowns: LruCache<TargetKey, CooldownEntry>,
    total_failures_recorded: u64,
    total_tcp_rst: u64,
    total_tls_timeout: u64,
    total_dns_poisoning: u64,
    total_promotions: u64,
    total_manual_adds: u64,
    total_removals: u64,
    total_expirations: u64,
    total_evictions: u64,
    total_cooldown_suppressions: u64,
    total_route_hits: u64,
}

impl AutolistInner {
    fn new(cfg: SanitizedConfig) -> Self {
        let dom_cap = NonZeroUsize::new(cfg.max_active_domains).unwrap();
        let ip_cap = NonZeroUsize::new(cfg.max_active_ips).unwrap();
        let sus_cap = NonZeroUsize::new(cfg.max_suspects).unwrap();
        let cd_cap = NonZeroUsize::new(cfg.max_cooldowns).unwrap();
        Self {
            cfg,
            active_domains: LruCache::new(dom_cap),
            custom_domain_keys: HashSet::new(),
            active_ips: LruCache::new(ip_cap),
            suspects: LruCache::new(sus_cap),
            cooldowns: LruCache::new(cd_cap),
            total_failures_recorded: 0,
            total_tcp_rst: 0,
            total_tls_timeout: 0,
            total_dns_poisoning: 0,
            total_promotions: 0,
            total_manual_adds: 0,
            total_removals: 0,
            total_expirations: 0,
            total_evictions: 0,
            total_cooldown_suppressions: 0,
            total_route_hits: 0,
        }
    }

    fn normalize_entry_outbound(&self, outbound: Option<&str>) -> Option<String> {
        let trimmed = outbound.map(str::trim).filter(|s| !s.is_empty())?;
        if trimmed == self.cfg.target_outbound {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    fn pop_active_domain(&mut self, key: &str) -> Option<ActiveEntry> {
        let entry = self.active_domains.pop(key)?;
        if entry.outbound.is_some() {
            self.custom_domain_keys.remove(key);
        }
        Some(entry)
    }

    fn clear_active_domains(&mut self) {
        self.active_domains.clear();
        self.custom_domain_keys.clear();
    }

    fn purge_expired_domains(&mut self, now_mono_ms: u64) {
        let expired: Vec<String> = self
            .active_domains
            .iter()
            .filter(|&(_, v)| v.is_expired(now_mono_ms))
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            if self.pop_active_domain(&k).is_some() {
                self.total_expirations = self.total_expirations.saturating_add(1);
            }
        }
    }

    fn purge_expired_ips(&mut self, now_mono_ms: u64) {
        let expired: Vec<IpAddr> = self
            .active_ips
            .iter()
            .filter_map(|(&k, v)| v.is_expired(now_mono_ms).then_some(k))
            .collect();
        for k in expired {
            if self.active_ips.pop(&k).is_some() {
                self.total_expirations = self.total_expirations.saturating_add(1);
            }
        }
    }

    fn purge_expired_suspects(&mut self, now_mono_ms: u64) {
        let cutoff = now_mono_ms.saturating_sub(self.cfg.window_ms);
        let mut stale = Vec::new();
        for (k, st) in self.suspects.iter_mut() {
            while st.events.front().is_some_and(|ev| ev.mono_ms < cutoff) {
                st.events.pop_front();
            }
            if st.events.is_empty() {
                stale.push(k.clone());
            }
        }
        for k in stale {
            self.suspects.pop(&k);
        }
    }

    fn purge_expired_cooldowns(&mut self, now_mono_ms: u64) {
        let expired: Vec<TargetKey> = self
            .cooldowns
            .iter()
            .filter(|&(_, v)| now_mono_ms >= v.flap_memory_until_mono_ms)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.cooldowns.pop(&k);
        }
    }

    fn active_cooldown_count(&self, now_mono_ms: u64) -> usize {
        self.cooldowns
            .iter()
            .filter(|(_, v)| now_mono_ms < v.until_mono_ms)
            .count()
    }

    fn insert_active_domain(&mut self, domain: String, entry: ActiveEntry, now_mono_ms: u64) {
        if !self.active_domains.contains(&domain)
            && self.active_domains.len() >= self.active_domains.cap().get()
        {
            self.purge_expired_domains(now_mono_ms);
        }
        let added_custom = entry.outbound.is_some();
        if let Some((old_key, old_entry)) = self.active_domains.push(domain.clone(), entry) {
            if old_entry.outbound.is_some() {
                self.custom_domain_keys.remove(&old_key);
            }
            if old_key != domain {
                self.total_evictions = self.total_evictions.saturating_add(1);
            }
        }
        if added_custom {
            self.custom_domain_keys.insert(domain);
        }
    }

    fn insert_active_ip(&mut self, ip: IpAddr, entry: ActiveEntry, now_mono_ms: u64) {
        if !self.active_ips.contains(&ip) && self.active_ips.len() >= self.active_ips.cap().get() {
            self.purge_expired_ips(now_mono_ms);
        }
        if let Some((evicted_key, _)) = self.active_ips.push(ip, entry)
            && evicted_key != ip
        {
            self.total_evictions = self.total_evictions.saturating_add(1);
        }
    }

    fn activate_cooldown(&mut self, key: TargetKey, now_mono_ms: u64) {
        if self.cfg.antiflap_cooldown_secs == 0 {
            return;
        }
        let prev_flaps = self
            .cooldowns
            .peek(&key)
            .filter(|c| now_mono_ms < c.flap_memory_until_mono_ms)
            .map(|c| c.flap_count)
            .unwrap_or(0);
        let flap_count = prev_flaps.saturating_add(1);
        let dur_ms = self.cfg.cooldown_duration_ms(flap_count);
        if dur_ms > 0 {
            let until_mono_ms = now_mono_ms.saturating_add(dur_ms);
            let memory_tail_ms = dur_ms.max(self.cfg.window_ms).saturating_mul(2);
            self.cooldowns.put(
                key,
                CooldownEntry {
                    until_mono_ms,
                    flap_memory_until_mono_ms: until_mono_ms.saturating_add(memory_tail_ms),
                    flap_count,
                },
            );
        }
    }

    fn is_in_cooldown(&mut self, key: &TargetKey, now_mono_ms: u64) -> bool {
        if let Some(&cd) = self.cooldowns.peek(key) {
            if now_mono_ms < cd.until_mono_ms {
                return true;
            }
            if now_mono_ms >= cd.flap_memory_until_mono_ms {
                self.cooldowns.pop(key);
            }
        }
        false
    }

    fn domain_entry_view(
        &self,
        domain: &str,
        entry: &ActiveEntry,
        now_mono_ms: u64,
        now_unix_secs: u64,
    ) -> AutolistEntryView {
        let ttl_remaining_secs = entry.remaining_ttl_secs(now_mono_ms);
        let expires_at_unix = ttl_remaining_secs.map(|rem| now_unix_secs.saturating_add(rem));
        AutolistEntryView {
            domain: domain.to_string(),
            source: entry.source,
            reason: entry.reason,
            outbound: self.cfg.effective_outbound(&entry.outbound).to_string(),
            last_ip: entry.last_ip,
            failures: entry.failures.clone(),
            hits: entry.hits,
            added_at_unix: entry.added_at_unix,
            updated_at_unix: entry.updated_at_unix,
            ttl_remaining_secs,
            expires_at_unix,
        }
    }

    fn ip_entry_view(
        &self,
        ip: IpAddr,
        entry: &ActiveEntry,
        now_mono_ms: u64,
        now_unix_secs: u64,
    ) -> AutolistIpEntryView {
        let ttl_remaining_secs = entry.remaining_ttl_secs(now_mono_ms);
        let expires_at_unix = ttl_remaining_secs.map(|rem| now_unix_secs.saturating_add(rem));
        AutolistIpEntryView {
            ip,
            source: entry.source,
            reason: entry.reason,
            outbound: self.cfg.effective_outbound(&entry.outbound).to_string(),
            failures: entry.failures.clone(),
            hits: entry.hits,
            added_at_unix: entry.added_at_unix,
            updated_at_unix: entry.updated_at_unix,
            ttl_remaining_secs,
            expires_at_unix,
        }
    }
}

/// Thread-safe, 32-bit MIPS-safe runtime DPI autolist engine.
///
/// Tracks DPI failures (early TCP RST after ClientHello, TLS timeout/stall, DNS poisoning/bogon)
/// in a bounded sliding window with configurable thresholds, anti-flapping hold/cooldown,
/// monotonic TTL expiration, LRU memory limits, instant `Router::route` visibility, manual
/// management, and JSON snapshot export/import for persistence.
///
/// Uses only `AtomicBool`, `AtomicU32`, and `std::sync::Mutex` (never `std::sync::atomic::AtomicU64`).
pub struct AutolistEngine {
    enabled: AtomicBool,
    /// Packed saturating `(active_domains << 16) | active_ips` in a single 32-bit atomic
    /// so concurrent `check_route` never observes a torn read across domain/IP transitions.
    active_counts: AtomicU32,
    clock: Clock,
    inner: Mutex<AutolistInner>,
}

impl AutolistEngine {
    /// Creates an [`AutolistEngine`] with sanitized defaults for any out-of-range fields.
    pub fn new(config: AutolistConfig) -> Self {
        let enabled = config.enabled;
        let cfg = SanitizedConfig::from_config(config, false)
            .expect("non-strict config sanitization is infallible");
        Self {
            enabled: AtomicBool::new(enabled),
            active_counts: AtomicU32::new(0),
            clock: Clock::system(),
            inner: Mutex::new(AutolistInner::new(cfg)),
        }
    }

    /// Creates an [`AutolistEngine`] with strict config validation.
    pub fn try_new(config: AutolistConfig) -> Result<Self> {
        let enabled = config.enabled;
        let cfg = SanitizedConfig::from_config(config, true)?;
        Ok(Self {
            enabled: AtomicBool::new(enabled),
            active_counts: AtomicU32::new(0),
            clock: Clock::system(),
            inner: Mutex::new(AutolistInner::new(cfg)),
        })
    }

    /// Creates an [`AutolistEngine`] with default settings targeting `target_outbound`.
    pub fn with_target_outbound(target_outbound: impl Into<String>) -> Self {
        Self::new(AutolistConfig {
            target_outbound: target_outbound.into(),
            ..AutolistConfig::default()
        })
    }

    #[cfg(test)]
    fn with_manual_clock(config: AutolistConfig, mono_ms: u64, unix_secs: u64) -> Self {
        let enabled = config.enabled;
        let cfg = SanitizedConfig::from_config(config, false).unwrap();
        Self {
            enabled: AtomicBool::new(enabled),
            active_counts: AtomicU32::new(0),
            clock: Clock::manual(mono_ms, unix_secs),
            inner: Mutex::new(AutolistInner::new(cfg)),
        }
    }

    /// Returns whether autolist matching and automatic promotion are enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Enables or disables autolist matching and automatic promotion at runtime.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    /// Returns the default target outbound tag.
    pub fn target_outbound(&self) -> String {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.cfg.target_outbound.clone()
    }

    fn sync_counts(&self, g: &AutolistInner) {
        let dom = g.active_domains.len().min(u16::MAX as usize) as u32;
        let ip = g.active_ips.len().min(u16::MAX as usize) as u32;
        self.active_counts
            .store((dom << 16) | ip, Ordering::Release);
    }

    /// Hot-path check invoked by `Router::route` in a single lock acquisition (or completely
    /// lock-free when disabled or empty).
    pub fn check_route(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        network: Network,
    ) -> AutolistRouteCheck {
        self.check_route_inner(domain, ip, network, true, true, None)
    }

    /// Hot-path route check that also considers `fallback_outbound` (the static/final outbound
    /// selected by `Router`) so TCP L3-bypass is preserved when no active domain could change the
    /// outbound after sniffing.
    pub fn check_route_with_fallback(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        network: Network,
        fallback_outbound: Option<&str>,
    ) -> AutolistRouteCheck {
        self.check_route_inner(domain, ip, network, true, true, fallback_outbound)
    }

    /// Non-mutating route probe (for speculative L3-bypass checks) that computes the exact match
    /// and `needs_sniff` verdict without incrementing `entry.hits` or `total_route_hits`.
    pub fn peek_route(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        network: Network,
        fallback_outbound: Option<&str>,
    ) -> AutolistRouteCheck {
        self.check_route_inner(domain, ip, network, false, true, fallback_outbound)
    }

    fn check_route_inner(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        network: Network,
        record_hit: bool,
        compute_needs_sniff: bool,
        fallback_outbound: Option<&str>,
    ) -> AutolistRouteCheck {
        if !self.is_enabled() {
            return AutolistRouteCheck::NotMatched { needs_sniff: false };
        }
        let packed = self.active_counts.load(Ordering::Acquire);
        let dom_n = packed >> 16;
        let ip_n = packed & 0xFFFF;
        if dom_n == 0 && ip_n == 0 {
            return AutolistRouteCheck::NotMatched { needs_sniff: false };
        }
        let non_empty_domain = domain.filter(|d| !d.trim().trim_end_matches('.').is_empty());
        if ip.is_none() && dom_n == 0 {
            return AutolistRouteCheck::NotMatched { needs_sniff: false };
        }
        if non_empty_domain.is_none()
            && ip_n == 0
            && (!compute_needs_sniff || network != Network::Tcp)
        {
            return AutolistRouteCheck::NotMatched { needs_sniff: false };
        }

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, _) = self.clock.now();
        let g = &mut *guard;

        // 1. Check domain (exact first, then parent suffixes when `match_subdomains` is enabled).
        if let Some(raw_domain) = non_empty_domain
            && !g.active_domains.is_empty()
        {
            let norm = normalize_host(raw_domain);
            if !norm.is_empty()
                && let Some(hit) =
                    self.lookup_active_domain_locked(g, &norm, now_mono_ms, record_hit)
            {
                self.sync_counts(g);
                return AutolistRouteCheck::Matched {
                    hit,
                    needs_sniff: false,
                };
            }
        }

        // 2. Check IP (unwrapped IPv4-mapped IPv6).
        if let Some(raw_ip) = ip
            && !g.active_ips.is_empty()
        {
            let norm_ip = unwrap_v4_mapped(raw_ip);
            let expired = g
                .active_ips
                .peek(&norm_ip)
                .is_some_and(|e| e.is_expired(now_mono_ms));
            if expired {
                g.active_ips.pop(&norm_ip);
                g.total_expirations = g.total_expirations.saturating_add(1);
            } else {
                let matched_meta = if record_hit {
                    if let Some(entry) = g.active_ips.get_mut(&norm_ip) {
                        entry.hits = entry.hits.saturating_add(1);
                        let outbound = g.cfg.effective_outbound(&entry.outbound).to_string();
                        let reason = entry.reason;
                        let source = entry.source;
                        g.total_route_hits = g.total_route_hits.saturating_add(1);
                        Some((outbound, reason, source))
                    } else {
                        None
                    }
                } else {
                    g.active_ips.peek(&norm_ip).map(|entry| {
                        (
                            g.cfg.effective_outbound(&entry.outbound).to_string(),
                            entry.reason,
                            entry.source,
                        )
                    })
                };
                if let Some((outbound, reason, source)) = matched_meta {
                    let needs_sniff = if compute_needs_sniff
                        && non_empty_domain.is_none()
                        && network == Network::Tcp
                        && !g.active_domains.is_empty()
                    {
                        Self::domains_could_flip_outbound_locked(g, now_mono_ms, Some(&outbound))
                    } else {
                        false
                    };
                    self.sync_counts(g);
                    return AutolistRouteCheck::Matched {
                        hit: AutolistMatch {
                            matched_key: norm_ip.to_string(),
                            outbound,
                            reason,
                            source,
                        },
                        needs_sniff,
                    };
                }
            }
        }

        // 3. Determine whether sniffing an unsniffed TCP flow could match an active domain
        //    and change the selected outbound.
        let needs_sniff = if compute_needs_sniff
            && non_empty_domain.is_none()
            && network == Network::Tcp
            && !g.active_domains.is_empty()
        {
            Self::domains_could_flip_outbound_locked(g, now_mono_ms, fallback_outbound)
        } else {
            false
        };
        self.sync_counts(g);
        AutolistRouteCheck::NotMatched { needs_sniff }
    }

    /// Returns `true` if `active_domains` contains at least one non-expired entry whose effective
    /// outbound differs from `current_outbound` (or any live entry when `current_outbound` is `None`).
    ///
    /// Runs in O(1) when `current_outbound == Some(target_outbound)` and `custom_domain_keys` is
    /// empty, or O(K) over only `custom_domain_keys` (avoiding walking default-outbound LRU entries).
    /// When scanning `active_domains`, purges expired entries once if any expired MRU prefix is skipped.
    fn domains_could_flip_outbound_locked(
        g: &mut AutolistInner,
        now_mono_ms: u64,
        current_outbound: Option<&str>,
    ) -> bool {
        if let Some(cur) = current_outbound
            && cur == g.cfg.target_outbound
        {
            if g.custom_domain_keys.is_empty() {
                return false;
            }
            let mut expired_keys = Vec::new();
            let mut could_flip = false;
            for k in &g.custom_domain_keys {
                if let Some(e) = g.active_domains.peek(k) {
                    if e.is_expired(now_mono_ms) {
                        expired_keys.push(k.clone());
                    } else {
                        // Every key in `custom_domain_keys` has `effective_outbound != target_outbound == cur`.
                        could_flip = true;
                        break;
                    }
                }
            }
            for k in expired_keys {
                if g.pop_active_domain(&k).is_some() {
                    g.total_expirations = g.total_expirations.saturating_add(1);
                }
            }
            return could_flip;
        }
        let mut saw_expired = false;
        let mut could_flip = false;
        for (_, entry) in g.active_domains.iter() {
            if entry.is_expired(now_mono_ms) {
                saw_expired = true;
            } else if current_outbound
                .is_none_or(|cur| g.cfg.effective_outbound(&entry.outbound) != cur)
            {
                could_flip = true;
                break;
            }
        }
        if saw_expired {
            g.purge_expired_domains(now_mono_ms);
        }
        could_flip
    }

    fn lookup_active_domain_locked(
        &self,
        g: &mut AutolistInner,
        norm_domain: &str,
        now_mono_ms: u64,
        record_hit: bool,
    ) -> Option<AutolistMatch> {
        // Try exact domain first.
        if let Some(hit) = Self::check_domain_key_locked(g, norm_domain, now_mono_ms, record_hit) {
            return Some(hit);
        }
        if !g.cfg.match_subdomains {
            return None;
        }
        // Walk parent suffixes (`a.b.example.com` -> `b.example.com` -> `example.com`),
        // stopping before bare TLD (single label).
        let mut rem = norm_domain;
        while let Some(dot) = rem.find('.') {
            rem = &rem[dot + 1..];
            if !rem.contains('.') {
                break;
            }
            if let Some(hit) = Self::check_domain_key_locked(g, rem, now_mono_ms, record_hit) {
                return Some(hit);
            }
        }
        None
    }

    fn check_domain_key_locked(
        g: &mut AutolistInner,
        key: &str,
        now_mono_ms: u64,
        record_hit: bool,
    ) -> Option<AutolistMatch> {
        let expired = g
            .active_domains
            .peek(key)
            .is_some_and(|e| e.is_expired(now_mono_ms));
        if expired {
            g.pop_active_domain(key);
            g.total_expirations = g.total_expirations.saturating_add(1);
            return None;
        }
        if record_hit {
            if let Some(entry) = g.active_domains.get_mut(key) {
                entry.hits = entry.hits.saturating_add(1);
                let outbound = g.cfg.effective_outbound(&entry.outbound).to_string();
                let reason = entry.reason;
                let source = entry.source;
                g.total_route_hits = g.total_route_hits.saturating_add(1);
                return Some(AutolistMatch {
                    matched_key: key.to_string(),
                    outbound,
                    reason,
                    source,
                });
            }
        } else if let Some(entry) = g.active_domains.peek(key) {
            return Some(AutolistMatch {
                matched_key: key.to_string(),
                outbound: g.cfg.effective_outbound(&entry.outbound).to_string(),
                reason: entry.reason,
                source: entry.source,
            });
        }
        None
    }

    /// Returns `true` if `domain` (or a matching parent suffix when `match_subdomains` is enabled)
    /// is currently active in the autolist, without incrementing route hit counters.
    pub fn contains_domain(&self, domain: &str) -> bool {
        matches!(
            self.check_route_inner(Some(domain), None, Network::Tcp, false, false, None),
            AutolistRouteCheck::Matched { .. }
        )
    }

    /// Returns `true` if `ip` is currently active in the autolist, without incrementing route hit
    /// counters.
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        matches!(
            self.check_route_inner(None, Some(ip), Network::Tcp, false, false, None),
            AutolistRouteCheck::Matched { .. }
        )
    }

    /// Records a classified DPI failure for a domain and/or destination IP.
    ///
    /// When a valid domain is supplied, the failure is attributed to the domain (recording `ip`
    /// only as diagnostic metadata so shared CDN IPs are never over-broadly matched). When only
    /// `ip` is supplied (raw IP flow without SNI), the failure is attributed to `ip` unless it is
    /// a bogon/private address.
    pub fn record_failure(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        kind: DpiFailureKind,
    ) -> FailureOutcome {
        if !self.is_enabled() || kind == DpiFailureKind::Manual {
            return FailureOutcome::Ignored;
        }
        let norm_ip = ip.map(unwrap_v4_mapped);

        let key = if let Some(raw_dom) = domain {
            match normalize_and_validate_domain(raw_dom) {
                Ok(d) => TargetKey::Domain(d),
                Err(_) => return FailureOutcome::Ignored,
            }
        } else if let Some(addr) = norm_ip {
            // DNS poisoning only makes sense for a domain; never add bogon/private IPs to IP autolist.
            if kind == DpiFailureKind::DnsPoisoning || is_bogon_ip(addr) {
                return FailureOutcome::Ignored;
            }
            TargetKey::Ip(addr)
        } else {
            return FailureOutcome::Ignored;
        };

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, now_unix_secs) = self.clock.now();

        match &key {
            TargetKey::Domain(d) => {
                if g.cfg.is_excluded_domain(d) {
                    return FailureOutcome::Ignored;
                }
            }
            TargetKey::Ip(addr) => {
                if g.cfg.is_poison_ip(*addr) {
                    return FailureOutcome::Ignored;
                }
            }
        }

        // Record global observation stats.
        g.total_failures_recorded = g.total_failures_recorded.saturating_add(1);
        match kind {
            DpiFailureKind::TcpRstAfterClientHello => {
                g.total_tcp_rst = g.total_tcp_rst.saturating_add(1);
            }
            DpiFailureKind::TlsTimeoutOrStall => {
                g.total_tls_timeout = g.total_tls_timeout.saturating_add(1);
            }
            DpiFailureKind::DnsPoisoning => {
                g.total_dns_poisoning = g.total_dns_poisoning.saturating_add(1);
            }
            DpiFailureKind::Manual => {}
        }

        // Check if already active (and not expired), including parent suffixes when
        // `match_subdomains` is enabled so subdomains of an active parent refresh the parent
        // instead of clobbering custom outbounds or exhausting the LRU cache.
        let already_active = match &key {
            TargetKey::Domain(d) => {
                let auto_ttl_secs = g.cfg.auto_ttl_secs;
                let new_exp = g.cfg.ttl_to_deadline_ms(now_mono_ms, auto_ttl_secs);
                let match_subdomains = g.cfg.match_subdomains;
                let mut refreshed = false;

                let refresh_if_live = |g: &mut AutolistInner, dom_key: &str| -> bool {
                    if g.active_domains
                        .peek(dom_key)
                        .is_some_and(|e| e.is_expired(now_mono_ms))
                    {
                        g.pop_active_domain(dom_key);
                        g.total_expirations = g.total_expirations.saturating_add(1);
                        return false;
                    }
                    if let Some(entry) = g.active_domains.get_mut(dom_key) {
                        entry.failures.bump(kind);
                        entry.consecutive_direct_successes = 0;
                        entry.updated_at_unix = now_unix_secs;
                        if norm_ip.is_some() {
                            entry.last_ip = norm_ip;
                        }
                        if entry.source == EntrySource::Auto {
                            entry.reason = kind;
                            entry.expires_at_mono_ms = new_exp;
                        }
                        return true;
                    }
                    false
                };

                if refresh_if_live(&mut g, d) {
                    refreshed = true;
                } else if match_subdomains {
                    let mut rem = d.as_str();
                    while let Some(dot) = rem.find('.') {
                        rem = &rem[dot + 1..];
                        if !rem.contains('.') {
                            break;
                        }
                        if refresh_if_live(&mut g, rem) {
                            g.suspects.pop(&key);
                            refreshed = true;
                            break;
                        }
                    }
                }
                refreshed
            }
            TargetKey::Ip(addr) => {
                if g.active_ips
                    .peek(addr)
                    .is_some_and(|e| e.is_expired(now_mono_ms))
                {
                    g.active_ips.pop(addr);
                    g.total_expirations = g.total_expirations.saturating_add(1);
                    false
                } else {
                    let auto_ttl_secs = g.cfg.auto_ttl_secs;
                    let new_exp = g.cfg.ttl_to_deadline_ms(now_mono_ms, auto_ttl_secs);
                    if let Some(entry) = g.active_ips.get_mut(addr) {
                        entry.failures.bump(kind);
                        entry.consecutive_direct_successes = 0;
                        entry.updated_at_unix = now_unix_secs;
                        if entry.source == EntrySource::Auto {
                            entry.reason = kind;
                            entry.expires_at_mono_ms = new_exp;
                        }
                        true
                    } else {
                        false
                    }
                }
            }
        };

        if already_active {
            self.sync_counts(&g);
            return FailureOutcome::AlreadyActive;
        }

        // Anti-flapping cooldown gate.
        if g.is_in_cooldown(&key, now_mono_ms) {
            g.total_cooldown_suppressions = g.total_cooldown_suppressions.saturating_add(1);
            self.sync_counts(&g);
            return FailureOutcome::CooldownSuppressed;
        }

        let cutoff = now_mono_ms.saturating_sub(g.cfg.window_ms);
        let min_interval = g.cfg.min_event_interval_ms;
        let max_ev = g.cfg.max_events_per_suspect;
        let fail_threshold = g.cfg.failure_threshold;
        let dns_threshold = g.cfg.dns_poison_threshold;

        // Update sliding window state for suspect.
        let (should_promote, window_count, effective_threshold) = {
            if !g.suspects.contains(&key) {
                g.suspects.put(
                    key.clone(),
                    SuspectState {
                        events: VecDeque::with_capacity(8),
                        failures: FailureCounters::default(),
                        last_reason: None,
                        last_ip: None,
                        first_seen_unix: now_unix_secs,
                        last_seen_unix: now_unix_secs,
                        last_event_mono_ms: None,
                    },
                );
            }
            let st = g.suspects.get_mut(&key).unwrap();
            while st.events.front().is_some_and(|ev| ev.mono_ms < cutoff) {
                st.events.pop_front();
            }

            if min_interval > 0
                && !st.events.is_empty()
                && let Some(prev_ms) = st.last_event_mono_ms
                && now_mono_ms.saturating_sub(prev_ms) < min_interval
            {
                st.last_seen_unix = now_unix_secs;
                if norm_ip.is_some() {
                    st.last_ip = norm_ip;
                }
                self.sync_counts(&g);
                return FailureOutcome::Coalesced;
            }

            if st.events.len() >= max_ev {
                st.events.pop_front();
            }
            st.events.push_back(FailureSample {
                mono_ms: now_mono_ms,
                kind,
            });
            st.failures.bump(kind);
            st.last_reason = Some(kind);
            if norm_ip.is_some() {
                st.last_ip = norm_ip;
            }
            st.last_seen_unix = now_unix_secs;
            st.last_event_mono_ms = Some(now_mono_ms);

            let win_total = st.events.len().min(u32::MAX as usize) as u32;
            let win_dns = st
                .events
                .iter()
                .filter(|ev| ev.kind == DpiFailureKind::DnsPoisoning)
                .count()
                .min(u32::MAX as usize) as u32;

            let promote_by_dns = kind == DpiFailureKind::DnsPoisoning && win_dns >= dns_threshold;
            let promote_by_total = win_total >= fail_threshold;
            let (reported_count, eff_threshold) = if kind == DpiFailureKind::DnsPoisoning {
                let dns_gap = dns_threshold.saturating_sub(win_dns);
                let total_gap = fail_threshold.saturating_sub(win_total);
                if dns_gap <= total_gap {
                    (win_dns, dns_threshold)
                } else {
                    (win_total, fail_threshold)
                }
            } else {
                (win_total, fail_threshold)
            };
            (
                promote_by_total || promote_by_dns,
                reported_count,
                eff_threshold,
            )
        };

        if !should_promote {
            self.sync_counts(&g);
            return FailureOutcome::SuspectRecorded {
                window_count,
                threshold: effective_threshold,
            };
        }

        // Promote suspect to active autolist immediately!
        let suspect = g.suspects.pop(&key).unwrap();
        let expires_at_mono_ms = g.cfg.ttl_to_deadline_ms(now_mono_ms, g.cfg.auto_ttl_secs);
        let active_entry = ActiveEntry {
            source: EntrySource::Auto,
            reason: kind,
            outbound: None,
            last_ip: suspect.last_ip.or(norm_ip),
            failures: suspect.failures,
            consecutive_direct_successes: 0,
            added_at_unix: now_unix_secs,
            updated_at_unix: now_unix_secs,
            added_at_mono_ms: now_mono_ms,
            expires_at_mono_ms,
            hits: 0,
        };
        let target_str = key.as_display_string();
        match key {
            TargetKey::Domain(d) => g.insert_active_domain(d, active_entry, now_mono_ms),
            TargetKey::Ip(addr) => g.insert_active_ip(addr, active_entry, now_mono_ms),
        }
        g.total_promotions = g.total_promotions.saturating_add(1);
        self.sync_counts(&g);

        log::info!(
            "autolist: promoted '{}' (reason={:?}, window_failures={})",
            target_str,
            kind,
            window_count
        );

        FailureOutcome::Promoted {
            target: target_str,
            reason: kind,
        }
    }

    /// Heuristic helper for TCP RST observations: classifies as `TcpRstAfterClientHello` only when
    /// a TLS ClientHello was sent, zero server bytes arrived, and the reset occurred within
    /// `config.early_rst_max_ms`.
    pub fn observe_tcp_rst(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        client_hello_sent: bool,
        server_bytes_received: usize,
        elapsed: Duration,
    ) -> FailureOutcome {
        if !self.is_enabled() || !client_hello_sent || server_bytes_received > 0 {
            return FailureOutcome::Ignored;
        }
        let max_ms = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.cfg.early_rst_max_ms
        };
        if elapsed.as_millis() > u128::from(max_ms) {
            return FailureOutcome::Ignored;
        }
        self.record_failure(domain, ip, DpiFailureKind::TcpRstAfterClientHello)
    }

    /// Heuristic helper for TLS handshake timeout/stall observations: classifies as
    /// `TlsTimeoutOrStall` when zero server handshake bytes arrived and the stall lasted at least
    /// `config.tls_stall_min_ms`.
    pub fn observe_tls_timeout(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        server_bytes_received: usize,
        elapsed: Duration,
    ) -> FailureOutcome {
        if !self.is_enabled() || server_bytes_received > 0 {
            return FailureOutcome::Ignored;
        }
        let min_ms = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.cfg.tls_stall_min_ms
        };
        if elapsed.as_millis() < u128::from(min_ms) {
            return FailureOutcome::Ignored;
        }
        self.record_failure(domain, ip, DpiFailureKind::TlsTimeoutOrStall)
    }

    /// Heuristic helper for DNS answers: checks whether any resolved IP for `domain` is a bogon
    /// (loopback, unspecified, RFC1918, CGNAT, TEST-NET, ULA, link-local) or configured ISP stub
    /// CIDR, and if so records a `DnsPoisoning` failure for `domain`.
    pub fn observe_dns_answer(&self, domain: &str, answers: &[IpAddr]) -> FailureOutcome {
        if !self.is_enabled() || answers.is_empty() {
            return FailureOutcome::Ignored;
        }
        let poisoned_ip = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            answers
                .iter()
                .copied()
                .map(unwrap_v4_mapped)
                .find(|&ip| g.cfg.is_poison_ip(ip))
        };
        match poisoned_ip {
            Some(bad_ip) => {
                self.record_failure(Some(domain), Some(bad_ip), DpiFailureKind::DnsPoisoning)
            }
            None => FailureOutcome::Ignored,
        }
    }

    /// Records a clean direct connection success for `domain` or `ip`.
    ///
    /// - Clears pending suspect failure history (suppresses false positives from transient blips).
    /// - For active `Auto` entries past the anti-flapping minimum hold duration, increments
    ///   consecutive direct successes and demotes with anti-flapping cooldown once
    ///   `success_demote_threshold` is reached.
    /// - Never auto-demotes `Manual` entries.
    pub fn record_success(&self, domain: Option<&str>, ip: Option<IpAddr>) -> SuccessOutcome {
        if !self.is_enabled() {
            return SuccessOutcome::Ignored;
        }
        let key = if let Some(raw_dom) = domain {
            match normalize_and_validate_domain(raw_dom) {
                Ok(d) => TargetKey::Domain(d),
                Err(_) => return SuccessOutcome::Ignored,
            }
        } else if let Some(addr) = ip.map(unwrap_v4_mapped) {
            if is_bogon_ip(addr) {
                return SuccessOutcome::Ignored;
            }
            TargetKey::Ip(addr)
        } else {
            return SuccessOutcome::Ignored;
        };

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, _) = self.clock.now();

        if let Some(st) = g.suspects.pop(&key) {
            let cutoff = now_mono_ms.saturating_sub(g.cfg.window_ms);
            if st.events.back().is_some_and(|ev| ev.mono_ms >= cutoff) {
                return SuccessOutcome::SuspectCleared;
            }
        }

        let hold_ms = g.cfg.antiflap_cooldown_secs.saturating_mul(1000);
        let req_successes = g.cfg.success_demote_threshold;

        let outcome = match &key {
            TargetKey::Domain(d) => {
                if let Some(entry) = g.active_domains.get_mut(d) {
                    if entry.is_expired(now_mono_ms) {
                        g.pop_active_domain(d);
                        g.total_expirations = g.total_expirations.saturating_add(1);
                        SuccessOutcome::Ignored
                    } else if entry.source == EntrySource::Manual
                        || now_mono_ms.saturating_sub(entry.added_at_mono_ms) < hold_ms
                    {
                        SuccessOutcome::ActiveHeld
                    } else {
                        entry.consecutive_direct_successes =
                            entry.consecutive_direct_successes.saturating_add(1);
                        if entry.consecutive_direct_successes >= req_successes {
                            g.pop_active_domain(d);
                            g.total_removals = g.total_removals.saturating_add(1);
                            g.activate_cooldown(key, now_mono_ms);
                            SuccessOutcome::Demoted
                        } else {
                            SuccessOutcome::ActiveProgress {
                                successes: entry.consecutive_direct_successes,
                                required: req_successes,
                            }
                        }
                    }
                } else {
                    SuccessOutcome::Ignored
                }
            }
            TargetKey::Ip(addr) => {
                if let Some(entry) = g.active_ips.get_mut(addr) {
                    if entry.is_expired(now_mono_ms) {
                        g.active_ips.pop(addr);
                        g.total_expirations = g.total_expirations.saturating_add(1);
                        SuccessOutcome::Ignored
                    } else if entry.source == EntrySource::Manual
                        || now_mono_ms.saturating_sub(entry.added_at_mono_ms) < hold_ms
                    {
                        SuccessOutcome::ActiveHeld
                    } else {
                        entry.consecutive_direct_successes =
                            entry.consecutive_direct_successes.saturating_add(1);
                        if entry.consecutive_direct_successes >= req_successes {
                            g.active_ips.pop(addr);
                            g.total_removals = g.total_removals.saturating_add(1);
                            g.activate_cooldown(key, now_mono_ms);
                            SuccessOutcome::Demoted
                        } else {
                            SuccessOutcome::ActiveProgress {
                                successes: entry.consecutive_direct_successes,
                                required: req_successes,
                            }
                        }
                    }
                } else {
                    SuccessOutcome::Ignored
                }
            }
        };

        self.sync_counts(&g);
        outcome
    }

    /// Manually adds or updates a domain in the autolist immediately, bypassing anti-flapping
    /// cooldowns.
    ///
    /// - `ttl_secs`: `None` uses `config.manual_default_ttl_secs` (`0` = permanent);
    ///   `Some(0)` sets a permanent entry; `Some(n)` expires after `n` seconds.
    /// - `outbound`: optional per-entry outbound override; `None` uses `config.target_outbound`.
    pub fn add_domain(
        &self,
        domain: &str,
        ttl_secs: Option<u64>,
        outbound: Option<&str>,
    ) -> Result<AutolistEntryView> {
        let norm = normalize_and_validate_domain(domain)?;
        if let Some(t) = ttl_secs
            && t > MAX_AUTOLIST_TTL_SECS
        {
            bail!("ttl_secs ({t}) exceeds maximum allowed ({MAX_AUTOLIST_TTL_SECS})");
        }
        if let Some(ob) = outbound {
            validate_outbound_tag(ob)?;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, now_unix_secs) = self.clock.now();
        let outbound_opt = g.normalize_entry_outbound(outbound);

        let key = TargetKey::Domain(norm.clone());
        g.cooldowns.pop(&key);
        let prev_suspect = g.suspects.pop(&key);

        let existing = g
            .active_domains
            .peek(&norm)
            .filter(|e| !e.is_expired(now_mono_ms))
            .cloned();

        let eff_ttl = ttl_secs.unwrap_or(g.cfg.manual_default_ttl_secs);
        let expires_at_mono_ms = g.cfg.ttl_to_deadline_ms(now_mono_ms, eff_ttl);

        let entry = ActiveEntry {
            source: EntrySource::Manual,
            reason: DpiFailureKind::Manual,
            outbound: outbound_opt,
            last_ip: existing
                .as_ref()
                .and_then(|e| e.last_ip)
                .or_else(|| prev_suspect.as_ref().and_then(|s| s.last_ip)),
            failures: existing
                .as_ref()
                .map(|e| e.failures.clone())
                .or_else(|| prev_suspect.map(|s| s.failures))
                .unwrap_or_default(),
            consecutive_direct_successes: 0,
            added_at_unix: existing
                .as_ref()
                .map(|e| e.added_at_unix)
                .unwrap_or(now_unix_secs),
            updated_at_unix: now_unix_secs,
            added_at_mono_ms: now_mono_ms,
            expires_at_mono_ms,
            hits: existing.as_ref().map(|e| e.hits).unwrap_or(0),
        };

        let view = g.domain_entry_view(&norm, &entry, now_mono_ms, now_unix_secs);
        g.insert_active_domain(norm, entry, now_mono_ms);
        g.total_manual_adds = g.total_manual_adds.saturating_add(1);
        self.sync_counts(&g);
        Ok(view)
    }

    /// Manually adds or updates a public IP in the autolist immediately, bypassing anti-flapping
    /// cooldowns. Rejects bogon/private/loopback/poison-stub IPs.
    pub fn add_ip(
        &self,
        ip: IpAddr,
        ttl_secs: Option<u64>,
        outbound: Option<&str>,
    ) -> Result<AutolistIpEntryView> {
        let norm_ip = unwrap_v4_mapped(ip);
        if is_bogon_ip(norm_ip) {
            bail!("refusing to add bogon/private IP '{norm_ip}' to autolist");
        }
        if let Some(t) = ttl_secs
            && t > MAX_AUTOLIST_TTL_SECS
        {
            bail!("ttl_secs ({t}) exceeds maximum allowed ({MAX_AUTOLIST_TTL_SECS})");
        }
        if let Some(ob) = outbound {
            validate_outbound_tag(ob)?;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, now_unix_secs) = self.clock.now();
        if g.cfg.is_poison_ip(norm_ip) {
            bail!("refusing to add configured poison-stub IP '{norm_ip}' to autolist");
        }
        let outbound_opt = g.normalize_entry_outbound(outbound);

        let key = TargetKey::Ip(norm_ip);
        g.cooldowns.pop(&key);
        let prev_suspect = g.suspects.pop(&key);

        let existing = g
            .active_ips
            .peek(&norm_ip)
            .filter(|e| !e.is_expired(now_mono_ms))
            .cloned();

        let eff_ttl = ttl_secs.unwrap_or(g.cfg.manual_default_ttl_secs);
        let expires_at_mono_ms = g.cfg.ttl_to_deadline_ms(now_mono_ms, eff_ttl);

        let entry = ActiveEntry {
            source: EntrySource::Manual,
            reason: DpiFailureKind::Manual,
            outbound: outbound_opt,
            last_ip: None,
            failures: existing
                .as_ref()
                .map(|e| e.failures.clone())
                .or_else(|| prev_suspect.map(|s| s.failures))
                .unwrap_or_default(),
            consecutive_direct_successes: 0,
            added_at_unix: existing
                .as_ref()
                .map(|e| e.added_at_unix)
                .unwrap_or(now_unix_secs),
            updated_at_unix: now_unix_secs,
            added_at_mono_ms: now_mono_ms,
            expires_at_mono_ms,
            hits: existing.as_ref().map(|e| e.hits).unwrap_or(0),
        };

        let view = g.ip_entry_view(norm_ip, &entry, now_mono_ms, now_unix_secs);
        g.insert_active_ip(norm_ip, entry, now_mono_ms);
        g.total_manual_adds = g.total_manual_adds.saturating_add(1);
        self.sync_counts(&g);
        Ok(view)
    }

    /// Removes a domain from the active autolist (and clears pending suspect state).
    /// Returns `Ok(true)` if an unexpired entry was removed, `Ok(false)` if not found.
    /// Removing an active entry engages the anti-flapping cooldown so it does not immediately flap back.
    pub fn remove_domain(&self, domain: &str) -> Result<bool> {
        let norm = normalize_and_validate_domain(domain)?;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, _) = self.clock.now();
        let key = TargetKey::Domain(norm.clone());
        g.suspects.pop(&key);

        let removed = match g.pop_active_domain(&norm) {
            Some(entry) if !entry.is_expired(now_mono_ms) => {
                g.total_removals = g.total_removals.saturating_add(1);
                g.activate_cooldown(key, now_mono_ms);
                true
            }
            Some(_) => {
                g.total_expirations = g.total_expirations.saturating_add(1);
                false
            }
            None => false,
        };
        self.sync_counts(&g);
        Ok(removed)
    }

    /// Removes an IP from the active autolist (and clears pending suspect state).
    /// Returns `true` if an unexpired entry was removed, `false` if not found.
    pub fn remove_ip(&self, ip: IpAddr) -> bool {
        let norm_ip = unwrap_v4_mapped(ip);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, _) = self.clock.now();
        let key = TargetKey::Ip(norm_ip);
        g.suspects.pop(&key);

        let removed = match g.active_ips.pop(&norm_ip) {
            Some(entry) if !entry.is_expired(now_mono_ms) => {
                g.total_removals = g.total_removals.saturating_add(1);
                g.activate_cooldown(key, now_mono_ms);
                true
            }
            Some(_) => {
                g.total_expirations = g.total_expirations.saturating_add(1);
                false
            }
            None => false,
        };
        self.sync_counts(&g);
        removed
    }

    /// Removes all active domains, active IPs, tracked suspects, and anti-flapping cooldowns.
    pub fn clear(&self) -> AutolistClearResult {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, _) = self.clock.now();
        g.purge_expired_domains(now_mono_ms);
        g.purge_expired_ips(now_mono_ms);
        g.purge_expired_suspects(now_mono_ms);
        g.purge_expired_cooldowns(now_mono_ms);

        let res = AutolistClearResult {
            cleared_domains: g.active_domains.len(),
            cleared_ips: g.active_ips.len(),
            cleared_suspects: g.suspects.len(),
            cleared_cooldowns: g.active_cooldown_count(now_mono_ms),
        };
        g.clear_active_domains();
        g.active_ips.clear();
        g.suspects.clear();
        g.cooldowns.clear();
        g.total_removals = g
            .total_removals
            .saturating_add((res.cleared_domains as u64).saturating_add(res.cleared_ips as u64));
        self.sync_counts(&g);
        res
    }

    /// Purges all expired active entries, stale sliding-window suspects, and expired cooldowns.
    pub fn purge_expired(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, _) = self.clock.now();
        g.purge_expired_domains(now_mono_ms);
        g.purge_expired_ips(now_mono_ms);
        g.purge_expired_suspects(now_mono_ms);
        g.purge_expired_cooldowns(now_mono_ms);
        self.sync_counts(&g);
    }

    /// Produces a full, deterministically sorted snapshot of current engine status, counters,
    /// active entries, and sliding-window suspects.
    pub fn snapshot(&self) -> AutolistSnapshot {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, now_unix_secs) = self.clock.now();
        g.purge_expired_domains(now_mono_ms);
        g.purge_expired_ips(now_mono_ms);
        g.purge_expired_suspects(now_mono_ms);
        g.purge_expired_cooldowns(now_mono_ms);
        self.sync_counts(&g);

        let mut domains: Vec<AutolistEntryView> = g
            .active_domains
            .iter()
            .map(|(dom, entry)| g.domain_entry_view(dom, entry, now_mono_ms, now_unix_secs))
            .collect();
        domains.sort_by(|a, b| a.domain.cmp(&b.domain));

        let mut ips: Vec<AutolistIpEntryView> = g
            .active_ips
            .iter()
            .map(|(&ip, entry)| g.ip_entry_view(ip, entry, now_mono_ms, now_unix_secs))
            .collect();
        ips.sort_by_key(|a| a.ip);

        let mut suspects: Vec<AutolistSuspectView> = g
            .suspects
            .iter()
            .map(|(k, st)| AutolistSuspectView {
                target: k.as_display_string(),
                is_ip: k.is_ip(),
                window_failures: st.events.len().min(u32::MAX as usize) as u32,
                failures: st.failures.clone(),
                last_reason: st.last_reason,
                last_ip: st.last_ip,
                first_seen_unix: st.first_seen_unix,
                last_seen_unix: st.last_seen_unix,
            })
            .collect();
        suspects.sort_by(|a, b| a.target.cmp(&b.target));

        AutolistSnapshot {
            version: AUTOLIST_SNAPSHOT_VERSION,
            generated_at_unix: now_unix_secs,
            status: AutolistStatus {
                enabled: self.is_enabled(),
                target_outbound: g.cfg.target_outbound.clone(),
                window_secs: g.cfg.window_secs,
                failure_threshold: g.cfg.failure_threshold,
                dns_poison_threshold: g.cfg.dns_poison_threshold,
                auto_ttl_secs: g.cfg.auto_ttl_secs,
                antiflap_cooldown_secs: g.cfg.antiflap_cooldown_secs,
                max_active_domains: g.cfg.max_active_domains,
                max_active_ips: g.cfg.max_active_ips,
                match_subdomains: g.cfg.match_subdomains,
            },
            stats: AutolistStats {
                active_domains: domains.len(),
                active_ips: ips.len(),
                tracked_suspects: suspects.len(),
                active_cooldowns: g.active_cooldown_count(now_mono_ms),
                total_failures_recorded: g.total_failures_recorded,
                total_tcp_rst: g.total_tcp_rst,
                total_tls_timeout: g.total_tls_timeout,
                total_dns_poisoning: g.total_dns_poisoning,
                total_promotions: g.total_promotions,
                total_manual_adds: g.total_manual_adds,
                total_removals: g.total_removals,
                total_expirations: g.total_expirations,
                total_evictions: g.total_evictions,
                total_cooldown_suppressions: g.total_cooldown_suppressions,
                total_route_hits: g.total_route_hits,
            },
            domains,
            ips,
            suspects,
        }
    }

    /// Exports the current snapshot as JSON for persistence.
    pub fn export_snapshot_json(&self) -> Result<String> {
        let snap = self.snapshot();
        Ok(serde_json::to_string(&snap)?)
    }

    /// Imports active entries from a parsed [`AutolistSnapshot`].
    ///
    /// When `replace` is `true`, existing active entries, suspects, and cooldowns are cleared first.
    /// Entries whose TTL has already elapsed are skipped safely, even if the router clock has not
    /// yet synchronized via NTP (using `ttl_remaining_secs` fallback when `now_unix < generated_at_unix`).
    pub fn import_snapshot(
        &self,
        snap: &AutolistSnapshot,
        replace: bool,
    ) -> Result<AutolistImportReport> {
        if snap.version == 0 || snap.version > AUTOLIST_SNAPSHOT_VERSION {
            bail!(
                "unsupported autolist snapshot version {} (expected 1..={AUTOLIST_SNAPSHOT_VERSION})",
                snap.version
            );
        }

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (now_mono_ms, now_unix_secs) = self.clock.now();
        if replace {
            g.clear_active_domains();
            g.active_ips.clear();
            g.suspects.clear();
            g.cooldowns.clear();
        }

        let mut report = AutolistImportReport::default();

        for item in &snap.domains {
            let Ok(norm) = normalize_and_validate_domain(&item.domain) else {
                report.skipped_invalid += 1;
                continue;
            };
            if item.source == EntrySource::Auto && g.cfg.is_excluded_domain(&norm) {
                report.skipped_invalid += 1;
                continue;
            }
            let Ok(trimmed_ob) = validate_outbound_tag(&item.outbound) else {
                report.skipped_invalid += 1;
                continue;
            };
            let Some(expires_at_mono_ms) = compute_imported_deadline_ms(
                now_mono_ms,
                now_unix_secs,
                snap.generated_at_unix,
                item.expires_at_unix,
                item.ttl_remaining_secs,
            ) else {
                report.skipped_expired += 1;
                continue;
            };
            let outbound = if trimmed_ob.is_empty() || trimmed_ob == g.cfg.target_outbound {
                None
            } else {
                Some(trimmed_ob.to_string())
            };
            let entry = ActiveEntry {
                source: item.source,
                reason: item.reason,
                outbound,
                last_ip: item.last_ip.map(unwrap_v4_mapped),
                failures: item.failures.clone(),
                consecutive_direct_successes: 0,
                added_at_unix: item.added_at_unix,
                updated_at_unix: item.updated_at_unix,
                added_at_mono_ms: now_mono_ms,
                expires_at_mono_ms,
                hits: item.hits,
            };
            g.cooldowns.pop(&TargetKey::Domain(norm.clone()));
            g.suspects.pop(&TargetKey::Domain(norm.clone()));
            g.insert_active_domain(norm, entry, now_mono_ms);
            report.imported_domains += 1;
        }

        for item in &snap.ips {
            let norm_ip = unwrap_v4_mapped(item.ip);
            if g.cfg.is_poison_ip(norm_ip) {
                report.skipped_invalid += 1;
                continue;
            }
            let Ok(trimmed_ob) = validate_outbound_tag(&item.outbound) else {
                report.skipped_invalid += 1;
                continue;
            };
            let Some(expires_at_mono_ms) = compute_imported_deadline_ms(
                now_mono_ms,
                now_unix_secs,
                snap.generated_at_unix,
                item.expires_at_unix,
                item.ttl_remaining_secs,
            ) else {
                report.skipped_expired += 1;
                continue;
            };
            let outbound = if trimmed_ob.is_empty() || trimmed_ob == g.cfg.target_outbound {
                None
            } else {
                Some(trimmed_ob.to_string())
            };
            let entry = ActiveEntry {
                source: item.source,
                reason: item.reason,
                outbound,
                last_ip: None,
                failures: item.failures.clone(),
                consecutive_direct_successes: 0,
                added_at_unix: item.added_at_unix,
                updated_at_unix: item.updated_at_unix,
                added_at_mono_ms: now_mono_ms,
                expires_at_mono_ms,
                hits: item.hits,
            };
            g.cooldowns.pop(&TargetKey::Ip(norm_ip));
            g.suspects.pop(&TargetKey::Ip(norm_ip));
            g.insert_active_ip(norm_ip, entry, now_mono_ms);
            report.imported_ips += 1;
        }

        self.sync_counts(&g);
        Ok(report)
    }

    /// Parses a JSON snapshot string and imports it into the engine.
    pub fn import_snapshot_json(&self, raw: &str, replace: bool) -> Result<AutolistImportReport> {
        if raw.len() > MAX_AUTOLIST_SNAPSHOT_BYTES {
            bail!(
                "autolist snapshot JSON exceeds maximum size of {} bytes",
                MAX_AUTOLIST_SNAPSHOT_BYTES
            );
        }
        let snap: AutolistSnapshot = serde_json::from_str(raw)?;
        self.import_snapshot(&snap, replace)
    }
}

fn normalize_poison_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6net) if v6net.prefix_len() >= 96 => {
            if let Some(v4) = v6net.network().to_ipv4_mapped() {
                let v4_prefix = v6net.prefix_len() - 96;
                if let Ok(mapped) = ipnet::Ipv4Net::new(v4, v4_prefix) {
                    return IpNet::V4(mapped);
                }
            }
            IpNet::V6(v6net)
        }
        other => other,
    }
}

/// Computes the monotonic expiration deadline for an imported snapshot entry.
///
/// Returns `None` if the entry is already expired and should be skipped;
/// returns `Some(None)` if the entry is permanent (no TTL);
/// returns `Some(Some(deadline_mono_ms))` for a live TTL entry.
fn compute_imported_deadline_ms(
    now_mono_ms: u64,
    now_unix_secs: u64,
    generated_at_unix: u64,
    expires_at_unix: Option<u64>,
    ttl_remaining_secs: Option<u64>,
) -> Option<Option<u64>> {
    match (expires_at_unix, ttl_remaining_secs) {
        (None, None) => Some(None),
        (Some(exp), rem_opt) => {
            let now_synced = now_unix_secs >= MIN_SYNCED_UNIX_SECS;
            let exp_synced = exp >= MIN_SYNCED_UNIX_SECS;
            let gen_synced = generated_at_unix >= MIN_SYNCED_UNIX_SECS;
            let rem_secs = if now_synced
                && exp_synced
                && (!gen_synced || now_unix_secs >= generated_at_unix)
            {
                if exp <= now_unix_secs {
                    return None;
                }
                let wall_rem = exp - now_unix_secs;
                match rem_opt {
                    Some(r) => wall_rem.min(r),
                    None => wall_rem,
                }
            } else {
                // Either exported or imported before router NTP sync (1970 epoch) or clock stepped
                // backward: only subtract `exp - generated_at_unix` when both share the same clock
                // domain, preventing a 10-year TTL fabrication when `generated_at_unix == 0`.
                let same_domain = exp_synced == gen_synced;
                match (rem_opt, same_domain) {
                    (Some(r), true) => {
                        let wall_delta = exp.saturating_sub(generated_at_unix);
                        if wall_delta == 0 {
                            return None;
                        }
                        r.min(wall_delta)
                    }
                    (Some(r), false) => r,
                    (None, true) => exp.saturating_sub(generated_at_unix),
                    (None, false) => return None,
                }
            };
            if rem_secs == 0 {
                return None;
            }
            let capped = rem_secs.min(MAX_AUTOLIST_TTL_SECS);
            Some(Some(
                now_mono_ms.saturating_add(capped.saturating_mul(1000)),
            ))
        }
        (None, Some(rem)) => {
            if rem == 0 {
                return None;
            }
            let capped = rem.min(MAX_AUTOLIST_TTL_SECS);
            Some(Some(
                now_mono_ms.saturating_add(capped.saturating_mul(1000)),
            ))
        }
    }
}

/// Normalizes and validates a domain name for autolist storage and API operations.
///
/// Accepts multi-label ASCII/punycode DNS hostnames (with optional trailing FQDN dot) and
/// rejects empty strings, IP literals, single-label hostnames, all-numeric TLDs (RFC 3696),
/// overlong names/labels, and non-LDH characters.
pub fn normalize_and_validate_domain(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    // Accept at most one trailing FQDN root dot; reject malformed `"example.com.."`.
    let norm = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if norm.is_empty() {
        bail!("domain cannot be empty");
    }
    if norm.len() > 253 {
        bail!("domain exceeds maximum length of 253 bytes");
    }
    if norm.parse::<IpAddr>().is_ok()
        || (norm.starts_with('[') && norm.ends_with(']'))
        || norm.contains(':')
    {
        bail!("expected a domain name, got IP/host '{raw}'");
    }
    let mut label_count = 0usize;
    let mut last_label = "";
    for label in norm.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid domain label in '{raw}'");
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            bail!("domain label must start and end with ASCII alphanumeric in '{raw}'");
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            bail!("invalid character in domain '{raw}'");
        }
        label_count += 1;
        last_label = label;
    }
    if label_count < 2 {
        bail!("domain '{raw}' must contain at least two labels");
    }
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        bail!("domain TLD cannot be all-numeric in '{raw}'");
    }
    Ok(norm)
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into plain `IpAddr::V4`.
pub fn unwrap_v4_mapped(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Returns `true` if `addr` is a non-globally-routable / bogon IP address (loopback, unspecified,
/// RFC 1918 private, CGNAT, link-local, TEST-NET, FakeIP/benchmarking, multicast, reserved, ULA,
/// or IPv6 documentation/discard ranges).
pub fn is_bogon_ip(addr: IpAddr) -> bool {
    match unwrap_v4_mapped(addr) {
        IpAddr::V4(v4) => is_bogon_v4(v4),
        IpAddr::V6(v6) => is_bogon_v6(v6),
    }
}

fn is_bogon_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0 // 0.0.0.0/8 (unspecified / sinkhole)
        || o[0] == 10 // 10.0.0.0/8 (RFC 1918)
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 (RFC 6598 CGNAT)
        || o[0] == 127 // 127.0.0.0/8 (loopback / sinkhole)
        || (o[0] == 169 && o[1] == 254) // 169.254.0.0/16 (link-local)
        || (o[0] == 172 && (o[1] & 0xF0) == 16) // 172.16.0.0/12 (RFC 1918)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 (IETF protocol)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 (TEST-NET-1)
        || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16 (RFC 1918)
        || (o[0] == 198 && (o[1] & 0xFE) == 18) // 198.18.0.0/15 (benchmarking / FakeIP)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 (TEST-NET-2)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 (TEST-NET-3)
        || o[0] >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
}

fn is_bogon_v6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    v6.is_unspecified()
        || v6.is_loopback()
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // 100::/64 discard
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
        || (s[0] & 0xFE00) == 0xFC00 // fc00::/7 ULA / FakeIPv6
        || (s[0] & 0xFFC0) == 0xFE80 // fe80::/10 link-local
        || (s[0] & 0xFF00) == 0xFF00 // ff00::/8 multicast
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn test_cfg() -> AutolistConfig {
        AutolistConfig {
            target_outbound: "awg-vpn".to_string(),
            window_secs: 60,
            failure_threshold: 3,
            dns_poison_threshold: 2,
            auto_ttl_secs: 300,
            manual_default_ttl_secs: 0,
            antiflap_cooldown_secs: 60,
            success_demote_threshold: 2,
            ..AutolistConfig::default()
        }
    }

    #[test]
    fn sliding_window_promotes_on_threshold_and_expires_old_events() {
        let eng = AutolistEngine::with_manual_clock(test_cfg(), 10_000, 1_700_000_000);

        // Two TCP RSTs after ClientHello -> stays suspect (2/3)
        assert_eq!(
            eng.observe_tcp_rst(
                Some("Video.Example.COM."),
                Some("93.184.216.34".parse().unwrap()),
                true,
                0,
                Duration::from_millis(120),
            ),
            FailureOutcome::SuspectRecorded {
                window_count: 1,
                threshold: 3,
            }
        );
        assert!(!eng.contains_domain("video.example.com"));

        eng.clock.advance_ms(10_000);
        assert_eq!(
            eng.observe_tls_timeout(
                Some("video.example.com"),
                Some("93.184.216.34".parse().unwrap()),
                0,
                Duration::from_millis(3_000),
            ),
            FailureOutcome::SuspectRecorded {
                window_count: 2,
                threshold: 3,
            }
        );

        // Advance past the 60s sliding window so the first event drops out!
        eng.clock.advance_ms(55_000);
        assert_eq!(
            eng.observe_tcp_rst(
                Some("video.example.com"),
                None,
                true,
                0,
                Duration::from_millis(200),
            ),
            FailureOutcome::SuspectRecorded {
                window_count: 2,
                threshold: 3,
            }
        );
        assert!(!eng.contains_domain("video.example.com"));

        // Third failure inside the active 60s window triggers instant promotion!
        eng.clock.advance_ms(1_000);
        assert_eq!(
            eng.observe_tls_timeout(
                Some("video.example.com"),
                None,
                0,
                Duration::from_millis(2_500),
            ),
            FailureOutcome::Promoted {
                target: "video.example.com".to_string(),
                reason: DpiFailureKind::TlsTimeoutOrStall,
            }
        );
        assert!(eng.contains_domain("video.example.com"));
        // Subdomain matching works automatically
        assert!(eng.contains_domain("cdn.video.example.com"));
        assert!(!eng.contains_domain("other.example.com"));
        // Shared CDN IP must NOT be added to active_ips when domain was known
        assert!(!eng.contains_ip("93.184.216.34".parse().unwrap()));
    }

    #[test]
    fn heuristics_ignore_non_dpi_rst_and_short_tls_timeout_and_detect_dns_poisoning() {
        let mut cfg = test_cfg();
        cfg.extra_poison_cidrs = vec!["195.82.146.214/32".to_string()];
        let eng = AutolistEngine::with_manual_clock(cfg, 10_000, 1_700_000_000);

        // RST after server already sent bytes -> NOT DPI RST
        assert_eq!(
            eng.observe_tcp_rst(
                Some("good.example.com"),
                None,
                true,
                512,
                Duration::from_millis(50)
            ),
            FailureOutcome::Ignored
        );
        // RST without ClientHello -> NOT DPI RST
        assert_eq!(
            eng.observe_tcp_rst(
                Some("good.example.com"),
                None,
                false,
                0,
                Duration::from_millis(50)
            ),
            FailureOutcome::Ignored
        );
        // RST after early_rst_max_ms -> NOT early DPI RST
        assert_eq!(
            eng.observe_tcp_rst(
                Some("good.example.com"),
                None,
                true,
                0,
                Duration::from_secs(10)
            ),
            FailureOutcome::Ignored
        );
        // TLS timeout shorter than tls_stall_min_ms -> ignored
        assert_eq!(
            eng.observe_tls_timeout(
                Some("good.example.com"),
                None,
                0,
                Duration::from_millis(100)
            ),
            FailureOutcome::Ignored
        );

        // Clean public DNS answer -> ignored
        assert_eq!(
            eng.observe_dns_answer("blocked.example.org", &["93.184.216.34".parse().unwrap()]),
            FailureOutcome::Ignored
        );
        // Bogon 127.0.0.1 DNS poisoning (1/2)
        assert_eq!(
            eng.observe_dns_answer("blocked.example.org", &["127.0.0.1".parse().unwrap()]),
            FailureOutcome::SuspectRecorded {
                window_count: 1,
                threshold: 2,
            }
        );
        // Configured ISP stub IP DNS poisoning (2/2 -> promoted!)
        assert_eq!(
            eng.observe_dns_answer("blocked.example.org", &["195.82.146.214".parse().unwrap()]),
            FailureOutcome::Promoted {
                target: "blocked.example.org".to_string(),
                reason: DpiFailureKind::DnsPoisoning,
            }
        );
        assert!(eng.contains_domain("blocked.example.org"));
        assert!(!eng.contains_ip("127.0.0.1".parse().unwrap()));
        assert!(!eng.contains_ip("195.82.146.214".parse().unwrap()));

        // Local/LAN suffixes are excluded from auto-promotion
        assert_eq!(
            eng.observe_dns_answer("printer.local", &["192.168.1.50".parse().unwrap()]),
            FailureOutcome::Ignored
        );
    }

    #[test]
    fn antiflapping_hold_demotion_and_backoff_cooldown() {
        let eng = AutolistEngine::with_manual_clock(test_cfg(), 10_000, 1_700_000_000);

        // Promote domain via 3 RSTs
        for _ in 0..3 {
            eng.record_failure(
                Some("flap.example.com"),
                None,
                DpiFailureKind::TcpRstAfterClientHello,
            );
        }
        assert!(eng.contains_domain("flap.example.com"));

        // Direct success during min-hold (60s) must NOT demote
        eng.clock.advance_ms(30_000);
        assert_eq!(
            eng.record_success(Some("flap.example.com"), None),
            SuccessOutcome::ActiveHeld
        );
        assert!(eng.contains_domain("flap.example.com"));

        // After min-hold expires, requires 2 consecutive successes to demote
        eng.clock.advance_ms(35_000);
        assert_eq!(
            eng.record_success(Some("flap.example.com"), None),
            SuccessOutcome::ActiveProgress {
                successes: 1,
                required: 2,
            }
        );
        assert_eq!(
            eng.record_success(Some("flap.example.com"), None),
            SuccessOutcome::Demoted
        );
        assert!(!eng.contains_domain("flap.example.com"));

        // Immediately after demotion, failures are suppressed by anti-flapping cooldown (60s)
        assert_eq!(
            eng.record_failure(
                Some("flap.example.com"),
                None,
                DpiFailureKind::TcpRstAfterClientHello,
            ),
            FailureOutcome::CooldownSuppressed
        );
        assert!(!eng.contains_domain("flap.example.com"));

        // After cooldown elapses (60s), domain can be promoted again
        eng.clock.advance_ms(61_000);
        for _ in 0..3 {
            eng.record_failure(
                Some("flap.example.com"),
                None,
                DpiFailureKind::TcpRstAfterClientHello,
            );
        }
        assert!(eng.contains_domain("flap.example.com"));

        // Manual removal triggers cooldown with exponential backoff (flap_count=2 -> 120s!)
        assert!(eng.remove_domain("flap.example.com").unwrap());
        eng.clock.advance_ms(70_000);
        assert_eq!(
            eng.record_failure(
                Some("flap.example.com"),
                None,
                DpiFailureKind::TcpRstAfterClientHello,
            ),
            FailureOutcome::CooldownSuppressed
        );

        // Manual add ALWAYS bypasses cooldown immediately
        let added = eng.add_domain("flap.example.com", Some(120), None).unwrap();
        assert_eq!(added.source, EntrySource::Manual);
        assert!(eng.contains_domain("flap.example.com"));

        // Manual entries are NEVER auto-demoted by direct success
        eng.clock.advance_ms(90_000);
        assert_eq!(
            eng.record_success(Some("flap.example.com"), None),
            SuccessOutcome::ActiveHeld
        );
        assert!(eng.contains_domain("flap.example.com"));
    }

    #[test]
    fn ttl_expiration_and_lru_memory_cap_enforced() {
        let mut cfg = test_cfg();
        cfg.max_active_domains = 2;
        cfg.auto_ttl_secs = 30;
        let eng = AutolistEngine::with_manual_clock(cfg, 10_000, 1_700_000_000);

        eng.add_domain("a.example.com", Some(30), None).unwrap();
        eng.add_domain("b.example.com", Some(60), None).unwrap();
        // Touch a.example.com via real route check so b.example.com becomes LRU
        assert!(matches!(
            eng.check_route(Some("a.example.com"), None, Network::Tcp),
            AutolistRouteCheck::Matched { .. }
        ));
        // Adding c.example.com evicts b.example.com (LRU)
        eng.add_domain("c.example.com", Some(60), None).unwrap();

        assert!(eng.contains_domain("a.example.com"));
        assert!(!eng.contains_domain("b.example.com"));
        assert!(eng.contains_domain("c.example.com"));
        // Membership predicates must NOT inflate route hit counters (only the 1 check_route above)
        assert_eq!(eng.snapshot().stats.total_route_hits, 1);

        let snap1 = eng.snapshot();
        assert_eq!(snap1.stats.active_domains, 2);
        assert_eq!(snap1.stats.total_evictions, 1);

        // Advance 35s: a.example.com (TTL 30s) expires, c.example.com (TTL 60s) remains
        eng.clock.advance_ms(35_000);
        assert!(!eng.contains_domain("a.example.com"));
        assert!(eng.contains_domain("c.example.com"));
        assert_eq!(eng.snapshot().stats.active_domains, 1);
    }

    #[test]
    fn json_snapshot_export_import_preserves_ttl_and_handles_ntp_clock_skew() {
        let eng1 = AutolistEngine::with_manual_clock(test_cfg(), 5_000, 1_750_000_000);
        eng1.add_domain("perm.example.com", Some(0), None).unwrap();
        eng1.add_domain("temp.example.com", Some(120), Some("wg-eu"))
            .unwrap();
        eng1.add_ip("1.1.1.1".parse().unwrap(), Some(300), None)
            .unwrap();
        let json = eng1.export_snapshot_json().unwrap();

        // 1. Normal wall-clock progression (+50s): temp has 70s left, perm stays permanent
        let eng2 = AutolistEngine::with_manual_clock(test_cfg(), 1_000, 1_750_000_050);
        let rep = eng2.import_snapshot_json(&json, true).unwrap();
        assert_eq!(rep.imported_domains, 2);
        assert_eq!(rep.imported_ips, 1);
        assert_eq!(rep.skipped_expired, 0);
        assert!(eng2.contains_domain("perm.example.com"));
        assert!(eng2.contains_domain("temp.example.com"));
        assert!(eng2.contains_ip("1.1.1.1".parse().unwrap()));

        let snap2 = eng2.snapshot();
        let temp = snap2
            .domains
            .iter()
            .find(|d| d.domain == "temp.example.com")
            .unwrap();
        assert_eq!(temp.outbound, "wg-eu");
        assert_eq!(temp.ttl_remaining_secs, Some(70));

        // 2. After 200s offline: temp (120s TTL) is skipped as expired; perm + ip survive
        let eng3 = AutolistEngine::with_manual_clock(test_cfg(), 1_000, 1_750_000_200);
        let rep3 = eng3.import_snapshot_json(&json, true).unwrap();
        assert_eq!(rep3.imported_domains, 1);
        assert_eq!(rep3.skipped_expired, 1);
        assert!(eng3.contains_domain("perm.example.com"));
        assert!(!eng3.contains_domain("temp.example.com"));

        // 3. Router pre-NTP boot (1970 epoch): falls back to ttl_remaining_secs (120s, not 55 years!)
        let eng4 = AutolistEngine::with_manual_clock(test_cfg(), 1_000, 42);
        let rep4 = eng4.import_snapshot_json(&json, true).unwrap();
        assert_eq!(rep4.imported_domains, 2);
        let snap4 = eng4.snapshot();
        let temp4 = snap4
            .domains
            .iter()
            .find(|d| d.domain == "temp.example.com")
            .unwrap();
        assert_eq!(temp4.ttl_remaining_secs, Some(120));

        // 4. NTP jump forward at runtime does NOT prematurely expire monotonic TTL
        eng4.clock.set_unix_secs(1_900_000_000);
        assert!(eng4.contains_domain("temp.example.com"));
    }

    #[test]
    fn concurrent_stress_is_thread_safe_and_bounded() {
        let mut cfg = test_cfg();
        cfg.max_active_domains = 64;
        cfg.max_suspects = 128;
        let eng = Arc::new(AutolistEngine::new(cfg));

        let mut handles = Vec::new();
        for t in 0..4 {
            let e = Arc::clone(&eng);
            handles.push(std::thread::spawn(move || {
                for i in 0..100 {
                    let dom = format!("host-{t}-{i}.example.test");
                    for _ in 0..3 {
                        e.record_failure(Some(&dom), None, DpiFailureKind::TcpRstAfterClientHello);
                    }
                    let _ = e.check_route(Some(&dom), None, Network::Tcp);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let snap = eng.snapshot();
        assert!(snap.stats.active_domains <= 64);
        assert_eq!(snap.stats.total_failures_recorded, 1200);
    }

    #[test]
    fn validates_domains_and_rejects_bogon_ips() {
        assert_eq!(
            normalize_and_validate_domain("  Sub.Example.COM. ").unwrap(),
            "sub.example.com"
        );
        assert!(normalize_and_validate_domain("").is_err());
        assert!(normalize_and_validate_domain("localhost").is_err());
        assert!(normalize_and_validate_domain("1.2.3.4").is_err());
        assert!(normalize_and_validate_domain("192.168.1").is_err());
        assert!(normalize_and_validate_domain("999.999.999.999").is_err());
        assert!(normalize_and_validate_domain("-bad.example.com").is_err());
        assert!(normalize_and_validate_domain("bad..example.com").is_err());
        assert!(normalize_and_validate_domain("example.com..").is_err());
        assert!(normalize_and_validate_domain(".").is_err());
        assert!(normalize_and_validate_domain("bad host.com").is_err());

        assert!(is_bogon_ip("0.0.0.0".parse().unwrap()));
        assert!(is_bogon_ip("127.0.0.1".parse().unwrap()));
        assert!(is_bogon_ip("10.0.0.1".parse().unwrap()));
        assert!(is_bogon_ip("100.64.0.1".parse().unwrap()));
        assert!(is_bogon_ip("192.168.90.1".parse().unwrap()));
        assert!(is_bogon_ip("198.18.0.5".parse().unwrap()));
        assert!(is_bogon_ip("::1".parse().unwrap()));
        assert!(is_bogon_ip("fc00::1".parse().unwrap()));
        assert!(is_bogon_ip("2001:db8::1".parse().unwrap()));
        assert!(is_bogon_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_bogon_ip("93.184.216.34".parse().unwrap()));
        assert!(!is_bogon_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_bogon_ip("2606:4700::1111".parse().unwrap()));

        let eng = AutolistEngine::new(test_cfg());
        assert!(
            eng.add_ip("127.0.0.1".parse().unwrap(), None, None)
                .is_err()
        );
        assert!(
            eng.add_ip("192.168.1.1".parse().unwrap(), None, None)
                .is_err()
        );
        assert!(
            eng.add_ip("93.184.216.34".parse().unwrap(), Some(60), None)
                .is_ok()
        );
    }

    #[test]
    fn regression_thresholds_mixed_suspect_stale_success_coalescing_and_snapshot_edges() {
        // 1. Strict `try_new` rejects thresholds above MAX_EVENTS_PER_SUSPECT_CAP or 0;
        //    non-strict `new` clamps so auto-promotion remains reachable.
        let mut over_cfg = test_cfg();
        over_cfg.failure_threshold = 500;
        assert!(AutolistEngine::try_new(over_cfg.clone()).is_err());
        let clamped_eng = AutolistEngine::with_manual_clock(over_cfg, 1_000, 1_750_000_000);
        assert_eq!(
            clamped_eng.snapshot().status.failure_threshold,
            MAX_EVENTS_PER_SUSPECT_CAP as u32
        );

        let mut zero_cfg = test_cfg();
        zero_cfg.dns_poison_threshold = 0;
        assert!(AutolistEngine::try_new(zero_cfg).is_err());

        // 2. Mixed failures + DnsPoisoning always preserves `window_count < threshold`
        let mut mix_cfg = test_cfg();
        mix_cfg.failure_threshold = 5;
        mix_cfg.dns_poison_threshold = 2;
        let eng = AutolistEngine::with_manual_clock(mix_cfg, 10_000, 1_750_000_000);
        for _ in 0..3 {
            eng.record_failure(
                Some("mixed.example.com"),
                None,
                DpiFailureKind::TcpRstAfterClientHello,
            );
        }
        match eng.record_failure(
            Some("mixed.example.com"),
            None,
            DpiFailureKind::DnsPoisoning,
        ) {
            FailureOutcome::SuspectRecorded {
                window_count,
                threshold,
            } => {
                assert!(
                    window_count < threshold,
                    "expected window_count ({window_count}) < threshold ({threshold})"
                );
            }
            other => panic!("expected SuspectRecorded, got {other:?}"),
        }

        // 3. Stale suspect outside sliding window must NOT return SuspectCleared
        eng.clock.advance_ms(70_000);
        assert_eq!(
            eng.record_success(Some("mixed.example.com"), None),
            SuccessOutcome::Ignored
        );

        // 4. `min_event_interval_ms` coalesces rapid bursts while raw IP promotes & demotes cleanly
        let mut burst_cfg = test_cfg();
        burst_cfg.min_event_interval_ms = 500;
        burst_cfg.failure_threshold = 2;
        burst_cfg.antiflap_cooldown_secs = 10;
        burst_cfg.success_demote_threshold = 1;
        let ip_eng = AutolistEngine::with_manual_clock(burst_cfg, 1_000, 1_750_000_000);
        let pub_ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert_eq!(
            ip_eng.record_failure(None, Some(pub_ip), DpiFailureKind::TlsTimeoutOrStall),
            FailureOutcome::SuspectRecorded {
                window_count: 1,
                threshold: 2,
            }
        );
        ip_eng.clock.advance_ms(100);
        assert_eq!(
            ip_eng.record_failure(None, Some(pub_ip), DpiFailureKind::TlsTimeoutOrStall),
            FailureOutcome::Coalesced
        );
        ip_eng.clock.advance_ms(600);
        assert_eq!(
            ip_eng.record_failure(None, Some(pub_ip), DpiFailureKind::TlsTimeoutOrStall),
            FailureOutcome::Promoted {
                target: "93.184.216.34".to_string(),
                reason: DpiFailureKind::TlsTimeoutOrStall,
            }
        );
        assert!(ip_eng.contains_ip(pub_ip));
        ip_eng.clock.advance_ms(11_000);
        assert_eq!(
            ip_eng.record_success(None, Some(pub_ip)),
            SuccessOutcome::Demoted
        );
        assert!(!ip_eng.contains_ip(pub_ip));

        // 5. Snapshot import: ttl_remaining_secs=0 skipped even with future expires_at_unix;
        //    pre-NTP export imported AFTER NTP sync keeps ttl_remaining_secs;
        //    invalid version rejected; bogon IP skipped; IPv4-mapped extra_poison_cidr matches.
        let pre_ntp_eng = AutolistEngine::with_manual_clock(test_cfg(), 1_000, 42);
        pre_ntp_eng
            .add_domain("pre-ntp.example.com", Some(120), None)
            .unwrap();
        let pre_ntp_json = pre_ntp_eng.export_snapshot_json().unwrap();
        let post_ntp_eng = AutolistEngine::with_manual_clock(test_cfg(), 5_000, 1_750_000_000);
        let rep = post_ntp_eng
            .import_snapshot_json(&pre_ntp_json, true)
            .unwrap();
        assert_eq!(rep.imported_domains, 1);
        assert_eq!(rep.skipped_expired, 0);
        assert_eq!(
            post_ntp_eng.snapshot().domains[0].ttl_remaining_secs,
            Some(120)
        );

        let mut zero_rem_snap = post_ntp_eng.snapshot();
        zero_rem_snap.domains[0].ttl_remaining_secs = Some(0);
        zero_rem_snap.domains[0].expires_at_unix = Some(1_750_000_999);
        zero_rem_snap.ips.push(AutolistIpEntryView {
            ip: "127.0.0.1".parse().unwrap(),
            source: EntrySource::Manual,
            reason: DpiFailureKind::Manual,
            outbound: "awg-vpn".to_string(),
            failures: FailureCounters::default(),
            hits: 0,
            added_at_unix: 1_750_000_000,
            updated_at_unix: 1_750_000_000,
            ttl_remaining_secs: None,
            expires_at_unix: None,
        });
        let rep_zero = post_ntp_eng.import_snapshot(&zero_rem_snap, true).unwrap();
        assert_eq!(rep_zero.imported_domains, 0);
        assert_eq!(rep_zero.skipped_expired, 1);
        assert_eq!(rep_zero.skipped_invalid, 1);

        let mut bad_ver = zero_rem_snap;
        bad_ver.version = 99;
        assert!(post_ntp_eng.import_snapshot(&bad_ver, true).is_err());

        // IPv4-mapped extra_poison_cidr matches IPv4 DNS answer
        let mut mapped_cfg = test_cfg();
        mapped_cfg.extra_poison_cidrs = vec!["::ffff:195.82.146.214/128".to_string()];
        let mapped_eng = AutolistEngine::with_manual_clock(mapped_cfg, 1_000, 1_750_000_000);
        assert_eq!(
            mapped_eng.observe_dns_answer(
                "isp-block.example.com",
                &["195.82.146.214".parse().unwrap()]
            ),
            FailureOutcome::SuspectRecorded {
                window_count: 1,
                threshold: 2,
            }
        );

        // 6. IP match with distinct per-entry domain outbound override forces needs_sniff = true
        let multi_eng = AutolistEngine::with_manual_clock(test_cfg(), 1_000, 1_750_000_000);
        multi_eng
            .add_ip("93.184.216.34".parse().unwrap(), None, Some("vpn-a"))
            .unwrap();
        multi_eng
            .add_domain("override.example.com", None, Some("vpn-b"))
            .unwrap();
        match multi_eng.check_route(None, Some("93.184.216.34".parse().unwrap()), Network::Tcp) {
            AutolistRouteCheck::Matched { hit, needs_sniff } => {
                assert_eq!(hit.outbound, "vpn-a");
                assert!(
                    needs_sniff,
                    "distinct domain outbound override must require TCP sniffing on IP match"
                );
            }
            other => panic!("expected Matched, got {other:?}"),
        }
        // When all domain entries expire, unsniffed TCP drops needs_sniff back to false
        let ttl_eng = AutolistEngine::with_manual_clock(test_cfg(), 1_000, 1_750_000_000);
        ttl_eng
            .add_domain("short.example.com", Some(5), None)
            .unwrap();
        assert_eq!(
            ttl_eng.check_route(None, Some("1.1.1.1".parse().unwrap()), Network::Tcp),
            AutolistRouteCheck::NotMatched { needs_sniff: true }
        );
        ttl_eng.clock.advance_ms(6_000);
        assert_eq!(
            ttl_eng.check_route(None, Some("1.1.1.1".parse().unwrap()), Network::Tcp),
            AutolistRouteCheck::NotMatched { needs_sniff: false }
        );

        // 7. Expired MRU prefix ahead of a permanent domain is purged on the first unsniffed TCP
        //    check_route so subsequent SYNs hit the live MRU head in O(1).
        let prefix_eng = AutolistEngine::with_manual_clock(test_cfg(), 1_000, 1_750_000_000);
        prefix_eng
            .add_domain("perm-tail.example.com", Some(0), None)
            .unwrap();
        prefix_eng
            .add_domain("exp-head1.example.com", Some(5), Some("vpn-alt"))
            .unwrap();
        prefix_eng
            .add_domain("exp-head2.example.com", Some(5), Some("vpn-alt"))
            .unwrap();
        prefix_eng.clock.advance_ms(6_000);
        assert_eq!(
            prefix_eng.check_route(None, Some("1.1.1.1".parse().unwrap()), Network::Tcp),
            AutolistRouteCheck::NotMatched { needs_sniff: true }
        );
        {
            let g = prefix_eng.inner.lock().unwrap();
            assert_eq!(
                g.active_domains.len(),
                1,
                "expired MRU prefix must be purged on first unsniffed TCP check"
            );
            assert_eq!(
                g.custom_domain_keys.len(),
                0,
                "custom_domain_keys must remove expired override entries when purged"
            );
        }

        // 8. custom_domain_keys stays accurate across add/overwrite/evict/remove/expire/clear
        //    and empty/dot-only domain strings still behave like None for needs_sniff.
        let mut custom_cfg = test_cfg();
        custom_cfg.max_active_domains = 2;
        let custom_eng = AutolistEngine::with_manual_clock(custom_cfg, 1_000, 1_750_000_000);
        // Adding explicit default target_outbound stores None (not tracked in custom_domain_keys)
        custom_eng
            .add_domain("def.example.com", None, Some("awg-vpn"))
            .unwrap();
        assert_eq!(custom_eng.inner.lock().unwrap().custom_domain_keys.len(), 0);
        // Empty/dot-only domain still computes needs_sniff=true when fallback differs
        assert_eq!(
            custom_eng.peek_route(
                Some("..."),
                Some("1.1.1.1".parse().unwrap()),
                Network::Tcp,
                Some("direct"),
            ),
            AutolistRouteCheck::NotMatched { needs_sniff: true }
        );
        // Overwriting with custom outbound inserts into custom_domain_keys
        custom_eng
            .add_domain("def.example.com", Some(10), Some("vpn-b"))
            .unwrap();
        assert_eq!(custom_eng.inner.lock().unwrap().custom_domain_keys.len(), 1);
        // Second custom outbound -> 2
        custom_eng
            .add_domain("two.example.com", None, Some("vpn-c"))
            .unwrap();
        assert_eq!(custom_eng.inner.lock().unwrap().custom_domain_keys.len(), 2);
        // Evicting LRU (`def.example.com`, custom) by adding default entry -> 1
        custom_eng
            .add_domain("three.example.com", None, None)
            .unwrap();
        assert_eq!(custom_eng.inner.lock().unwrap().custom_domain_keys.len(), 1);
        // Removing remaining custom entry -> 0
        assert!(custom_eng.remove_domain("two.example.com").unwrap());
        assert_eq!(custom_eng.inner.lock().unwrap().custom_domain_keys.len(), 0);
        // Expired custom key is purged lazily via the O(K) custom_domain_keys fast path
        custom_eng
            .add_domain("short-custom.example.com", Some(5), Some("vpn-z"))
            .unwrap();
        custom_eng.clock.advance_ms(6_000);
        assert_eq!(
            custom_eng.peek_route(
                None,
                Some("1.1.1.1".parse().unwrap()),
                Network::Tcp,
                Some("awg-vpn"),
            ),
            AutolistRouteCheck::NotMatched { needs_sniff: false }
        );
        assert_eq!(custom_eng.inner.lock().unwrap().custom_domain_keys.len(), 0);

        // 9. Strict try_new rejects min_event_interval_ms > window_secs and out-of-range fields;
        //    non-strict clamps and never coalesces against an expired window sample.
        let mut bad_window = test_cfg();
        bad_window.window_secs = 0;
        bad_window.min_event_interval_ms = 500;
        assert!(AutolistEngine::try_new(bad_window).is_err());

        let mut bad_ttl = test_cfg();
        bad_ttl.auto_ttl_secs = MAX_AUTOLIST_TTL_SECS + 1;
        assert!(AutolistEngine::try_new(bad_ttl).is_err());

        let mut bad_manual_ttl = test_cfg();
        bad_manual_ttl.manual_default_ttl_secs = MAX_AUTOLIST_TTL_SECS + 1;
        assert!(AutolistEngine::try_new(bad_manual_ttl).is_err());

        let mut bad_cd = test_cfg();
        bad_cd.antiflap_cooldown_secs = MAX_ANTIFLAP_COOLDOWN_SECS + 1;
        assert!(AutolistEngine::try_new(bad_cd).is_err());

        let mut bad_demote = test_cfg();
        bad_demote.success_demote_threshold = 0;
        assert!(AutolistEngine::try_new(bad_demote).is_err());

        let mut bad_cap = test_cfg();
        bad_cap.max_active_domains = 0;
        assert!(AutolistEngine::try_new(bad_cap).is_err());

        let mut bad_interval = test_cfg();
        bad_interval.window_secs = 2;
        bad_interval.min_event_interval_ms = 5_000;
        assert!(AutolistEngine::try_new(bad_interval.clone()).is_err());
        let clamped_iv = AutolistEngine::with_manual_clock(bad_interval, 1_000, 1_750_000_000);
        assert_eq!(
            clamped_iv.record_failure(
                Some("iv.example.com"),
                None,
                DpiFailureKind::TcpRstAfterClientHello,
            ),
            FailureOutcome::SuspectRecorded {
                window_count: 1,
                threshold: 3,
            }
        );
        // After window expires (2500ms > 2000ms), next failure starts a fresh window (not Coalesced)
        clamped_iv.clock.advance_ms(2_500);
        assert_eq!(
            clamped_iv.record_failure(
                Some("iv.example.com"),
                None,
                DpiFailureKind::TcpRstAfterClientHello,
            ),
            FailureOutcome::SuspectRecorded {
                window_count: 1,
                threshold: 3,
            }
        );

        // 10. Subdomain failures under an already-active parent refresh the parent instead of
        //     clobbering its custom outbound or exhausting the LRU cache.
        let mut sub_cfg = test_cfg();
        sub_cfg.max_active_domains = 2;
        let sub_eng = AutolistEngine::with_manual_clock(sub_cfg, 1_000, 1_750_000_000);
        sub_eng
            .add_domain("parent.example.com", None, Some("wg-eu"))
            .unwrap();
        sub_eng.add_domain("keep.example.org", None, None).unwrap();
        for i in 0..5 {
            let sub = format!("rr{i}.parent.example.com");
            assert_eq!(
                sub_eng.record_failure(Some(&sub), None, DpiFailureKind::TcpRstAfterClientHello),
                FailureOutcome::AlreadyActive
            );
        }
        assert!(
            sub_eng.contains_domain("keep.example.org"),
            "subdomain failures must not evict unrelated domains from LRU"
        );
        match sub_eng.peek_route(Some("rr0.parent.example.com"), None, Network::Tcp, None) {
            AutolistRouteCheck::Matched { hit, .. } => {
                assert_eq!(hit.matched_key, "parent.example.com");
                assert_eq!(hit.outbound, "wg-eu");
            }
            other => panic!("expected Matched parent, got {other:?}"),
        }
        assert_eq!(
            sub_eng.snapshot().stats.total_route_hits,
            0,
            "peek_route must not increment total_route_hits"
        );
    }

    #[test]
    fn autolist_hardening_lru_bounds_clock_domains_excluded_import_and_tag_caps() {
        // 1. Unbounded LRU capacities rejected by try_new and clamped safely by new (no OOM/panic).
        for bad_cfg in [
            {
                let mut c = test_cfg();
                c.max_active_domains = usize::MAX;
                c
            },
            {
                let mut c = test_cfg();
                c.max_active_ips = MAX_AUTOLIST_ACTIVE_IPS + 1;
                c
            },
            {
                let mut c = test_cfg();
                c.max_suspects = MAX_AUTOLIST_SUSPECTS + 1;
                c
            },
            {
                let mut c = test_cfg();
                c.max_cooldowns = MAX_AUTOLIST_COOLDOWNS + 1;
                c
            },
        ] {
            assert!(AutolistEngine::try_new(bad_cfg.clone()).is_err());
            let clamped = AutolistEngine::new(bad_cfg);
            {
                let g = clamped.inner.lock().unwrap();
                assert!(g.cfg.max_active_domains <= MAX_AUTOLIST_ACTIVE_DOMAINS);
                assert!(g.cfg.max_active_ips <= MAX_AUTOLIST_ACTIVE_IPS);
                assert!(g.cfg.max_suspects <= MAX_AUTOLIST_SUSPECTS);
                assert!(g.cfg.max_cooldowns <= MAX_AUTOLIST_COOLDOWNS);
            }
        }

        // Unmasked `target_outbound` validation on otherwise valid configs:
        // `try_new` rejects overlong or control-char tags; `new` falls back to `"proxy"`.
        for bad_target in [
            "x".repeat(MAX_AUTOLIST_OUTBOUND_TAG_LEN + 1),
            "bad\ntag".to_string(),
        ] {
            let mut c = test_cfg();
            c.target_outbound = bad_target;
            assert!(AutolistEngine::try_new(c.clone()).is_err());
            let fallback = AutolistEngine::new(c);
            assert_eq!(fallback.target_outbound(), "proxy");
        }

        // Worst-case cap alignment: a 100%-full engine at `MAX_AUTOLIST_*` caps with max-length
        // 128-byte outbound tags must serialize under `MAX_AUTOLIST_SNAPSHOT_BYTES` and round-trip.
        let max_cfg = AutolistConfig {
            max_active_domains: MAX_AUTOLIST_ACTIVE_DOMAINS,
            max_active_ips: MAX_AUTOLIST_ACTIVE_IPS,
            max_suspects: MAX_AUTOLIST_SUSPECTS,
            max_cooldowns: MAX_AUTOLIST_COOLDOWNS,
            ..test_cfg()
        };
        let full_eng = AutolistEngine::with_manual_clock(max_cfg.clone(), 1_000, 1_750_000_000);
        let max_tag = "t".repeat(MAX_AUTOLIST_OUTBOUND_TAG_LEN);
        for i in 0..MAX_AUTOLIST_ACTIVE_DOMAINS {
            let dom = format!("d{i:04}.{}.example.com", "a".repeat(60));
            full_eng
                .add_domain(&dom, Some(3600), Some(&max_tag))
                .unwrap();
        }
        for i in 0..MAX_AUTOLIST_ACTIVE_IPS {
            let ip = IpAddr::V4(Ipv4Addr::new(
                198,
                51,
                ((i >> 8) as u8).saturating_add(1),
                (i & 0xFF) as u8,
            ));
            full_eng.add_ip(ip, Some(3600), Some(&max_tag)).unwrap();
        }
        for i in 0..MAX_AUTOLIST_SUSPECTS {
            let dom = format!("s{i:04}.{}.suspect.test", "b".repeat(60));
            full_eng.record_failure(Some(&dom), None, DpiFailureKind::TcpRstAfterClientHello);
        }
        let full_json = full_eng.export_snapshot_json().unwrap();
        assert!(
            full_json.len() <= MAX_AUTOLIST_SNAPSHOT_BYTES,
            "full snapshot ({} bytes) must fit within MAX_AUTOLIST_SNAPSHOT_BYTES ({})",
            full_json.len(),
            MAX_AUTOLIST_SNAPSHOT_BYTES
        );
        let reloaded = AutolistEngine::with_manual_clock(max_cfg, 1_000, 1_750_000_000);
        let rep_full = reloaded.import_snapshot_json(&full_json, true).unwrap();
        assert_eq!(rep_full.imported_domains, MAX_AUTOLIST_ACTIVE_DOMAINS);
        assert_eq!(rep_full.imported_ips, MAX_AUTOLIST_ACTIVE_IPS);

        // 2. Clock-domain mismatch in `compute_imported_deadline_ms` never fabricates 10-year TTL.
        // Expired wall-clock entry with `generated_at_unix == 0` and `rem == None` -> skipped (`None`).
        assert_eq!(
            compute_imported_deadline_ms(1_000, 1_750_000_000, 0, Some(1_700_000_000), None),
            None
        );
        // Live wall-clock entry with `generated_at_unix == 0` and `rem == None` -> exact 60s remaining.
        assert_eq!(
            compute_imported_deadline_ms(1_000, 1_750_000_000, 0, Some(1_750_000_060), None),
            Some(Some(1_000 + 60_000))
        );
        // Unsynced router (`now < MIN_SYNCED`) + mismatched `gen == 0` & synced `exp` + `rem == None` -> `None`.
        assert_eq!(
            compute_imported_deadline_ms(1_000, 120, 0, Some(1_750_000_060), None),
            None
        );
        // Same clock domain (`now < MIN_SYNCED`, both `gen` and `exp` synced): `rem_opt` capped by `exp - gen`.
        assert_eq!(
            compute_imported_deadline_ms(
                1_000,
                120,
                1_750_000_000,
                Some(1_750_000_045),
                Some(9999)
            ),
            Some(Some(1_000 + 45_000))
        );

        // 3. `import_snapshot` skips `Auto` entries matching `excluded_suffixes`, keeps `Manual`.
        let mut cfg_excl = test_cfg();
        cfg_excl.excluded_suffixes = vec!["corp.internal".to_string()];
        let eng_src = AutolistEngine::with_manual_clock(test_cfg(), 1_000, 1_750_000_000);
        for _ in 0..3 {
            eng_src.record_failure(
                Some("app.corp.internal"),
                None,
                DpiFailureKind::TcpRstAfterClientHello,
            );
        }
        eng_src
            .add_domain("manual.corp.internal", Some(600), None)
            .unwrap();
        let snap = eng_src.snapshot();
        let eng_dst = AutolistEngine::with_manual_clock(cfg_excl, 1_000, 1_750_000_000);
        let rep = eng_dst.import_snapshot(&snap, true).unwrap();
        assert_eq!(rep.imported_domains, 1);
        assert_eq!(rep.skipped_invalid, 1);
        assert!(!eng_dst.contains_domain("app.corp.internal"));
        assert!(eng_dst.contains_domain("manual.corp.internal"));

        // 4. Outbound tag length cap & snapshot JSON size cap.
        let long_ob = "o".repeat(MAX_AUTOLIST_OUTBOUND_TAG_LEN + 1);
        assert!(
            eng_dst
                .add_domain("ok.example.com", None, Some(&long_ob))
                .is_err()
        );
        assert!(
            eng_dst
                .add_ip("93.184.216.34".parse().unwrap(), None, Some(&long_ob))
                .is_err()
        );
        assert!(
            eng_dst
                .add_domain("ok.example.com", None, Some("bad\ntag"))
                .is_err()
        );
        let oversized_json = " ".repeat(MAX_AUTOLIST_SNAPSHOT_BYTES + 1);
        assert!(eng_dst.import_snapshot_json(&oversized_json, true).is_err());
    }
}
