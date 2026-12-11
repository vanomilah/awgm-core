use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lru::LruCache;
use portable_atomic::{AtomicU64, Ordering};
use serde::{Deserialize, Serialize};

use crate::error::{DesyncError, Result};
use crate::profiles::ProfileCatalog;

/// Serialization schema version for [`AdaptiveStrategyCache::export_json`] / `import_json`.
pub const CACHE_PERSIST_VERSION: u32 = 1;

/// Classification of a failed desync attempt driving auto-rotation and anti-flapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// Active TCP RST injection or connection reset by peer (`ECONNRESET`).
    Reset,
    /// Handshake or initial response timed out (DPI blackhole / drop).
    Timeout,
    /// Connection stalled after partial transfer (e.g. 16 KiB TSPU throttle).
    Stall,
    /// Other transport or socket error.
    IoError,
}

impl FailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::Timeout => "timeout",
            Self::Stall => "stall",
            Self::IoError => "io_error",
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Target descriptor used to build multi-level cache keys (`host` → `subnet` → `parent` → `global`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TargetHint {
    pub host: Option<String>,
    pub ip: Option<IpAddr>,
    pub port: u16,
}

impl TargetHint {
    pub fn host(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: Some(host.into()),
            ip: None,
            port,
        }
    }

    pub fn host_and_ip(host: impl Into<String>, ip: IpAddr, port: u16) -> Self {
        Self {
            host: Some(host.into()),
            ip: Some(ip),
            port,
        }
    }

    pub fn ip(ip: IpAddr, port: u16) -> Self {
        Self {
            host: None,
            ip: Some(ip),
            port,
        }
    }
}

/// Tuning parameters for [`AdaptiveStrategyCache`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveCacheConfig {
    /// Maximum number of LRU entries retained across all lookup levels.
    pub max_entries: usize,
    /// Entry expiration TTL since last update.
    pub entry_ttl: Duration,
    /// Maximum number of candidates returned by [`AdaptiveStrategyCache::select_candidates`].
    pub max_attempts: usize,
    /// Maximum concurrent in-flight multi-strategy probes across all hosts.
    pub max_concurrent_probes: usize,
    /// Consecutive failures on a proven winner required before demoting/switching it (hysteresis).
    pub switch_fail_threshold: u32,
    /// Minimum time between strategy switches on the same target (anti-flapping cooldown).
    pub min_switch_interval: Duration,
    /// Base backoff duration when all strategies in the catalog fail consecutively.
    pub exhausted_backoff: Duration,
    /// Maximum exponential backoff cap.
    pub max_backoff: Duration,
    /// When `true`, filter out profiles that require raw IP/TCP sockets.
    pub require_non_raw: bool,
}

impl Default for AdaptiveCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 512,
            entry_ttl: Duration::from_secs(24 * 3600),
            max_attempts: 6,
            max_concurrent_probes: 4,
            switch_fail_threshold: 2,
            min_switch_interval: Duration::from_secs(15),
            exhausted_backoff: Duration::from_secs(60),
            max_backoff: Duration::from_secs(15 * 60),
            require_non_raw: false,
        }
    }
}

impl AdaptiveCacheConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_entries == 0 {
            return Err(DesyncError::InvalidProfile(
                "max_entries must be >= 1".into(),
            ));
        }
        if self.max_attempts == 0 {
            return Err(DesyncError::InvalidProfile(
                "max_attempts must be >= 1".into(),
            ));
        }
        if self.max_concurrent_probes == 0 {
            return Err(DesyncError::InvalidProfile(
                "max_concurrent_probes must be >= 1".into(),
            ));
        }
        if self.switch_fail_threshold == 0 {
            return Err(DesyncError::InvalidProfile(
                "switch_fail_threshold must be >= 1".into(),
            ));
        }
        if self.max_backoff < self.exhausted_backoff {
            return Err(DesyncError::InvalidProfile(
                "max_backoff must be >= exhausted_backoff".into(),
            ));
        }
        Ok(())
    }
}

/// Monotonic millisecond clock abstraction (deterministic in unit tests, `Instant` in production).
pub trait MonotonicClock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Production monotonic clock anchored at creation time.
#[derive(Debug)]
pub struct InstantClock {
    origin: Instant,
}

impl Default for InstantClock {
    fn default() -> Self {
        Self::new()
    }
}

impl InstantClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl MonotonicClock for InstantClock {
    fn now_ms(&self) -> u64 {
        let elapsed = self.origin.elapsed().as_millis();
        u64::try_from(elapsed).unwrap_or(u64::MAX)
    }
}

/// Ordered candidate selection result returned by [`AdaptiveStrategyCache::select_candidates`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionPlan {
    /// Ordered profile IDs to attempt (best first). Empty if target is in exhausted backoff.
    pub candidates: Vec<String>,
    /// Confidence level for `candidates[0]`:
    /// - `2`: confirmed winner on exact host or subnet;
    /// - `1`: prior from parent domain or global level;
    /// - `0`: cold / probing.
    pub confidence: u8,
    /// True if all strategies recently failed and the target is cooling down.
    pub in_backoff: bool,
    /// Remaining backoff milliseconds before next probe is permitted (`0` if not in backoff).
    pub retry_after_ms: u64,
    /// True when callers with a fallback tunnel (`desyncFallback`) should route via fallback.
    pub fallback_recommended: bool,
}

/// Decision returned by [`AdaptiveStrategyCache::record_failure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationOutcome {
    /// Keep using the current proven strategy (hysteresis or anti-flapping cooldown suppressed switch).
    KeepCurrent {
        profile_id: String,
        suppressed_flap: bool,
    },
    /// Rotate to the next recommended strategy ID.
    RotateTo { next_profile_id: String },
    /// All eligible strategies have failed; target entered backoff (`retry_after`).
    Exhausted { retry_after: Duration },
}

/// 32-bit MIPS-safe lock-free counters using [`portable_atomic::AtomicU64`].
#[derive(Debug, Default)]
pub struct CacheMetrics {
    pub lookups: AtomicU64,
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub successes: AtomicU64,
    pub failures: AtomicU64,
    pub rotations: AtomicU64,
    pub flaps_suppressed: AtomicU64,
    pub backoffs_entered: AtomicU64,
    pub evictions: AtomicU64,
    pub probe_permits_denied: AtomicU64,
}

/// Plain serializable snapshot of [`CacheMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheMetricsSnapshot {
    pub lookups: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub successes: u64,
    pub failures: u64,
    pub rotations: u64,
    pub flaps_suppressed: u64,
    pub backoffs_entered: u64,
    pub evictions: u64,
    pub probe_permits_denied: u64,
}

impl CacheMetrics {
    pub fn snapshot(&self) -> CacheMetricsSnapshot {
        CacheMetricsSnapshot {
            lookups: self.lookups.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            successes: self.successes.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            rotations: self.rotations.load(Ordering::Relaxed),
            flaps_suppressed: self.flaps_suppressed.load(Ordering::Relaxed),
            backoffs_entered: self.backoffs_entered.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            probe_permits_denied: self.probe_permits_denied.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StrategyScore {
    successes: u64,
    failures: u64,
    consec_failures: u32,
    ewma_rtt_ms: f64,
    last_failure: Option<FailureKind>,
}

impl Default for StrategyScore {
    fn default() -> Self {
        Self {
            successes: 0,
            failures: 0,
            consec_failures: 0,
            ewma_rtt_ms: 0.0,
            last_failure: None,
        }
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    scores: HashMap<String, StrategyScore>,
    active_winner: Option<String>,
    updated_ms: u64,
    expires_at_ms: u64,
    updated_unix_secs: u64,
    last_switch_ms: Option<u64>,
    last_switch_unix_secs: Option<u64>,
    backoff_until_ms: Option<u64>,
    exhaust_rounds: u32,
}

impl CacheEntry {
    fn new(now_ms: u64, ttl_ms: u64) -> Self {
        Self {
            scores: HashMap::new(),
            active_winner: None,
            updated_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            updated_unix_secs: unix_now_secs(),
            last_switch_ms: None,
            last_switch_unix_secs: None,
            backoff_until_ms: None,
            exhaust_rounds: 0,
        }
    }

    fn is_expired(&self, now_ms: u64) -> bool {
        now_ms > self.expires_at_ms
    }

    fn in_backoff(&self, now_ms: u64) -> Option<u64> {
        let until = self.backoff_until_ms?;
        if now_ms < until {
            Some(until - now_ms)
        } else {
            None
        }
    }
}

/// Serializable per-entry diagnostics snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntrySnapshot {
    pub key: String,
    pub active_winner: Option<String>,
    pub successes: u64,
    pub failures: u64,
    pub ewma_rtt_ms: f64,
    pub in_backoff: bool,
    pub retry_after_ms: u64,
}

/// Complete cache diagnostics snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheSnapshot {
    pub route_token: String,
    pub entry_count: usize,
    pub active_probes: usize,
    pub metrics: CacheMetricsSnapshot,
    pub entries: Vec<EntrySnapshot>,
}

/// Per-strategy score row for UI diagnostics (`FircDesyncDiagnostics` / `SingboxDesyncDiagnostics`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetailedStrategyScore {
    pub success: u64,
    pub failure: u64,
    pub latency_ms: u64,
    pub last_reason: String,
}

/// Per-entry detailed snapshot preserving per-strategy scores and wall-clock update timestamp.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetailedEntrySnapshot {
    pub key: String,
    pub updated_unix_secs: u64,
    pub active_winner: Option<String>,
    pub in_backoff: bool,
    pub retry_after_ms: u64,
    pub strategies: HashMap<String, DetailedStrategyScore>,
}

/// Complete bounded detailed snapshot used by Clash `/desync` and `fircd` `desync_stats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetailedCacheSnapshot {
    pub route_token: String,
    pub entry_count: usize,
    pub entries_truncated: bool,
    pub active_probes: usize,
    pub current_winner: Option<String>,
    pub last_switch_unix_secs: Option<u64>,
    pub entries: Vec<DetailedEntrySnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedEntry {
    key: String,
    active_winner: Option<String>,
    #[serde(default)]
    updated_unix_secs: u64,
    scores: HashMap<String, StrategyScore>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCache {
    version: u32,
    route_token: String,
    entries: Vec<PersistedEntry>,
}

struct CacheInner {
    route_token: String,
    lru: LruCache<String, CacheEntry>,
    active_probes: HashSet<String>,
}

/// RAII permit guaranteeing bounded concurrent probing per host and globally.
pub struct ProbePermit {
    inner: Arc<Mutex<CacheInner>>,
    key: String,
}

impl ProbePermit {
    pub fn key(&self) -> &str {
        &self.key
    }
}

impl Drop for ProbePermit {
    fn drop(&mut self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_probes.remove(&self.key);
    }
}

/// Thread-safe, 32-bit MIPS-safe adaptive strategy cache with LRU eviction, multi-level
/// (`host` → `subnet` → `parent_domain` → `global`) scoring, auto-rotation on RST/timeout/stall,
/// anti-flapping hysteresis + cooldown, and exponential exhausted backoff.
pub struct AdaptiveStrategyCache {
    catalog: ProfileCatalog,
    eligible_ids: Vec<String>,
    cfg: AdaptiveCacheConfig,
    clock: Arc<dyn MonotonicClock>,
    inner: Arc<Mutex<CacheInner>>,
    metrics: CacheMetrics,
    mutation_seq: AtomicU64,
}

impl AdaptiveStrategyCache {
    pub fn new(catalog: ProfileCatalog, cfg: AdaptiveCacheConfig) -> Result<Self> {
        Self::with_clock(catalog, cfg, Arc::new(InstantClock::new()))
    }

    pub fn with_clock(
        catalog: ProfileCatalog,
        cfg: AdaptiveCacheConfig,
        clock: Arc<dyn MonotonicClock>,
    ) -> Result<Self> {
        cfg.validate()?;
        let eligible_ids: Vec<String> = catalog
            .profiles()
            .iter()
            .filter(|p| !cfg.require_non_raw || !p.requires_raw())
            .map(|p| p.id.clone())
            .collect();
        if eligible_ids.is_empty() {
            return Err(DesyncError::InvalidProfile(
                "no eligible profiles remain after filtering".into(),
            ));
        }
        let cap = NonZeroUsize::new(cfg.max_entries).expect("validated max_entries >= 1");
        Ok(Self {
            catalog,
            eligible_ids,
            cfg,
            clock,
            inner: Arc::new(Mutex::new(CacheInner {
                route_token: "default".to_string(),
                lru: LruCache::new(cap),
                active_probes: HashSet::new(),
            })),
            metrics: CacheMetrics::default(),
            mutation_seq: AtomicU64::new(0),
        })
    }

    pub fn mutation_seq(&self) -> u64 {
        self.mutation_seq.load(Ordering::Acquire)
    }

    pub fn catalog(&self) -> &ProfileCatalog {
        &self.catalog
    }

    pub fn config(&self) -> &AdaptiveCacheConfig {
        &self.cfg
    }

    pub fn metrics(&self) -> &CacheMetrics {
        &self.metrics
    }

    /// Updates the active WAN route token (scoping future lookups cleanly per ISP/WAN route).
    /// Returns `true` if the token changed.
    pub fn set_route_token(&self, token: impl AsRef<str>) -> bool {
        let normalized = normalize_route_token(token.as_ref());
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.route_token == normalized {
            return false;
        }
        guard.route_token = normalized;
        true
    }

    pub fn route_token(&self) -> String {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.route_token.clone()
    }

    /// Clears all cached strategy entries and resets active backoff state.
    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.lru.clear();
        self.mutation_seq.fetch_add(1, Ordering::AcqRel);
    }

    /// Acquires an RAII probe permit for `target` if neither this host nor the global concurrency
    /// limit is saturated.
    pub fn try_acquire_probe(&self, target: &TargetHint) -> Option<ProbePermit> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let primary = build_lookup_keys(target, &guard.route_token)
            .into_iter()
            .next()?;
        if guard.active_probes.contains(&primary)
            || guard.active_probes.len() >= self.cfg.max_concurrent_probes
        {
            self.metrics
                .probe_permits_denied
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        guard.active_probes.insert(primary.clone());
        Some(ProbePermit {
            inner: Arc::clone(&self.inner),
            key: primary,
        })
    }

    /// Selects an ordered list of candidate profile IDs for `target`.
    /// Returns the ordered list of candidate profile IDs to attempt for `target` without
    /// incrementing lookup/hit/miss metrics or mutating LRU recency order.
    pub fn peek_candidates(&self, target: &TargetHint) -> SelectionPlan {
        self.select_candidates_inner(target, false)
    }

    /// Returns the ordered list of candidate profile IDs to attempt for `target`.
    pub fn select_candidates(&self, target: &TargetHint) -> SelectionPlan {
        self.select_candidates_inner(target, true)
    }

    fn select_candidates_inner(&self, target: &TargetHint, record_metrics: bool) -> SelectionPlan {
        let now_ms = self.clock.now_ms();
        if record_metrics {
            self.metrics.lookups.fetch_add(1, Ordering::Relaxed);
        }

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let keys = build_lookup_keys(target, &guard.route_token);

        // Check primary key backoff first.
        if let Some(primary) = keys.first() {
            let expired = guard
                .lru
                .peek(primary)
                .is_some_and(|e| e.is_expired(now_ms));
            if expired {
                if record_metrics {
                    guard.lru.pop(primary);
                }
            } else {
                let entry_opt = if record_metrics {
                    guard.lru.get(primary)
                } else {
                    guard.lru.peek(primary)
                };
                if let Some(entry) = entry_opt
                    && let Some(rem) = entry.in_backoff(now_ms)
                {
                    return SelectionPlan {
                        candidates: Vec::new(),
                        confidence: 0,
                        in_backoff: true,
                        retry_after_ms: rem,
                        fallback_recommended: true,
                    };
                }
            }
        }

        // Gather unexpired entries along the key hierarchy, touching LRU from least-specific to
        // most-specific so `host:` remains MRU, then reverse back to most-specific-first order.
        let mut level_entries: Vec<(usize, CacheEntry)> = Vec::with_capacity(keys.len());
        for (level_idx, key) in keys.iter().enumerate().rev() {
            let expired = guard.lru.peek(key).is_some_and(|e| e.is_expired(now_ms));
            if expired {
                if record_metrics {
                    guard.lru.pop(key);
                }
                continue;
            }
            let entry_opt = if record_metrics {
                guard.lru.get(key)
            } else {
                guard.lru.peek(key)
            };
            if let Some(entry) = entry_opt {
                level_entries.push((level_idx, entry.clone()));
            }
        }
        level_entries.reverse();
        drop(guard);

        let mut ranked = self.rank_candidates(&keys, &level_entries);
        let top_confidence = ranked.first().map_or(0, |(_, conf, _)| *conf);
        if record_metrics {
            if top_confidence >= 2 {
                self.metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
            } else {
                self.metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
            }
        }

        ranked.truncate(self.cfg.max_attempts);
        let candidates = ranked.into_iter().map(|(id, _, _)| id).collect();
        SelectionPlan {
            candidates,
            confidence: top_confidence,
            in_backoff: false,
            retry_after_ms: 0,
            fallback_recommended: false,
        }
    }

    /// Records a successful handshake/response under `profile_id` with observed `rtt`.
    pub fn record_success(&self, target: &TargetHint, profile_id: &str, rtt: Duration) {
        if !self.eligible_ids.iter().any(|id| id == profile_id) {
            return;
        }
        let now_ms = self.clock.now_ms();
        let ttl_ms = duration_to_ms(self.cfg.entry_ttl);
        let rtt_ms = (rtt.as_secs_f64() * 1000.0).clamp(0.1, 60_000.0);
        self.metrics.successes.fetch_add(1, Ordering::Relaxed);

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let keys = build_lookup_keys(target, &guard.route_token);
        let limit = keys.len().min(self.cfg.max_entries);
        // Iterate least-specific -> most-specific so `host:` (primary) is inserted last (MRU)
        // and cannot be evicted mid-call when `max_entries < keys.len()`.
        for key in keys[..limit].iter().rev() {
            let entry = get_or_insert_entry(&mut guard.lru, key, now_ms, ttl_ms, &self.metrics);
            if entry.is_expired(now_ms) {
                *entry = CacheEntry::new(now_ms, ttl_ms);
            }
            entry.updated_ms = now_ms;
            entry.expires_at_ms = now_ms.saturating_add(ttl_ms);
            entry.updated_unix_secs = unix_now_secs();
            entry.backoff_until_ms = None;
            entry.exhaust_rounds = 0;

            let sc = entry.scores.entry(profile_id.to_string()).or_default();
            sc.successes = sc.successes.saturating_add(1);
            sc.consec_failures = 0;
            sc.last_failure = None;
            sc.ewma_rtt_ms = if sc.ewma_rtt_ms <= 0.0 {
                rtt_ms
            } else {
                sc.ewma_rtt_ms * 0.7 + rtt_ms * 0.3
            };

            if entry.active_winner.as_deref() != Some(profile_id) {
                if entry.active_winner.is_some() {
                    entry.last_switch_ms = Some(now_ms);
                    entry.last_switch_unix_secs = Some(entry.updated_unix_secs);
                }
                entry.active_winner = Some(profile_id.to_string());
            }
        }
        self.mutation_seq.fetch_add(1, Ordering::AcqRel);
    }

    /// Records a failure (`RST` / `Timeout` / `Stall` / `IoError`) for `profile_id` and returns
    /// whether to keep the current proven strategy (anti-flapping), rotate to the next candidate,
    /// or enter exhausted backoff.
    pub fn record_failure(
        &self,
        target: &TargetHint,
        profile_id: &str,
        kind: FailureKind,
    ) -> RotationOutcome {
        let now_ms = self.clock.now_ms();
        let ttl_ms = duration_to_ms(self.cfg.entry_ttl);
        let min_switch_ms = duration_to_ms(self.cfg.min_switch_interval);

        if !self.eligible_ids.iter().any(|id| id == profile_id) {
            // Ignore unknown/ineligible profile IDs without polluting cache scores or metrics.
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let keys = build_lookup_keys(target, &guard.route_token);
            if let Some(primary) = keys.first()
                && let Some(entry) = guard.lru.peek(primary)
                && !entry.is_expired(now_ms)
            {
                if let Some(rem) = entry.in_backoff(now_ms) {
                    return RotationOutcome::Exhausted {
                        retry_after: Duration::from_millis(rem),
                    };
                }
                if let Some(w) = &entry.active_winner {
                    return RotationOutcome::KeepCurrent {
                        profile_id: w.clone(),
                        suppressed_flap: false,
                    };
                }
            }
            return RotationOutcome::RotateTo {
                next_profile_id: self.eligible_ids[0].clone(),
            };
        }

        self.metrics.failures.fetch_add(1, Ordering::Relaxed);

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let keys = build_lookup_keys(target, &guard.route_token);

        // If the primary key is already in exhausted backoff, return remaining backoff without
        // mutating post-backoff scores or prematurely escalating `exhaust_rounds`.
        if let Some(primary) = keys.first() {
            let expired = guard
                .lru
                .peek(primary)
                .is_some_and(|e| e.is_expired(now_ms));
            if expired {
                guard.lru.pop(primary);
            } else if let Some(entry) = guard.lru.peek(primary)
                && let Some(rem) = entry.in_backoff(now_ms)
            {
                return RotationOutcome::Exhausted {
                    retry_after: Duration::from_millis(rem),
                };
            }
        }

        // Update failure counts on primary (host/subnet) and parent keys, leaving global untouched.
        // Cap to `max_entries` and iterate least-specific -> most-specific so `primary_key` is
        // updated last (MRU) and is guaranteed not to be evicted before evaluating rotation below.
        let non_global_len = if keys.len() > 1 {
            keys.len() - 1
        } else {
            keys.len()
        };
        let limit = non_global_len.min(self.cfg.max_entries);
        for key in keys[..limit].iter().rev() {
            let entry = get_or_insert_entry(&mut guard.lru, key, now_ms, ttl_ms, &self.metrics);
            if entry.is_expired(now_ms) {
                *entry = CacheEntry::new(now_ms, ttl_ms);
            }
            entry.updated_ms = now_ms;
            entry.expires_at_ms = now_ms.saturating_add(ttl_ms);
            entry.updated_unix_secs = unix_now_secs();
            let sc = entry.scores.entry(profile_id.to_string()).or_default();
            sc.failures = sc.failures.saturating_add(1);
            sc.consec_failures = sc.consec_failures.saturating_add(1);
            sc.last_failure = Some(kind);
        }
        self.mutation_seq.fetch_add(1, Ordering::AcqRel);

        // Evaluate rotation/anti-flapping decision on the primary key.
        let primary_key = match keys.first() {
            Some(k) => k.clone(),
            None => {
                return RotationOutcome::Exhausted {
                    retry_after: self.cfg.exhausted_backoff,
                };
            }
        };

        let outcome = {
            let entry =
                get_or_insert_entry(&mut guard.lru, &primary_key, now_ms, ttl_ms, &self.metrics);
            let is_proven_winner = entry.active_winner.as_deref() == Some(profile_id)
                && entry
                    .scores
                    .get(profile_id)
                    .is_some_and(|s| s.successes > 0);

            if is_proven_winner {
                let consec = entry
                    .scores
                    .get(profile_id)
                    .map_or(0, |s| s.consec_failures);
                // 1. Hysteresis: tolerate transient failures below `switch_fail_threshold`.
                if consec < self.cfg.switch_fail_threshold {
                    self.metrics
                        .flaps_suppressed
                        .fetch_add(1, Ordering::Relaxed);
                    return RotationOutcome::KeepCurrent {
                        profile_id: profile_id.to_string(),
                        suppressed_flap: true,
                    };
                }
                // 2. Cooldown: suppress oscillation if a switch just occurred within `min_switch_interval`
                //    unless failures have reached `2 * switch_fail_threshold` (hard outage override).
                if let Some(last_sw) = entry.last_switch_ms
                    && now_ms.saturating_sub(last_sw) < min_switch_ms
                    && consec < self.cfg.switch_fail_threshold.saturating_mul(2)
                {
                    self.metrics
                        .flaps_suppressed
                        .fetch_add(1, Ordering::Relaxed);
                    return RotationOutcome::KeepCurrent {
                        profile_id: profile_id.to_string(),
                        suppressed_flap: true,
                    };
                }
            }

            // Check whether any other eligible candidate hasn't already failed in this probe cycle.
            let next_candidate = self.pick_next_after_failure(entry, profile_id);
            match next_candidate {
                Some(next_id) => {
                    if entry.active_winner.as_deref() == Some(profile_id) {
                        entry.active_winner = None;
                    }
                    entry.last_switch_ms = Some(now_ms);
                    entry.last_switch_unix_secs = Some(unix_now_secs());
                    self.metrics.rotations.fetch_add(1, Ordering::Relaxed);
                    RotationOutcome::RotateTo {
                        next_profile_id: next_id,
                    }
                }
                None => {
                    // All eligible profiles failed consecutively — enter exponential backoff.
                    entry.active_winner = None;
                    entry.exhaust_rounds = entry.exhaust_rounds.saturating_add(1);
                    let shift = (entry.exhaust_rounds.saturating_sub(1)).min(8);
                    let base_ms = duration_to_ms(self.cfg.exhausted_backoff);
                    let max_ms = duration_to_ms(self.cfg.max_backoff);
                    let backoff_ms = base_ms.saturating_mul(1u64 << shift).min(max_ms).max(1);
                    entry.backoff_until_ms = Some(now_ms.saturating_add(backoff_ms));
                    // Reset consecutive failure counters so the next probe cycle after backoff starts fresh.
                    for sc in entry.scores.values_mut() {
                        sc.consec_failures = 0;
                    }
                    self.metrics
                        .backoffs_entered
                        .fetch_add(1, Ordering::Relaxed);
                    RotationOutcome::Exhausted {
                        retry_after: Duration::from_millis(backoff_ms),
                    }
                }
            }
        };

        // Once the primary key demotes/rotates away from `profile_id`, clear stale `active_winner`
        // on secondary (`subnet:`/`domain:`) keys using `peek_mut` so `primary_key` stays MRU.
        for key in keys[..limit].iter().skip(1) {
            if let Some(sec) = guard.lru.peek_mut(key)
                && sec.active_winner.as_deref() == Some(profile_id)
                && sec
                    .scores
                    .get(profile_id)
                    .is_some_and(|s| s.consec_failures >= self.cfg.switch_fail_threshold)
            {
                sec.active_winner = None;
            }
        }

        outcome
    }

    fn pick_next_after_failure(&self, entry: &CacheEntry, failed_id: &str) -> Option<String> {
        // Prefer untried or 0-consec-fail eligible strategies in catalog order, preferring ones with
        // previous successes over completely cold ones.
        let mut best_proven: Option<(&String, f64)> = None;
        let mut first_untried: Option<&String> = None;

        for id in &self.eligible_ids {
            if id == failed_id {
                continue;
            }
            match entry.scores.get(id) {
                None => {
                    if first_untried.is_none() {
                        first_untried = Some(id);
                    }
                }
                Some(sc) if sc.consec_failures == 0 => {
                    if sc.successes > 0 {
                        let lat = if sc.ewma_rtt_ms > 0.0 {
                            sc.ewma_rtt_ms
                        } else {
                            500.0
                        };
                        if best_proven.is_none_or(|(_, b_lat)| lat < b_lat) {
                            best_proven = Some((id, lat));
                        }
                    } else if first_untried.is_none() {
                        first_untried = Some(id);
                    }
                }
                Some(_) => {
                    // Already failed in the current probe sweep.
                }
            }
        }

        if let Some((id, _)) = best_proven {
            return Some(id.clone());
        }
        first_untried.cloned()
    }

    fn rank_candidates(
        &self,
        keys: &[String],
        level_entries: &[(usize, CacheEntry)],
    ) -> Vec<(String, u8, f64)> {
        struct ScoredCandidate {
            id: String,
            winner_tier: u8,
            conf: u8,
            score: f64,
            cat_idx: usize,
        }

        let mut scored: Vec<ScoredCandidate> = Vec::with_capacity(self.eligible_ids.len());

        for (cat_idx, id) in self.eligible_ids.iter().enumerate() {
            let mut total_score = 0.0f64;
            let mut best_conf = 0u8;
            let mut winner_tier = 0u8;
            let mut retained_at_more_specific = false;
            let mut demoted_at_more_specific = false;

            for (level_idx, entry) in level_entries {
                let key = &keys[*level_idx];
                // Explicit specificity tiers (`host: 4 > subnet: 3 > domain: 2 > global: 1`)
                // guarantee a confirmed active winner at a more-specific level can never be
                // inverted by historical non-winner scores combined with broader winners.
                let (is_specific, tier, weight) = if key.starts_with("host:") {
                    (true, 4u8, 10.0)
                } else if key.starts_with("subnet:") {
                    (true, 3u8, 3.5)
                } else if key.starts_with("domain:") {
                    (false, 2u8, 1.2)
                } else {
                    (false, 1u8, 0.5)
                };
                if let Some(sc) = entry.scores.get(id) {
                    let s = sc.successes as f64;
                    let f = sc.failures as f64;
                    let cf = sc.consec_failures as f64;
                    let rate = (s + 1.0) / (s + f + 2.0);
                    let lat_bonus = if sc.ewma_rtt_ms > 0.0 && sc.successes > 0 {
                        (1000.0 / (sc.ewma_rtt_ms + 50.0)).min(2.0) * 0.15
                    } else {
                        0.0
                    };
                    // Only an active, non-demoted winner with prior successes elevates tier/conf.
                    // A less-specific level must neither override active failures nor penalize an
                    // active winner already confirmed at a more-specific level.
                    let is_retained_winner = !demoted_at_more_specific
                        && entry.active_winner.as_deref() == Some(id.as_str())
                        && sc.successes > 0;
                    if is_retained_winner {
                        retained_at_more_specific = true;
                        if tier > winner_tier {
                            winner_tier = tier;
                        }
                        let conf = if is_specific { 2 } else { 1 };
                        if conf > best_conf {
                            best_conf = conf;
                        }
                        total_score += (rate * 2.0 + lat_bonus + 3.0) * weight;
                    } else if retained_at_more_specific {
                        // Do not let broader-level failures from other hosts penalize an exact
                        // more-specific winner; allow only positive reinforcement when healthy.
                        if sc.consec_failures == 0 {
                            let contrib = ((rate - 0.5) * 2.0 + lat_bonus) * weight;
                            if contrib > 0.0 {
                                total_score += contrib;
                            }
                        }
                    } else if sc.consec_failures > 0 {
                        demoted_at_more_specific = true;
                        // Penalty `3.0 * cf` strictly exceeds max `(rate - 0.5) * 2.0 + lat_bonus`
                        // (1.30), guaranteeing demoted strategies rank below untried candidates.
                        total_score += ((rate - 0.5) * 2.0 - cf * 3.0 + lat_bonus) * weight;
                    } else {
                        // Historical non-winner (e.g. post-exhaustion or imported without winner):
                        // never elevates `winner_tier`/`best_conf`, and low rates rank below untried.
                        let contrib = ((rate - 0.5) * 2.0 + lat_bonus) * weight;
                        if !demoted_at_more_specific || contrib < 0.0 {
                            total_score += contrib;
                        }
                    }
                }
            }
            // Small catalog-order tie-breaker so cold lookups preserve curated champion ordering.
            let tie_break = -(cat_idx as f64) * 1e-4;
            scored.push(ScoredCandidate {
                id: id.clone(),
                winner_tier,
                conf: best_conf,
                score: total_score + tie_break,
                cat_idx,
            });
        }

        scored.sort_by(|a, b| {
            b.winner_tier
                .cmp(&a.winner_tier)
                .then_with(|| b.conf.cmp(&a.conf))
                .then_with(|| b.score.total_cmp(&a.score))
                .then_with(|| a.cat_idx.cmp(&b.cat_idx))
        });

        scored
            .into_iter()
            .map(|c| (c.id, c.conf, c.score))
            .collect()
    }

    /// Captures a serializable snapshot of cache state and metrics for diagnostics/UI.
    pub fn snapshot(&self) -> CacheSnapshot {
        self.snapshot_bounded(usize::MAX)
    }

    /// Captures a serializable snapshot whose `entries` vector is bounded to `max_entries`
    /// while preserving accurate total `entry_count` and aggregate `metrics`.
    pub fn snapshot_bounded(&self, max_entries: usize) -> CacheSnapshot {
        let now_ms = self.clock.now_ms();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let mut total_count = 0usize;
        let mut entries = Vec::new();
        for (k, e) in guard.lru.iter() {
            if e.is_expired(now_ms) {
                continue;
            }
            total_count += 1;
            if entries.len() >= max_entries {
                continue;
            }
            let (succ, fail, rtt) = match e.active_winner.as_deref().and_then(|w| e.scores.get(w)) {
                Some(sc) => (sc.successes, sc.failures, sc.ewma_rtt_ms),
                None => {
                    let s: u64 = e
                        .scores
                        .values()
                        .fold(0u64, |acc, v| acc.saturating_add(v.successes));
                    let f: u64 = e
                        .scores
                        .values()
                        .fold(0u64, |acc, v| acc.saturating_add(v.failures));
                    (s, f, 0.0)
                }
            };
            let retry_after_ms = e.in_backoff(now_ms).unwrap_or(0);
            entries.push(EntrySnapshot {
                key: k.clone(),
                active_winner: e.active_winner.clone(),
                successes: succ,
                failures: fail,
                ewma_rtt_ms: rtt,
                in_backoff: retry_after_ms > 0,
                retry_after_ms,
            });
        }

        CacheSnapshot {
            route_token: guard.route_token.clone(),
            entry_count: total_count,
            active_probes: guard.active_probes.len(),
            metrics: self.metrics.snapshot(),
            entries,
        }
    }

    /// Captures a bounded, newest-first detailed snapshot with per-strategy score breakdowns
    /// for UI diagnostics (`FircDesyncDiagnostics` / `SingboxDesyncDiagnostics`).
    pub fn detailed_snapshot(&self, max_entries: usize) -> DetailedCacheSnapshot {
        let now_ms = self.clock.now_ms();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let route_suffix =
            (!guard.route_token.is_empty()).then(|| format!("|r:{}", guard.route_token));

        let mut all_entries: Vec<((u64, u64), DetailedEntrySnapshot)> = Vec::new();
        let mut last_switch_unix_secs: Option<u64> = None;
        let mut global_winner: Option<((u64, u64), String)> = None;
        let mut newest_winner: Option<((u64, u64), String)> = None;

        for (k, e) in guard.lru.iter() {
            if route_suffix
                .as_deref()
                .is_some_and(|suffix| !k.ends_with(suffix))
            {
                continue;
            }
            if e.is_expired(now_ms) || e.scores.is_empty() {
                continue;
            }
            if let Some(sw) = e.last_switch_unix_secs {
                last_switch_unix_secs = Some(last_switch_unix_secs.map_or(sw, |cur| cur.max(sw)));
            }
            let recency = (e.updated_ms, e.updated_unix_secs);
            if let Some(ref w) = e.active_winner {
                if k.starts_with("global:") {
                    if global_winner.as_ref().is_none_or(|(ts, _)| recency > *ts) {
                        global_winner = Some((recency, w.clone()));
                    }
                } else if newest_winner.as_ref().is_none_or(|(ts, _)| recency > *ts) {
                    newest_winner = Some((recency, w.clone()));
                }
            }
            // Skip synthetic `global:` / `domain:` / `subnet:` aggregate rows when a caller wants
            // clean per-target diagnostics; wait — keep `host:` and `subnet:` rows (skip `global:`
            // from the display table if specific rows exist, or include all non-global rows).
            if k.starts_with("global:") {
                continue;
            }
            let retry_after_ms = e.in_backoff(now_ms).unwrap_or(0);
            let strategies: HashMap<String, DetailedStrategyScore> = e
                .scores
                .iter()
                .map(|(id, sc)| {
                    (
                        id.clone(),
                        DetailedStrategyScore {
                            success: sc.successes,
                            failure: sc.failures,
                            latency_ms: if sc.ewma_rtt_ms.is_finite() && sc.ewma_rtt_ms > 0.0 {
                                sc.ewma_rtt_ms.round() as u64
                            } else {
                                0
                            },
                            last_reason: sc
                                .last_failure
                                .map(|f| f.as_str().to_string())
                                .unwrap_or_default(),
                        },
                    )
                })
                .collect();
            all_entries.push((
                recency,
                DetailedEntrySnapshot {
                    key: k.clone(),
                    updated_unix_secs: e.updated_unix_secs,
                    active_winner: e.active_winner.clone(),
                    in_backoff: retry_after_ms > 0,
                    retry_after_ms,
                    strategies,
                },
            ));
        }

        all_entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.key.cmp(&b.1.key)));
        let total = all_entries.len();
        let truncated = total > max_entries;
        if truncated {
            all_entries.truncate(max_entries);
        }
        let entries = all_entries.into_iter().map(|(_, e)| e).collect();
        let current_winner = newest_winner
            .map(|(_, w)| w)
            .or_else(|| global_winner.map(|(_, w)| w));

        DetailedCacheSnapshot {
            route_token: guard.route_token.clone(),
            entry_count: total,
            entries_truncated: truncated,
            active_probes: guard.active_probes.len(),
            current_winner,
            last_switch_unix_secs,
            entries,
        }
    }

    /// Exports all non-expired entries with recorded strategy scores as versioned JSON.
    pub fn export_json(&self) -> Result<String> {
        self.export_json_bounded(usize::MAX)
    }

    /// Exports at most `max_entries` hottest non-expired entries (preserving LRU -> MRU order)
    /// matching the active route generation when `route_token` is non-empty.
    pub fn export_json_bounded(&self, max_entries: usize) -> Result<String> {
        let now_ms = self.clock.now_ms();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let route_suffix =
            (!guard.route_token.is_empty()).then(|| format!("|r:{}", guard.route_token));
        let mut hottest = Vec::new();
        // Scan MRU -> LRU to retain the hottest `max_entries`, then reverse back to LRU -> MRU
        // so `import_json`'s sequential `put` preserves MRU recency order.
        for (k, e) in guard.lru.iter() {
            if hottest.len() >= max_entries {
                break;
            }
            if let Some(ref suffix) = route_suffix
                && !k.ends_with(suffix)
            {
                continue;
            }
            if e.is_expired(now_ms) || e.scores.is_empty() {
                continue;
            }
            hottest.push(PersistedEntry {
                key: k.clone(),
                active_winner: e.active_winner.clone(),
                updated_unix_secs: e.updated_unix_secs,
                scores: e.scores.clone(),
            });
        }
        hottest.reverse();
        let payload = PersistedCache {
            version: CACHE_PERSIST_VERSION,
            route_token: guard.route_token.clone(),
            entries: hottest,
        };
        serde_json::to_string(&payload).map_err(|e| DesyncError::Parse(e.to_string()))
    }

    /// Imports persisted entries matching eligible catalog IDs into the cache.
    /// Returns the number of entries restored.
    pub fn import_json(&self, raw: &str) -> Result<usize> {
        self.import_json_inner(raw, false)
    }

    /// Imports persisted entries for disk-backed startup restore:
    /// - Skips entries whose `updated_unix_secs` is older than `entry_ttl`.
    /// - Filters out stale pre-WAN-flap entries whose `|r:<tok>` differs from `parsed.route_token`.
    /// - Rewrites same-`network_id` route generations (e.g. `g3-wan0` -> `g0-wan0`) onto the
    ///   current cache `route_token` so entries learned after a WAN flap remain usable after restart.
    pub fn import_json_for_current_route(&self, raw: &str) -> Result<usize> {
        self.import_json_inner(raw, true)
    }

    fn import_json_inner(&self, raw: &str, remap_route_gen: bool) -> Result<usize> {
        let parsed: PersistedCache =
            serde_json::from_str(raw).map_err(|e| DesyncError::Parse(e.to_string()))?;
        if parsed.version != CACHE_PERSIST_VERSION {
            return Err(DesyncError::Parse(format!(
                "unsupported cache persistence version {}",
                parsed.version
            )));
        }
        let now_ms = self.clock.now_ms();
        let now_unix = unix_now_secs();
        let ttl_ms = duration_to_ms(self.cfg.entry_ttl);
        let current_route_token = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.route_token.clone()
        };
        let saved_route_token = parsed.route_token.as_str();
        let can_remap_route = remap_route_gen
            && !saved_route_token.is_empty()
            && !current_route_token.is_empty()
            && strip_route_generation(saved_route_token)
                == strip_route_generation(&current_route_token);
        if remap_route_gen && !can_remap_route {
            return Ok(0);
        }
        let eligible_set: HashSet<&str> = self.eligible_ids.iter().map(String::as_str).collect();
        // `export_json` emits LRU -> MRU (oldest first, hottest last). Scan in reverse so when the
        // snapshot exceeds `max_entries` (or has invalid entries), we retain the hottest valid
        // unique entries, then insert oldest -> newest to preserve exact MRU recency order.
        let mut seen_keys: HashSet<String> = HashSet::new();
        let mut accepted: Vec<(String, CacheEntry)> =
            Vec::with_capacity(parsed.entries.len().min(self.cfg.max_entries));
        for pe in parsed.entries.into_iter().rev() {
            if accepted.len() >= self.cfg.max_entries {
                break;
            }
            if !is_valid_persisted_key(&pe.key) {
                continue;
            }
            if pe.updated_unix_secs > 0
                && ttl_ms > 0
                && now_unix
                    .saturating_sub(pe.updated_unix_secs)
                    .saturating_mul(1000)
                    >= ttl_ms
            {
                continue;
            }
            let effective_key = if remap_route_gen {
                let Some((base, key_tok)) = pe.key.rsplit_once("|r:") else {
                    continue;
                };
                if key_tok != saved_route_token {
                    continue;
                }
                let remapped = format!("{base}|r:{current_route_token}");
                if !is_valid_persisted_key(&remapped) {
                    continue;
                }
                remapped
            } else {
                pe.key
            };
            if !seen_keys.insert(effective_key.clone()) {
                continue;
            }
            let filtered_scores: HashMap<String, StrategyScore> = pe
                .scores
                .into_iter()
                .filter(|(id, _)| eligible_set.contains(id.as_str()))
                .map(|(id, mut sc)| {
                    sc.ewma_rtt_ms = if sc.ewma_rtt_ms.is_finite() && sc.ewma_rtt_ms > 0.0 {
                        sc.ewma_rtt_ms.min(60_000.0)
                    } else {
                        0.0
                    };
                    sc.consec_failures = 0;
                    (id, sc)
                })
                .collect();
            if filtered_scores.is_empty() {
                continue;
            }
            let winner = pe
                .active_winner
                .filter(|w| filtered_scores.get(w).is_some_and(|s| s.successes > 0));
            let age_ms = if pe.updated_unix_secs > 0 {
                now_unix
                    .saturating_sub(pe.updated_unix_secs)
                    .saturating_mul(1000)
            } else {
                0
            };
            accepted.push((
                effective_key,
                CacheEntry {
                    scores: filtered_scores,
                    active_winner: winner,
                    updated_ms: now_ms.saturating_sub(age_ms),
                    expires_at_ms: now_ms.saturating_add(ttl_ms.saturating_sub(age_ms)),
                    updated_unix_secs: if pe.updated_unix_secs > 0 {
                        pe.updated_unix_secs
                    } else {
                        now_unix
                    },
                    last_switch_ms: None,
                    last_switch_unix_secs: None,
                    backoff_until_ms: None,
                    exhaust_rounds: 0,
                },
            ));
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut restored = 0usize;
        for (key, entry) in accepted.into_iter().rev() {
            if !guard.lru.contains(&key) && guard.lru.len() >= guard.lru.cap().get() {
                self.metrics.evictions.fetch_add(1, Ordering::Relaxed);
            }
            guard.lru.put(key, entry);
            restored += 1;
        }
        Ok(restored)
    }
}

fn strip_route_generation(tok: &str) -> &str {
    if let Some(rest) = tok.strip_prefix('g')
        && let Some((digits, tail)) = rest.split_once('-')
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return tail;
    }
    tok
}

fn is_valid_persisted_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 320 || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let valid_prefix = key.starts_with("host:")
        || key.starts_with("subnet:")
        || key.starts_with("domain:")
        || key.starts_with("global:");
    valid_prefix && key.contains("|r:")
}

fn get_or_insert_entry<'a>(
    lru: &'a mut LruCache<String, CacheEntry>,
    key: &str,
    now_ms: u64,
    ttl_ms: u64,
    metrics: &CacheMetrics,
) -> &'a mut CacheEntry {
    if !lru.contains(key) {
        if lru.len() >= lru.cap().get() {
            metrics.evictions.fetch_add(1, Ordering::Relaxed);
        }
        lru.put(key.to_string(), CacheEntry::new(now_ms, ttl_ms));
    }
    lru.get_mut(key).expect("entry was just inserted")
}

fn duration_to_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn normalize_route_token(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .take(40)
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    if clean.is_empty() {
        "default".to_string()
    } else {
        clean
    }
}

/// Builds multi-level cache keys: `host` → `subnet` → `parent_domain` → `global`, scoped by `route_token`.
pub fn build_lookup_keys(target: &TargetHint, route_token: &str) -> Vec<String> {
    let mut keys = Vec::with_capacity(4);
    let port = target.port;

    let norm_host = target
        .host
        .as_deref()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty() && h.len() <= 253);

    if let Some(ref host) = norm_host {
        keys.push(format!("host:{host}:{port}|r:{route_token}"));
    }

    if let Some(ip) = target.ip {
        let subnet = format_subnet_bucket(ip);
        keys.push(format!("subnet:{subnet}:{port}|r:{route_token}"));
    }

    if let Some(ref host) = norm_host
        && let Some(parent) = extract_parent_domain(host)
        && parent != *host
    {
        keys.push(format!("domain:{parent}:{port}|r:{route_token}"));
    }

    keys.push(format!("global:{port}|r:{route_token}"));
    keys
}

fn format_subnet_bucket(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let [a, b, c, _] = v4.octets();
                format!("{a}.{b}.{c}.0/24")
            } else {
                let seg = v6.segments();
                format!("{:x}:{:x}:{:x}::/48", seg[0], seg[1], seg[2])
            }
        }
    }
}

fn extract_parent_domain(host: &str) -> Option<String> {
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let parts: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() < 3 {
        return None;
    }
    let tail_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    let two_part = crate::parser::TWO_PART_SUFFIXES.contains(&tail_two.as_str());
    if two_part && parts.len() >= 4 {
        Some(format!(
            "{}.{}.{}",
            parts[parts.len() - 3],
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        ))
    } else if !two_part {
        Some(tail_two)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StepClock(portable_atomic::AtomicU64);

    impl StepClock {
        fn new(initial_ms: u64) -> Self {
            Self(portable_atomic::AtomicU64::new(initial_ms))
        }
        fn set(&self, ms: u64) {
            self.0.store(ms, Ordering::Release);
        }
    }

    impl MonotonicClock for StepClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Acquire)
        }
    }

    #[test]
    fn startup_restored_entries_honor_remaining_ttl_and_newest_first_ordering() {
        let clock = Arc::new(StepClock::new(0));
        let catalog = ProfileCatalog::default_tcp();
        let p0 = catalog.profiles()[0].id.clone();
        let p1 = catalog.profiles()[1].id.clone();
        let cfg = AdaptiveCacheConfig {
            entry_ttl: Duration::from_secs(60),
            ..AdaptiveCacheConfig::default()
        };
        let cache = AdaptiveStrategyCache::with_clock(
            catalog,
            cfg,
            Arc::clone(&clock) as Arc<dyn MonotonicClock>,
        )
        .unwrap();
        cache.set_route_token("g0-wan");

        let now_unix = unix_now_secs();
        // `older.example` was saved 58s ago (2s TTL left); `newer.example` was saved 10s ago (50s TTL left).
        let payload = serde_json::json!({
            "version": CACHE_PERSIST_VERSION,
            "route_token": "g3-wan",
            "entries": [
                {
                    "key": "host:older.example:443|r:g3-wan",
                    "active_winner": p0,
                    "updated_unix_secs": now_unix.saturating_sub(58),
                    "scores": { p0.clone(): { "successes": 3, "failures": 0, "ewma_rtt_ms": 20.0, "consec_failures": 0 } }
                },
                {
                    "key": "host:newer.example:443|r:g3-wan",
                    "active_winner": p1,
                    "updated_unix_secs": now_unix.saturating_sub(10),
                    "scores": { p1.clone(): { "successes": 2, "failures": 0, "ewma_rtt_ms": 15.0, "consec_failures": 0 } }
                }
            ]
        });

        let restored = cache
            .import_json_for_current_route(&payload.to_string())
            .unwrap();
        assert_eq!(restored, 2);

        // At now_ms == 0, detailed_snapshot must sort newest-first by wall-clock timestamp and pick newer winner.
        let snap0 = cache.detailed_snapshot(10);
        assert_eq!(snap0.entries.len(), 2);
        assert!(snap0.entries[0].key.contains("newer.example:443"));
        assert!(snap0.entries[1].key.contains("older.example:443"));
        assert_eq!(snap0.current_winner.as_deref(), Some(p1.as_str()));

        // Advance monotonic clock by 5s (past older.example's ~2s remaining TTL, well under 60s full TTL).
        clock.set(5_000);
        let snap1 = cache.detailed_snapshot(10);
        assert_eq!(snap1.entries.len(), 1);
        assert!(snap1.entries[0].key.contains("newer.example:443"));

        // After WAN flap advances route_token, detailed_snapshot must exclude pre-flap entries and stale winner.
        cache.set_route_token("g1-wan");
        let snap2 = cache.detailed_snapshot(10);
        assert_eq!(snap2.entries.len(), 0);
        assert_eq!(snap2.entry_count, 0);
        assert_eq!(snap2.current_winner, None);
    }
}
