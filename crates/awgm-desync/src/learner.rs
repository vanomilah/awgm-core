use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use lru::LruCache;
use portable_atomic::{AtomicBool, AtomicU64, Ordering};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::cache::{
    AdaptiveStrategyCache, FailureKind, InstantClock, MonotonicClock, TargetHint,
    normalize_route_token,
};
use crate::error::{DesyncError, Result};
#[cfg(unix)]
use crate::parser::{
    QuicVersion, is_valid_hostname_bytes, parse_quic_initial_header, parse_quic_initial_sni,
    parse_tls_client_hello_any,
};
use crate::profiles::{DesyncProfile, ProfileProtocol};
#[cfg(unix)]
use crate::quic::{build_fake_quic_initial, plan_quic_desync};
#[cfg(unix)]
use crate::tcp::plan_tcp_desync;
#[cfg(unix)]
use crate::wire::build_fake_tls_client_hello;

/// Default concurrent background strategy learner workers (`hoaxisr/firc` `DSYL_WORKERS`).
pub const DEFAULT_LEARNER_WORKERS: usize = 2;

/// Default bounded pending job queue depth (`hoaxisr/firc` `DSYL_JOBS`).
pub const DEFAULT_LEARNER_QUEUE_CAP: usize = 16;

/// Default LRU capacity of per-host learner backoff table (`hoaxisr/firc` `DSYL_BACKOFF_NAMES`).
pub const DEFAULT_LEARNER_BACKOFF_CAP: usize = 128;

/// Default ring-buffer capacity of recent learner state changes for incremental UI polling.
pub const DEFAULT_LEARNER_CHANGES_CAP: usize = 128;

/// Cooldown after `mark_fallback_down()` before `BackgroundLearner` half-opens fallback health
/// for a retry so transient WAN/VPN flaps cannot permanently latch fallback off until restart.
pub const DEFAULT_FALLBACK_DOWN_COOLDOWN_MS: u64 = 15_000;

fn is_fallback_up_at(
    has_fallback: bool,
    down_until_ms: &AtomicU64,
    clock: &dyn MonotonicClock,
) -> bool {
    if !has_fallback {
        return false;
    }
    let until = down_until_ms.load(Ordering::Acquire);
    if until == 0 {
        return true;
    }
    if clock.now_ms() >= until {
        let _ = down_until_ms.compare_exchange(until, 0, Ordering::AcqRel, Ordering::Acquire);
        true
    } else {
        false
    }
}

/// Routing path selected for a flow by [`BackgroundLearner::route_decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowVia {
    /// Send directly through the native DPI desync engine.
    Desync,
    /// Route through the configured fallback tunnel or interface (`desyncFallback`).
    Fallback,
}

/// Current health/configuration of the configured `desyncFallback` channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackStatus {
    /// Fallback tunnel ID or `iface:<name>` (`None` when fallback is disabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// True when a fallback target is configured and currently healthy.
    pub up: bool,
}

/// Configuration for [`BackgroundLearner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnerConfig {
    /// Number of concurrent background probe worker tasks (`1..=8`, default `2`).
    pub workers: usize,
    /// Maximum pending jobs in the learner queue (`1..=256`, default `16`).
    pub queue_cap: usize,
    /// Maximum per-host backoff entries tracked (`1..=1024`, default `128`).
    pub backoff_cap: usize,
    /// Maximum candidate profiles probed per background learning job (`1..=64`, default `8`).
    pub max_candidates_per_job: usize,
    /// Token bucket burst capacity (`>= 1`, default `4`).
    pub token_burst: u32,
    /// Refill interval per probe token (`>= 1ms`, default `1500ms`).
    pub token_refill_interval: Duration,
    /// Base backoff duration when a background job fails all strategies (`>= 1ms`, default `60s`).
    pub base_backoff: Duration,
    /// Maximum exponential backoff cap (`>= base_backoff`, default `30m`).
    pub max_backoff: Duration,
    /// Optional fallback tunnel ID or `iface:<name>` (`desyncFallback`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_target: Option<String>,
    /// Route cold/unlearned targets immediately through fallback while background workers probe
    /// (upstream `firc` `6e776b2` behavior: zero user latency on cold domains).
    pub fallback_while_learning: bool,
    /// Per-strategy probe timeout (`50ms..=30s`, default `3s`).
    pub probe_timeout: Duration,
    /// Maximum recent change notifications buffered for incremental UI polling (`>= 1`, default `128`).
    pub changes_cap: usize,
}

impl Default for LearnerConfig {
    fn default() -> Self {
        Self {
            workers: DEFAULT_LEARNER_WORKERS,
            queue_cap: DEFAULT_LEARNER_QUEUE_CAP,
            backoff_cap: DEFAULT_LEARNER_BACKOFF_CAP,
            max_candidates_per_job: 8,
            token_burst: 4,
            token_refill_interval: Duration::from_millis(1_500),
            base_backoff: Duration::from_secs(60),
            max_backoff: Duration::from_secs(30 * 60),
            fallback_target: None,
            fallback_while_learning: true,
            probe_timeout: Duration::from_secs(3),
            changes_cap: DEFAULT_LEARNER_CHANGES_CAP,
        }
    }
}

impl LearnerConfig {
    pub fn validate(&self) -> Result<()> {
        if self.workers == 0 || self.workers > 8 {
            return Err(DesyncError::InvalidProfile(
                "learner workers must be in 1..=8".into(),
            ));
        }
        if self.queue_cap == 0 || self.queue_cap > 256 {
            return Err(DesyncError::InvalidProfile(
                "learner queue_cap must be in 1..=256".into(),
            ));
        }
        if self.backoff_cap == 0 || self.backoff_cap > 1024 {
            return Err(DesyncError::InvalidProfile(
                "learner backoff_cap must be in 1..=1024".into(),
            ));
        }
        if self.max_candidates_per_job == 0 || self.max_candidates_per_job > 64 {
            return Err(DesyncError::InvalidProfile(
                "learner max_candidates_per_job must be in 1..=64".into(),
            ));
        }
        if self.token_burst == 0 {
            return Err(DesyncError::InvalidProfile(
                "learner token_burst must be >= 1".into(),
            ));
        }
        if self.token_refill_interval < Duration::from_millis(1) {
            return Err(DesyncError::InvalidProfile(
                "learner token_refill_interval must be >= 1ms".into(),
            ));
        }
        if self.base_backoff < Duration::from_millis(1) || self.max_backoff < self.base_backoff {
            return Err(DesyncError::InvalidProfile(
                "learner max_backoff must be >= base_backoff >= 1ms".into(),
            ));
        }
        if self.probe_timeout < Duration::from_millis(50)
            || self.probe_timeout > Duration::from_secs(30)
        {
            return Err(DesyncError::InvalidProfile(
                "learner probe_timeout must be in 50ms..=30s".into(),
            ));
        }
        if self.changes_cap == 0 || self.changes_cap > 1024 {
            return Err(DesyncError::InvalidProfile(
                "learner changes_cap must be in 1..=1024".into(),
            ));
        }
        Ok(())
    }

    fn normalized_fallback_target(&self) -> Option<String> {
        self.fallback_target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    }
}

/// Deterministic integer token bucket rate-limiting background probe traffic (`dsyl_bucket`).
#[derive(Debug, Clone)]
pub struct TokenBucket {
    burst: u64,
    refill_ms: u64,
    tokens: u64,
    last_ms: u64,
    remainder_ms: u64,
}

impl TokenBucket {
    pub fn new(burst: u32, refill_interval: Duration, now_ms: u64) -> Self {
        let burst = u64::from(burst.max(1));
        let refill_ms = duration_to_ms(refill_interval).max(1);
        Self {
            burst,
            refill_ms,
            tokens: burst,
            last_ms: now_ms,
            remainder_ms: 0,
        }
    }

    /// Consumes 1 token if available and returns `0`; otherwise returns milliseconds to wait until
    /// the next token becomes available. Never moves `last_ms` backwards.
    pub fn take(&mut self, now_ms: u64) -> u64 {
        let elapsed = now_ms.saturating_sub(self.last_ms);
        self.last_ms = self.last_ms.max(now_ms);
        if self.tokens < self.burst {
            let total = self.remainder_ms.saturating_add(elapsed);
            let gained = total / self.refill_ms;
            self.remainder_ms = total % self.refill_ms;
            self.tokens = self.tokens.saturating_add(gained).min(self.burst);
            if self.tokens >= self.burst {
                self.remainder_ms = 0;
            }
        }
        if self.tokens > 0 {
            self.tokens -= 1;
            0
        } else {
            self.refill_ms.saturating_sub(self.remainder_ms).max(1)
        }
    }

    pub fn reset(&mut self, now_ms: u64) {
        self.tokens = self.burst;
        self.last_ms = self.last_ms.max(now_ms);
        self.remainder_ms = 0;
    }
}

/// Decision returned by [`BackgroundLearner::route_decision`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub via: FlowVia,
    pub learning: bool,
    pub retry_after_ms: u64,
    pub confidence: u8,
    pub candidates: Vec<String>,
}

/// One recent state transition recorded for UI/API incremental polling (`dsyl_changed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnChange {
    pub protocol: ProfileProtocol,
    pub host: String,
    pub port: u16,
    pub via: FlowVia,
    pub learning: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_winner: Option<String>,
    pub retry_after_ms: u64,
}

/// One row of the desync UI status card (`dsylearn_card` parity).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LearnerCardRow {
    pub protocol: ProfileProtocol,
    pub key: String,
    pub via: FlowVia,
    pub learning: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_winner: Option<String>,
    pub retry_after_ms: u64,
    pub successes: u64,
    pub failures: u64,
    pub ewma_rtt_ms: f64,
}

/// Complete desync + learner + fallback diagnostics card for API/WebUI rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LearnerCardSnapshot {
    pub route_token: String,
    pub epoch: u64,
    pub fallback: FallbackStatus,
    pub queued_jobs: usize,
    pub running_jobs: usize,
    pub backoff_count: usize,
    pub metrics: LearnerMetricsSnapshot,
    pub rows: Vec<LearnerCardRow>,
}

/// 32-bit MIPS-safe lock-free learner metrics using [`portable_atomic::AtomicU64`].
#[derive(Debug, Default)]
pub struct LearnerMetrics {
    pub jobs_submitted: AtomicU64,
    pub jobs_deduped: AtomicU64,
    pub jobs_dropped_full: AtomicU64,
    pub jobs_completed_ok: AtomicU64,
    pub jobs_completed_failed: AtomicU64,
    pub jobs_stale_epoch_dropped: AtomicU64,
    pub probes_executed: AtomicU64,
    pub desync_routes: AtomicU64,
    pub fallback_routes: AtomicU64,
}

/// Serializable snapshot of [`LearnerMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LearnerMetricsSnapshot {
    pub jobs_submitted: u64,
    pub jobs_deduped: u64,
    pub jobs_dropped_full: u64,
    pub jobs_completed_ok: u64,
    pub jobs_completed_failed: u64,
    pub jobs_stale_epoch_dropped: u64,
    pub probes_executed: u64,
    pub desync_routes: u64,
    pub fallback_routes: u64,
}

impl LearnerMetrics {
    pub fn snapshot(&self) -> LearnerMetricsSnapshot {
        LearnerMetricsSnapshot {
            jobs_submitted: self.jobs_submitted.load(Ordering::Relaxed),
            jobs_deduped: self.jobs_deduped.load(Ordering::Relaxed),
            jobs_dropped_full: self.jobs_dropped_full.load(Ordering::Relaxed),
            jobs_completed_ok: self.jobs_completed_ok.load(Ordering::Relaxed),
            jobs_completed_failed: self.jobs_completed_failed.load(Ordering::Relaxed),
            jobs_stale_epoch_dropped: self.jobs_stale_epoch_dropped.load(Ordering::Relaxed),
            probes_executed: self.probes_executed.load(Ordering::Relaxed),
            desync_routes: self.desync_routes.load(Ordering::Relaxed),
            fallback_routes: self.fallback_routes.load(Ordering::Relaxed),
        }
    }
}

/// Outcome of submitting a job to [`BackgroundLearner::submit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitStatus {
    Enqueued,
    AlreadyQueuedOrRunning,
    InBackoff { retry_after_ms: u64 },
    QueueFull,
    UnsupportedProtocol,
}

/// Boxed future returned by [`StrategyProber::probe`] (object-safe without extra dependencies).
pub type ProbeFuture<'a> =
    Pin<Box<dyn Future<Output = std::result::Result<Duration, FailureKind>> + Send + 'a>>;

/// Pluggable async transport prober used by [`BackgroundLearner`] worker tasks.
pub trait StrategyProber: Send + Sync {
    /// Whether this prober can execute profiles that require raw IP/TCP packet injection
    /// (`DesyncProfile::requires_raw() == true`). Defaults to `true` for mock/custom probers;
    /// [`TokioStrategyProber`] probes Linux `CAP_NET_RAW` + `TCP_REPAIR` availability dynamically.
    fn supports_raw(&self) -> bool {
        true
    }

    fn probe<'a>(
        &'a self,
        protocol: ProfileProtocol,
        dst: SocketAddr,
        target: &'a TargetHint,
        profile: &'a DesyncProfile,
        probe_payload: Option<&'a [u8]>,
        timeout: Duration,
    ) -> ProbeFuture<'a>;
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct JobKey {
    protocol: ProfileProtocol,
    host: String,
    port: u16,
}

#[derive(Debug, Clone)]
struct LearnJob {
    key: JobKey,
    target: TargetHint,
    dst: SocketAddr,
    probe_payload: Option<Vec<u8>>,
    epoch: u64,
}

#[derive(Debug, Clone, Copy)]
struct BackoffEntry {
    fails: u32,
    until_ms: u64,
}

struct RunningJobState {
    epoch: u64,
    /// Populated when a concurrent live flow resolves this target via `notify_live_success` while
    /// a background worker is still probing, so the worker finishes cleanly without overwriting
    /// the live winner with `record_failure` / learner backoff.
    live_winner: Option<String>,
}

struct LearnerState {
    queue: VecDeque<LearnJob>,
    queued_keys: HashSet<JobKey>,
    /// Running job states tagged by their epoch so stale-epoch workers neither block new-epoch
    /// submissions nor remove a newer epoch's running entry on drop.
    running_keys: HashMap<JobKey, RunningJobState>,
    backoff: LruCache<JobKey, BackoffEntry>,
    /// Last announced winner per target (bounded by `backoff_cap`) to deduplicate steady-state
    /// `notify_live_success` calls so they do not flood the incremental `changes` ring buffer.
    announced_winners: LruCache<JobKey, String>,
    bucket: TokenBucket,
    changes: VecDeque<LearnChange>,
    changes_overflow: bool,
}

struct WorkerGeneration {
    stop_flag: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

struct RunningJobGuard {
    state: Arc<Mutex<LearnerState>>,
    key: JobKey,
    epoch: u64,
    disarmed: bool,
}

impl RunningJobGuard {
    fn finish_locked(&mut self, guard: &mut LearnerState) {
        if !self.disarmed {
            if guard
                .running_keys
                .get(&self.key)
                .is_some_and(|st| st.epoch == self.epoch)
            {
                guard.running_keys.remove(&self.key);
            }
            self.disarmed = true;
        }
    }
}

impl Drop for RunningJobGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .running_keys
            .get(&self.key)
            .is_some_and(|st| st.epoch == self.epoch)
        {
            guard.running_keys.remove(&self.key);
        }
    }
}

/// Background adaptive strategy learner and `desyncFallback` coordinator (`hoaxisr/firc`
/// `dsylearn` + `6e776b2` parity).
///
/// Coordinates:
/// - Instant `FlowVia::Fallback` routing for cold or exhausted domains when fallback is up,
///   eliminating handshake stalls for the user.
/// - Bounded background Tokio worker pool + token bucket probing candidate strategies without
///   blocking live flows.
/// - Generation-epoch invalidation on WAN route switches (`set_route_token`).
/// - Per-domain exponential backoff, incremental change stream (`take_changes`), and full UI card
///   snapshots (`card_snapshot`).
pub struct BackgroundLearner {
    tcp_cache: Arc<AdaptiveStrategyCache>,
    quic_cache: Option<Arc<AdaptiveStrategyCache>>,
    cfg: LearnerConfig,
    fallback_target: Option<String>,
    clock: Arc<dyn MonotonicClock>,
    epoch: Arc<AtomicU64>,
    /// `0` means fallback is up (when `fallback_target.is_some()`); non-zero is the monotonic ms
    /// deadline until which fallback is treated as down before half-opening for a retry.
    fallback_down_until_ms: Arc<AtomicU64>,
    /// Dedicated notifier for new jobs (`notify_one`); only awaited by idle workers.
    job_notify: Arc<Notify>,
    /// Dedicated notifier for control events (`stop`, `Drop`, epoch change) via `notify_waiters`.
    ctrl_notify: Arc<Notify>,
    state: Arc<Mutex<LearnerState>>,
    metrics: Arc<LearnerMetrics>,
    workers: Mutex<Option<WorkerGeneration>>,
}

impl BackgroundLearner {
    /// Creates a learner without spawning background worker tasks (useful for unit tests or
    /// callers driving routing/state manually before calling [`Self::start`]).
    pub fn new(
        tcp_cache: Arc<AdaptiveStrategyCache>,
        quic_cache: Option<Arc<AdaptiveStrategyCache>>,
        cfg: LearnerConfig,
    ) -> Result<Self> {
        Self::with_clock(tcp_cache, quic_cache, cfg, Arc::new(InstantClock::new()))
    }

    pub fn with_clock(
        tcp_cache: Arc<AdaptiveStrategyCache>,
        quic_cache: Option<Arc<AdaptiveStrategyCache>>,
        cfg: LearnerConfig,
        clock: Arc<dyn MonotonicClock>,
    ) -> Result<Self> {
        cfg.validate()?;
        let fallback_target = cfg.normalized_fallback_target();
        let has_fallback = fallback_target.is_some();
        let now_ms = clock.now_ms();
        let bo_cap = NonZeroUsize::new(cfg.backoff_cap).expect("validated backoff_cap >= 1");

        Ok(Self {
            tcp_cache,
            quic_cache,
            fallback_target,
            clock,
            epoch: Arc::new(AtomicU64::new(1)),
            fallback_down_until_ms: Arc::new(AtomicU64::new(if has_fallback {
                0
            } else {
                u64::MAX
            })),
            job_notify: Arc::new(Notify::new()),
            ctrl_notify: Arc::new(Notify::new()),
            state: Arc::new(Mutex::new(LearnerState {
                queue: VecDeque::with_capacity(cfg.queue_cap),
                queued_keys: HashSet::with_capacity(cfg.queue_cap),
                running_keys: HashMap::with_capacity(cfg.workers),
                backoff: LruCache::new(bo_cap),
                announced_winners: LruCache::new(bo_cap),
                bucket: TokenBucket::new(cfg.token_burst, cfg.token_refill_interval, now_ms),
                changes: VecDeque::with_capacity(cfg.changes_cap.min(256)),
                changes_overflow: false,
            })),
            metrics: Arc::new(LearnerMetrics::default()),
            workers: Mutex::new(None),
            cfg,
        })
    }

    /// Spawns `cfg.workers` background Tokio worker tasks using `prober`.
    /// Idempotent if workers are already running; each generation owns an isolated stop flag.
    pub fn start(&self, prober: Arc<dyn StrategyProber>) {
        let mut gen_slot = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        if gen_slot.is_some() {
            return;
        }
        let stop_flag = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::with_capacity(self.cfg.workers);
        for _ in 0..self.cfg.workers {
            let ctx = WorkerContext {
                tcp_cache: Arc::clone(&self.tcp_cache),
                quic_cache: self.quic_cache.clone(),
                cfg: self.cfg.clone(),
                has_fallback: self.fallback_target.is_some(),
                clock: Arc::clone(&self.clock),
                epoch: Arc::clone(&self.epoch),
                fallback_down_until_ms: Arc::clone(&self.fallback_down_until_ms),
                gen_stop: Arc::clone(&stop_flag),
                job_notify: Arc::clone(&self.job_notify),
                ctrl_notify: Arc::clone(&self.ctrl_notify),
                state: Arc::clone(&self.state),
                metrics: Arc::clone(&self.metrics),
                prober: Arc::clone(&prober),
            };
            handles.push(tokio::spawn(worker_loop(ctx)));
        }
        *gen_slot = Some(WorkerGeneration { stop_flag, handles });
    }

    /// Signals the active worker generation to stop (cancelling in-flight probes) and awaits it.
    pub async fn stop(&self) {
        let maybe_gen = {
            let mut guard = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            let taken = guard.take();
            if let Some(ref worker_gen) = taken {
                worker_gen.stop_flag.store(true, Ordering::Release);
            }
            taken
        };
        if let Some(worker_gen) = maybe_gen {
            self.ctrl_notify.notify_waiters();
            for h in worker_gen.handles {
                let _ = h.await;
            }
        }
    }

    pub fn tcp_cache(&self) -> &Arc<AdaptiveStrategyCache> {
        &self.tcp_cache
    }

    pub fn quic_cache(&self) -> Option<&Arc<AdaptiveStrategyCache>> {
        self.quic_cache.as_ref()
    }

    pub fn metrics(&self) -> &LearnerMetrics {
        &self.metrics
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn is_fallback_up(&self) -> bool {
        is_fallback_up_at(
            self.fallback_target.is_some(),
            &self.fallback_down_until_ms,
            self.clock.as_ref(),
        )
    }

    pub fn fallback_status(&self) -> FallbackStatus {
        FallbackStatus {
            target: self.fallback_target.clone(),
            up: self.is_fallback_up(),
        }
    }

    /// Updates fallback tunnel/interface health (`dsylearn_fallback_down()` parity).
    /// Setting `up = false` enters a bounded cooldown (`DEFAULT_FALLBACK_DOWN_COOLDOWN_MS`) so
    /// transient failures recover automatically instead of latching fallback off permanently.
    pub fn set_fallback_up(&self, up: bool) {
        if self.fallback_target.is_none() {
            self.fallback_down_until_ms
                .store(u64::MAX, Ordering::Release);
            return;
        }
        if up {
            self.fallback_down_until_ms.store(0, Ordering::Release);
        } else {
            let until = self
                .clock
                .now_ms()
                .saturating_add(DEFAULT_FALLBACK_DOWN_COOLDOWN_MS)
                .max(1);
            self.fallback_down_until_ms.store(until, Ordering::Release);
        }
    }

    /// Marks the fallback channel down for a bounded cooldown so flows avoid a dead fallback
    /// without permanently disabling recovery after transient flaps.
    pub fn mark_fallback_down(&self) {
        self.set_fallback_up(false);
    }

    /// Updates the WAN route token across caches and invalidates any in-flight jobs from older
    /// epochs (`dsylearn_epoch` parity). Holds `state` across epoch bump and cache switch
    /// (strictly one-way lock order `state -> cache`) so old workers can never write into the
    /// new WAN route. Returns `true` if the epoch advanced.
    pub fn set_route_token(&self, token: impl AsRef<str>) -> bool {
        let norm = normalize_route_token(token.as_ref());
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let differs = self.tcp_cache.route_token() != norm
                || self
                    .quic_cache
                    .as_ref()
                    .is_some_and(|qc| qc.route_token() != norm);
            if !differs {
                return false;
            }
            self.epoch.fetch_add(1, Ordering::AcqRel);
            if self.fallback_target.is_some() {
                self.fallback_down_until_ms.store(0, Ordering::Release);
            }
            let _ = self.tcp_cache.set_route_token(&norm);
            if let Some(ref qc) = self.quic_cache {
                let _ = qc.set_route_token(&norm);
            }
            let now_ms = self.clock.now_ms();
            reset_state_locked(&mut guard, now_ms);
        }
        self.ctrl_notify.notify_waiters();
        true
    }

    /// Clears cached strategies, pending jobs, and backoff entries (`dsylearn_clear` parity).
    pub fn clear(&self) {
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.epoch.fetch_add(1, Ordering::AcqRel);
            if self.fallback_target.is_some() {
                self.fallback_down_until_ms.store(0, Ordering::Release);
            }
            self.tcp_cache.clear();
            if let Some(ref qc) = self.quic_cache {
                qc.clear();
            }
            let now_ms = self.clock.now_ms();
            reset_state_locked(&mut guard, now_ms);
        }
        self.ctrl_notify.notify_waiters();
    }

    /// Clears learner backoff for a specific `(protocol, target)` (e.g., after a live flow
    /// succeeded directly via desync or user forced a retry).
    pub fn forget_backoff(&self, protocol: ProfileProtocol, target: &TargetHint) {
        let key = make_job_key(protocol, target);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.backoff.pop(&key);
    }

    /// Records a live-flow desync success so learner backoff clears, redundant queued jobs are
    /// cancelled, and UI receives an incremental update only on actual state transitions.
    pub fn notify_live_success(
        &self,
        protocol: ProfileProtocol,
        target: &TargetHint,
        profile_id: &str,
    ) {
        let key = make_job_key(protocol, target);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cur_epoch = self.epoch.load(Ordering::Acquire);
        self.apply_live_success_locked(&mut guard, cur_epoch, protocol, key, profile_id);
    }

    /// Atomically reads `(epoch, cache.route_token())` under `self.state` (preserving one-way
    /// `state -> cache` lock order) so callers never capture a torn cross-WAN `(epoch, route)` pair.
    pub(crate) fn epoch_with_cache(&self, cache: &AdaptiveStrategyCache) -> (u64, String) {
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (self.epoch.load(Ordering::Acquire), cache.route_token())
    }

    /// Executes `f` under `self.state` if `self.epoch` still matches `expected_epoch`, preserving
    /// one-way `state -> cache` lock order so in-flight live flows cannot poison a new WAN route.
    pub(crate) fn run_if_epoch<F: FnOnce()>(&self, expected_epoch: u64, f: F) -> bool {
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        f();
        true
    }

    /// Atomically verifies `expected_epoch`, runs `record_cache`, and applies live success state
    /// only when `record_cache` returns `true` (confirming the cache route token also matched).
    pub(crate) fn notify_live_success_if_epoch(
        &self,
        expected_epoch: u64,
        protocol: ProfileProtocol,
        target: &TargetHint,
        profile_id: &str,
        record_cache: impl FnOnce() -> bool,
    ) -> bool {
        let key = make_job_key(protocol, target);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        if !record_cache() {
            return false;
        }
        self.apply_live_success_locked(&mut guard, expected_epoch, protocol, key, profile_id);
        true
    }

    fn apply_live_success_locked(
        &self,
        guard: &mut LearnerState,
        cur_epoch: u64,
        protocol: ProfileProtocol,
        key: JobKey,
        profile_id: &str,
    ) {
        let cleared_backoff = guard.backoff.pop(&key).is_some();
        let cancelled_queued = if guard.queued_keys.remove(&key) {
            guard.queue.retain(|j| j.key != key);
            true
        } else {
            false
        };
        let still_running = if let Some(st) = guard.running_keys.get_mut(&key)
            && st.epoch == cur_epoch
        {
            st.live_winner = Some(profile_id.to_string());
            true
        } else {
            false
        };
        let winner_changed =
            guard.announced_winners.peek(&key).map(String::as_str) != Some(profile_id);
        if winner_changed {
            guard
                .announced_winners
                .put(key.clone(), profile_id.to_string());
        }
        if cleared_backoff || cancelled_queued || winner_changed {
            push_change(
                guard,
                self.cfg.changes_cap,
                LearnChange {
                    protocol,
                    host: key.host,
                    port: key.port,
                    via: FlowVia::Desync,
                    learning: still_running,
                    active_winner: Some(profile_id.to_string()),
                    retry_after_ms: 0,
                },
            );
        }
    }

    /// Enqueues a background strategy learning job for `(protocol, target, dst)`.
    pub fn submit(
        &self,
        protocol: ProfileProtocol,
        target: TargetHint,
        dst: SocketAddr,
        probe_payload: Option<Vec<u8>>,
    ) -> SubmitStatus {
        if protocol == ProfileProtocol::Quic && self.quic_cache.is_none() {
            return SubmitStatus::UnsupportedProtocol;
        }
        let key = make_job_key(protocol, &target);

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // Sample `cur_epoch` and `now_ms` inside `state.lock()` so epoch switches are atomic
        // with job enqueueing and stale-epoch running jobs never block new-epoch submissions.
        let cur_epoch = self.epoch.load(Ordering::Acquire);
        let now_ms = self.clock.now_ms();
        if let Some(bo) = guard.backoff.peek(&key)
            && now_ms < bo.until_ms
        {
            return SubmitStatus::InBackoff {
                retry_after_ms: bo.until_ms - now_ms,
            };
        }
        if guard.queued_keys.contains(&key)
            || guard
                .running_keys
                .get(&key)
                .is_some_and(|st| st.epoch == cur_epoch)
        {
            self.metrics.jobs_deduped.fetch_add(1, Ordering::Relaxed);
            return SubmitStatus::AlreadyQueuedOrRunning;
        }
        if guard.queue.len() >= self.cfg.queue_cap {
            self.metrics
                .jobs_dropped_full
                .fetch_add(1, Ordering::Relaxed);
            return SubmitStatus::QueueFull;
        }

        guard.queued_keys.insert(key.clone());
        guard.queue.push_back(LearnJob {
            key: key.clone(),
            target,
            dst,
            probe_payload,
            epoch: cur_epoch,
        });
        guard.announced_winners.pop(&key);
        let fb_ready = self.is_fallback_up();
        push_change(
            &mut guard,
            self.cfg.changes_cap,
            LearnChange {
                protocol,
                host: key.host,
                port: key.port,
                via: if fb_ready && self.cfg.fallback_while_learning {
                    FlowVia::Fallback
                } else {
                    FlowVia::Desync
                },
                learning: true,
                active_winner: None,
                retry_after_ms: 0,
            },
        );
        drop(guard);

        self.metrics.jobs_submitted.fetch_add(1, Ordering::Relaxed);
        self.job_notify.notify_one();
        SubmitStatus::Enqueued
    }

    /// Pure read-only check mirroring [`Self::route_decision`]: returns `true` when
    /// `route_decision(protocol, target, ...)` would choose [`FlowVia::Fallback`], without
    /// incrementing cache/route metrics or enqueuing background learning jobs.
    pub fn peek_prefers_fallback(&self, protocol: ProfileProtocol, target: &TargetHint) -> bool {
        if !self.is_fallback_up() {
            return false;
        }
        let Some(cache) = self.cache_for(protocol) else {
            return false;
        };
        let plan = cache.peek_candidates(target);
        let key = make_job_key(protocol, target);
        let learner_bo_rem = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now_ms = self.clock.now_ms();
            guard
                .backoff
                .peek(&key)
                .and_then(|bo| (now_ms < bo.until_ms).then_some(bo.until_ms - now_ms))
                .unwrap_or(0)
        };
        if plan.confidence >= 2 && !plan.in_backoff && learner_bo_rem == 0 {
            return false;
        }
        if plan.in_backoff || plan.fallback_recommended || learner_bo_rem > 0 {
            return true;
        }
        self.cfg.fallback_while_learning
    }

    /// Computes whether a flow to `(protocol, target)` should go via [`FlowVia::Desync`] or
    /// [`FlowVia::Fallback`], automatically submitting a background learning job when `dst` is
    /// provided and the domain is cold or due for re-probing (`dsylearn_via` parity).
    pub fn route_decision(
        &self,
        protocol: ProfileProtocol,
        target: &TargetHint,
        dst: Option<SocketAddr>,
        probe_payload: Option<Vec<u8>>,
    ) -> RouteDecision {
        let Some(cache) = self.cache_for(protocol) else {
            return RouteDecision {
                via: FlowVia::Desync,
                learning: false,
                retry_after_ms: 0,
                confidence: 0,
                candidates: Vec::new(),
            };
        };

        let plan = cache.select_candidates(target);
        let key = make_job_key(protocol, target);
        let fallback_ready = self.is_fallback_up();

        let (is_learning, learner_bo_rem) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let cur_epoch = self.epoch.load(Ordering::Acquire);
            let now_ms = self.clock.now_ms();
            let learning = guard.queued_keys.contains(&key)
                || guard
                    .running_keys
                    .get(&key)
                    .is_some_and(|st| st.epoch == cur_epoch);
            let rem = guard
                .backoff
                .peek(&key)
                .and_then(|bo| (now_ms < bo.until_ms).then_some(bo.until_ms - now_ms))
                .unwrap_or(0);
            (learning, rem)
        };

        // 1. Confirmed host/subnet winner and neither cache nor learner is in backoff -> Desync!
        if plan.confidence >= 2 && !plan.in_backoff && learner_bo_rem == 0 {
            self.metrics.desync_routes.fetch_add(1, Ordering::Relaxed);
            return RouteDecision {
                via: FlowVia::Desync,
                learning: is_learning,
                retry_after_ms: 0,
                confidence: plan.confidence,
                candidates: plan.candidates,
            };
        }

        // 2. Target exhausted in cache or learner backoff -> route via fallback when available.
        let retry_after_ms = plan.retry_after_ms.max(learner_bo_rem);
        if plan.in_backoff || plan.fallback_recommended || learner_bo_rem > 0 {
            let mut learning = is_learning;
            if learner_bo_rem == 0
                && !plan.in_backoff
                && let Some(addr) = dst
                && matches!(
                    self.submit(protocol, target.clone(), addr, probe_payload),
                    SubmitStatus::Enqueued | SubmitStatus::AlreadyQueuedOrRunning
                )
            {
                learning = true;
            }
            if fallback_ready {
                self.metrics.fallback_routes.fetch_add(1, Ordering::Relaxed);
                return RouteDecision {
                    via: FlowVia::Fallback,
                    learning,
                    retry_after_ms,
                    confidence: plan.confidence,
                    candidates: plan.candidates,
                };
            }
            self.metrics.desync_routes.fetch_add(1, Ordering::Relaxed);
            return RouteDecision {
                via: FlowVia::Desync,
                learning,
                retry_after_ms,
                confidence: plan.confidence,
                candidates: plan.candidates,
            };
        }

        // 3. Cold / prior-only target (`confidence < 2`, not in backoff):
        //    When `fallback_while_learning` and fallback is healthy, keep the user's flow instant
        //    on `FlowVia::Fallback` while background workers find a working desync strategy.
        if fallback_ready && self.cfg.fallback_while_learning {
            let mut learning = is_learning;
            if let Some(addr) = dst
                && matches!(
                    self.submit(protocol, target.clone(), addr, probe_payload),
                    SubmitStatus::Enqueued | SubmitStatus::AlreadyQueuedOrRunning
                )
            {
                learning = true;
            }
            self.metrics.fallback_routes.fetch_add(1, Ordering::Relaxed);
            return RouteDecision {
                via: FlowVia::Fallback,
                learning,
                retry_after_ms: 0,
                confidence: plan.confidence,
                candidates: plan.candidates,
            };
        }

        self.metrics.desync_routes.fetch_add(1, Ordering::Relaxed);
        RouteDecision {
            via: FlowVia::Desync,
            learning: is_learning,
            retry_after_ms: 0,
            confidence: plan.confidence,
            candidates: plan.candidates,
        }
    }

    /// Drains up to `limit` buffered learner change events (`dsyl_changes_take` parity),
    /// returning `(changes, overflowed)`.
    pub fn take_changes(&self, limit: usize) -> (Vec<LearnChange>, bool) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let n = limit.min(guard.changes.len());
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(ch) = guard.changes.pop_front() {
                out.push(ch);
            }
        }
        let over = guard.changes_overflow;
        if guard.changes.is_empty() {
            guard.changes_overflow = false;
        }
        (out, over)
    }

    /// Produces a unified diagnostics card snapshot (`dsylearn_card` parity) combining current-WAN
    /// TCP & QUIC caches, queued/running learner jobs, backoff timers, and fallback health.
    pub fn card_snapshot(&self, max_rows: usize) -> LearnerCardSnapshot {
        // Hold `self.state` while snapshotting TCP/QUIC caches (strictly one-way `state -> cache`
        // lock order) so concurrent `set_route_token`/`clear` cannot produce a torn cross-WAN view.
        let (
            fallback,
            tcp_snap,
            quic_snap,
            cur_epoch,
            queued_jobs,
            running_jobs,
            backoff_count,
            active_keys,
            bo_map,
        ) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let cur_epoch = self.epoch.load(Ordering::Acquire);
            let now_ms = self.clock.now_ms();
            let fallback = self.fallback_status();
            let tcp_snap = self.tcp_cache.snapshot();
            let quic_snap = self.quic_cache.as_ref().map(|c| c.snapshot());
            let mut active =
                HashSet::with_capacity(guard.queued_keys.len() + guard.running_keys.len());
            active.extend(guard.queued_keys.iter().cloned());
            let mut cur_running = 0usize;
            for (k, st) in &guard.running_keys {
                if st.epoch == cur_epoch {
                    cur_running += 1;
                    active.insert(k.clone());
                }
            }
            let mut bos = Vec::new();
            let mut live_bo = 0usize;
            for (k, v) in guard.backoff.iter() {
                if now_ms < v.until_ms {
                    live_bo += 1;
                    bos.push((k.clone(), v.until_ms - now_ms));
                }
            }
            (
                fallback,
                tcp_snap,
                quic_snap,
                cur_epoch,
                guard.queue.len(),
                cur_running,
                live_bo,
                active,
                bos,
            )
        };
        let tcp_route_suffix = format!("|r:{}", tcp_snap.route_token);
        let quic_route_suffix = quic_snap
            .as_ref()
            .map(|qs| format!("|r:{}", qs.route_token));

        let mut rows = Vec::new();
        let mut seen: HashSet<(ProfileProtocol, String, u16)> = HashSet::new();

        let mut collect_cache_rows =
            |proto: ProfileProtocol,
             route_suffix: &str,
             entries: &[crate::cache::EntrySnapshot]| {
                for e in entries {
                    if rows.len() >= max_rows {
                        break;
                    }
                    if !e.key.ends_with(route_suffix) {
                        continue;
                    }
                    if !e.key.starts_with("host:") && !e.key.starts_with("subnet:") {
                        continue;
                    }
                    let (host_part, port) = parse_host_port_from_key(&e.key);
                    if !seen.insert((proto, host_part.clone(), port)) {
                        continue;
                    }
                    let jk = JobKey {
                        protocol: proto,
                        host: host_part.clone(),
                        port,
                    };
                    let learning = active_keys.contains(&jk);
                    let bo_rem = bo_map.iter().find(|(k, _)| k == &jk).map_or(0, |(_, r)| *r);
                    let retry_after_ms = e.retry_after_ms.max(bo_rem);
                    let via = if fallback.up
                        && (e.in_backoff
                            || bo_rem > 0
                            || (e.active_winner.is_none()
                                && learning
                                && self.cfg.fallback_while_learning))
                    {
                        FlowVia::Fallback
                    } else {
                        FlowVia::Desync
                    };
                    rows.push(LearnerCardRow {
                        protocol: proto,
                        key: format!("{host_part}:{port}"),
                        via,
                        learning,
                        active_winner: e.active_winner.clone(),
                        retry_after_ms,
                        successes: e.successes,
                        failures: e.failures,
                        ewma_rtt_ms: e.ewma_rtt_ms,
                    });
                }
            };

        collect_cache_rows(ProfileProtocol::Tcp, &tcp_route_suffix, &tcp_snap.entries);
        if let (Some(qs), Some(suffix)) = (quic_snap.as_ref(), quic_route_suffix.as_deref()) {
            collect_cache_rows(ProfileProtocol::Quic, suffix, &qs.entries);
        }

        // Also include currently learning or backed-off targets not yet present in cache entries.
        for jk in &active_keys {
            if rows.len() >= max_rows {
                break;
            }
            if seen.insert((jk.protocol, jk.host.clone(), jk.port)) {
                rows.push(LearnerCardRow {
                    protocol: jk.protocol,
                    key: format!("{}:{}", jk.host, jk.port),
                    via: if fallback.up && self.cfg.fallback_while_learning {
                        FlowVia::Fallback
                    } else {
                        FlowVia::Desync
                    },
                    learning: true,
                    active_winner: None,
                    retry_after_ms: 0,
                    successes: 0,
                    failures: 0,
                    ewma_rtt_ms: 0.0,
                });
            }
        }
        for (jk, rem) in &bo_map {
            if rows.len() >= max_rows {
                break;
            }
            if seen.insert((jk.protocol, jk.host.clone(), jk.port)) {
                rows.push(LearnerCardRow {
                    protocol: jk.protocol,
                    key: format!("{}:{}", jk.host, jk.port),
                    via: if fallback.up {
                        FlowVia::Fallback
                    } else {
                        FlowVia::Desync
                    },
                    learning: false,
                    active_winner: None,
                    retry_after_ms: *rem,
                    successes: 0,
                    failures: 0,
                    ewma_rtt_ms: 0.0,
                });
            }
        }

        LearnerCardSnapshot {
            route_token: tcp_snap.route_token,
            epoch: cur_epoch,
            fallback,
            queued_jobs,
            running_jobs,
            backoff_count,
            metrics: self.metrics.snapshot(),
            rows,
        }
    }

    fn cache_for(&self, protocol: ProfileProtocol) -> Option<&Arc<AdaptiveStrategyCache>> {
        match protocol {
            ProfileProtocol::Tcp => Some(&self.tcp_cache),
            ProfileProtocol::Quic => self.quic_cache.as_ref(),
        }
    }
}

impl Drop for BackgroundLearner {
    fn drop(&mut self) {
        let maybe_gen = self
            .workers
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(worker_gen) = maybe_gen {
            worker_gen.stop_flag.store(true, Ordering::Release);
            self.ctrl_notify.notify_waiters();
            for h in worker_gen.handles {
                h.abort();
            }
        }
    }
}

struct WorkerContext {
    tcp_cache: Arc<AdaptiveStrategyCache>,
    quic_cache: Option<Arc<AdaptiveStrategyCache>>,
    cfg: LearnerConfig,
    has_fallback: bool,
    clock: Arc<dyn MonotonicClock>,
    epoch: Arc<AtomicU64>,
    fallback_down_until_ms: Arc<AtomicU64>,
    gen_stop: Arc<AtomicBool>,
    job_notify: Arc<Notify>,
    ctrl_notify: Arc<Notify>,
    state: Arc<Mutex<LearnerState>>,
    metrics: Arc<LearnerMetrics>,
    prober: Arc<dyn StrategyProber>,
}

/// Pops the next queued job or parks waiting on `job_notify` / `ctrl_notify`.
/// Both notification futures are dropped immediately on return so busy workers never steal
/// `job_notify.notify_one()` wakeups from idle workers.
async fn pop_or_wait_job(ctx: &WorkerContext) -> Option<LearnJob> {
    loop {
        if ctx.gen_stop.load(Ordering::Acquire) {
            return None;
        }
        let job_wake = ctx.job_notify.notified();
        let ctrl_wake = ctx.ctrl_notify.notified();
        tokio::pin!(job_wake);
        tokio::pin!(ctrl_wake);
        job_wake.as_mut().enable();
        ctrl_wake.as_mut().enable();

        if ctx.gen_stop.load(Ordering::Acquire) {
            return None;
        }
        let popped = {
            let mut guard = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(job) = guard.queue.pop_front() {
                guard.queued_keys.remove(&job.key);
                guard.running_keys.insert(
                    job.key.clone(),
                    RunningJobState {
                        epoch: job.epoch,
                        live_winner: None,
                    },
                );
                Some(job)
            } else {
                None
            }
        };
        if let Some(job) = popped {
            return Some(job);
        }
        tokio::select! {
            _ = job_wake => {}
            _ = ctrl_wake => {}
        }
    }
}

async fn worker_loop(ctx: WorkerContext) {
    while let Some(job) = pop_or_wait_job(&ctx).await {
        let mut running_guard = RunningJobGuard {
            state: Arc::clone(&ctx.state),
            key: job.key.clone(),
            epoch: job.epoch,
            disarmed: false,
        };

        // Drop immediately if WAN route epoch changed while queued.
        if job.epoch != ctx.epoch.load(Ordering::Acquire) {
            drop(running_guard);
            ctx.metrics
                .jobs_stale_epoch_dropped
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }

        // Respect token bucket rate limit before issuing network probes, listening only to
        // `ctrl_notify` (never `job_notify`) so we never steal wakeups from idle workers.
        let mut stale = false;
        loop {
            let ctrl_wake = ctx.ctrl_notify.notified();
            tokio::pin!(ctrl_wake);
            ctrl_wake.as_mut().enable();

            if ctx.gen_stop.load(Ordering::Acquire) {
                return;
            }
            if job.epoch != ctx.epoch.load(Ordering::Acquire) {
                stale = true;
                break;
            }
            let wait_ms = {
                let mut guard = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.bucket.take(ctx.clock.now_ms())
            };
            if wait_ms == 0 {
                break;
            }
            let sleep_dur = Duration::from_millis(wait_ms.min(500));
            tokio::select! {
                _ = tokio::time::sleep(sleep_dur) => {}
                _ = ctrl_wake => {}
            }
        }

        if ctx.gen_stop.load(Ordering::Acquire) {
            return;
        }
        if stale || job.epoch != ctx.epoch.load(Ordering::Acquire) {
            drop(running_guard);
            ctx.metrics
                .jobs_stale_epoch_dropped
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }

        // If a concurrent live flow already resolved this target while we waited for a token,
        // complete cleanly without running redundant probes.
        {
            let mut guard = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            if job.epoch != ctx.epoch.load(Ordering::Acquire) {
                running_guard.finish_locked(&mut guard);
                drop(guard);
                drop(running_guard);
                ctx.metrics
                    .jobs_stale_epoch_dropped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if finish_if_live_resolved_locked(&mut guard, &mut running_guard, &ctx, &job) {
                drop(guard);
                drop(running_guard);
                ctx.metrics
                    .jobs_completed_ok
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
        }

        let Some(cache) = (match job.key.protocol {
            ProfileProtocol::Tcp => Some(&ctx.tcp_cache),
            ProfileProtocol::Quic => ctx.quic_cache.as_ref(),
        }) else {
            continue;
        };

        // Build ordered candidate list filtered by protocol and prober raw-socket capability
        // BEFORE truncating to `max_candidates_per_job`, so socket-only probers do not burn slots
        // or poison cache scores on raw-only `zapret-*` profiles.
        let disallow_raw = cache.config().require_non_raw || !ctx.prober.supports_raw();
        let is_eligible = |id: &str| {
            cache.catalog().get(id).is_some_and(|p| {
                p.protocol == job.key.protocol && !(disallow_raw && p.requires_raw())
            })
        };
        let mut candidate_ids: Vec<String> = cache
            .select_candidates(&job.target)
            .candidates
            .into_iter()
            .filter(|id| is_eligible(id))
            .collect();
        for p in cache.catalog().profiles() {
            if candidate_ids.len() >= ctx.cfg.max_candidates_per_job {
                break;
            }
            if p.protocol != job.key.protocol || (disallow_raw && p.requires_raw()) {
                continue;
            }
            if !candidate_ids.iter().any(|id| id == &p.id) {
                candidate_ids.push(p.id.clone());
            }
        }
        candidate_ids.truncate(ctx.cfg.max_candidates_per_job);

        let mut winner: Option<(String, Duration)> = None;
        let mut live_resolved = false;
        for id in &candidate_ids {
            if ctx.gen_stop.load(Ordering::Acquire) {
                return;
            }
            if job.epoch != ctx.epoch.load(Ordering::Acquire) {
                stale = true;
                break;
            }
            let Some(profile) = cache.catalog().get(id) else {
                continue;
            };
            ctx.metrics.probes_executed.fetch_add(1, Ordering::Relaxed);

            // Race the probe against control cancellation (stop / WAN epoch switch) so stale
            // probes abort immediately without stalling shutdown or new-epoch learning.
            let probe_res = {
                let ctrl_wake = ctx.ctrl_notify.notified();
                tokio::pin!(ctrl_wake);
                ctrl_wake.as_mut().enable();
                if ctx.gen_stop.load(Ordering::Acquire) {
                    return;
                }
                if job.epoch != ctx.epoch.load(Ordering::Acquire) {
                    stale = true;
                    break;
                }
                let probe_fut = ctx.prober.probe(
                    job.key.protocol,
                    job.dst,
                    &job.target,
                    profile,
                    job.probe_payload.as_deref(),
                    ctx.cfg.probe_timeout,
                );
                tokio::select! {
                    res = probe_fut => Some(res),
                    _ = async {
                        loop {
                            ctrl_wake.as_mut().await;
                            // Re-arm BEFORE re-checking flags so concurrent `notify_waiters()`
                            // cannot be lost between check and re-registration.
                            ctrl_wake.set(ctx.ctrl_notify.notified());
                            ctrl_wake.as_mut().enable();
                            if ctx.gen_stop.load(Ordering::Acquire)
                                || job.epoch != ctx.epoch.load(Ordering::Acquire)
                            {
                                break;
                            }
                        }
                    } => None,
                }
            };

            let Some(res) = probe_res else {
                if ctx.gen_stop.load(Ordering::Acquire) {
                    return;
                }
                stale = true;
                break;
            };

            match res {
                Ok(rtt) => {
                    let mut guard = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
                    if job.epoch != ctx.epoch.load(Ordering::Acquire) {
                        running_guard.finish_locked(&mut guard);
                        stale = true;
                        break;
                    }
                    cache.record_success(&job.target, id, rtt);
                    guard.backoff.pop(&job.key);
                    guard.announced_winners.put(job.key.clone(), id.clone());
                    push_change(
                        &mut guard,
                        ctx.cfg.changes_cap,
                        LearnChange {
                            protocol: job.key.protocol,
                            host: job.key.host.clone(),
                            port: job.key.port,
                            via: FlowVia::Desync,
                            learning: false,
                            active_winner: Some(id.clone()),
                            retry_after_ms: 0,
                        },
                    );
                    running_guard.finish_locked(&mut guard);
                    drop(guard);
                    winner = Some((id.clone(), rtt));
                    break;
                }
                Err(kind) => {
                    let mut guard = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
                    if job.epoch != ctx.epoch.load(Ordering::Acquire) {
                        running_guard.finish_locked(&mut guard);
                        stale = true;
                        break;
                    }
                    if finish_if_live_resolved_locked(&mut guard, &mut running_guard, &ctx, &job) {
                        live_resolved = true;
                        drop(guard);
                        break;
                    }
                    let _ = cache.record_failure(&job.target, id, kind);
                    drop(guard);
                }
            }
        }

        if winner.is_some() || live_resolved {
            drop(running_guard);
            ctx.metrics
                .jobs_completed_ok
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if ctx.gen_stop.load(Ordering::Acquire) {
            return;
        }
        if stale || job.epoch != ctx.epoch.load(Ordering::Acquire) {
            drop(running_guard);
            ctx.metrics
                .jobs_stale_epoch_dropped
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }

        let base_ms = duration_to_ms(ctx.cfg.base_backoff).max(1);
        let max_ms = duration_to_ms(ctx.cfg.max_backoff).max(base_ms);
        let mut guard = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        if job.epoch != ctx.epoch.load(Ordering::Acquire) {
            running_guard.finish_locked(&mut guard);
            drop(guard);
            drop(running_guard);
            ctx.metrics
                .jobs_stale_epoch_dropped
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if finish_if_live_resolved_locked(&mut guard, &mut running_guard, &ctx, &job) {
            drop(guard);
            drop(running_guard);
            ctx.metrics
                .jobs_completed_ok
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let now_ms = ctx.clock.now_ms();
        let prev_fails = guard.backoff.peek(&job.key).map_or(0, |e| e.fails);
        let fails = prev_fails.saturating_add(1);
        let shift = (fails.saturating_sub(1)).min(8);
        let backoff_ms = base_ms.saturating_mul(1u64 << shift).min(max_ms).max(1);
        guard.backoff.put(
            job.key.clone(),
            BackoffEntry {
                fails,
                until_ms: now_ms.saturating_add(backoff_ms),
            },
        );
        guard.announced_winners.pop(&job.key);
        let fb_up = is_fallback_up_at(
            ctx.has_fallback,
            &ctx.fallback_down_until_ms,
            ctx.clock.as_ref(),
        );
        push_change(
            &mut guard,
            ctx.cfg.changes_cap,
            LearnChange {
                protocol: job.key.protocol,
                host: job.key.host.clone(),
                port: job.key.port,
                via: if fb_up {
                    FlowVia::Fallback
                } else {
                    FlowVia::Desync
                },
                learning: false,
                active_winner: None,
                retry_after_ms: backoff_ms,
            },
        );
        running_guard.finish_locked(&mut guard);
        drop(guard);
        drop(running_guard);
        ctx.metrics
            .jobs_completed_failed
            .fetch_add(1, Ordering::Relaxed);
    }
}

fn finish_if_live_resolved_locked(
    guard: &mut LearnerState,
    running_guard: &mut RunningJobGuard,
    ctx: &WorkerContext,
    job: &LearnJob,
) -> bool {
    let Some(winner_id) = guard
        .running_keys
        .get(&job.key)
        .filter(|st| st.epoch == job.epoch)
        .and_then(|st| st.live_winner.clone())
    else {
        return false;
    };
    guard
        .announced_winners
        .put(job.key.clone(), winner_id.clone());
    push_change(
        guard,
        ctx.cfg.changes_cap,
        LearnChange {
            protocol: job.key.protocol,
            host: job.key.host.clone(),
            port: job.key.port,
            via: FlowVia::Desync,
            learning: false,
            active_winner: Some(winner_id),
            retry_after_ms: 0,
        },
    );
    running_guard.finish_locked(guard);
    true
}

fn make_job_key(protocol: ProfileProtocol, target: &TargetHint) -> JobKey {
    let host = target
        .host
        .as_deref()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty() && h.len() <= 253)
        .or_else(|| {
            target.ip.map(|ip| match ip {
                std::net::IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4)
                    .to_string(),
                v4 => v4.to_string(),
            })
        })
        .unwrap_or_else(|| "unknown".to_string());
    JobKey {
        protocol,
        host,
        port: target.port,
    }
}

fn parse_host_port_from_key(cache_key: &str) -> (String, u16) {
    let head = cache_key.split('|').next().unwrap_or(cache_key);
    let body = head
        .strip_prefix("host:")
        .or_else(|| head.strip_prefix("subnet:"))
        .unwrap_or(head);
    if let Some((h, p)) = body.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_string(), port);
    }
    (body.to_string(), 0)
}

fn reset_state_locked(guard: &mut LearnerState, now_ms: u64) {
    guard.queue.clear();
    guard.queued_keys.clear();
    guard.backoff.clear();
    guard.announced_winners.clear();
    guard.changes.clear();
    guard.changes_overflow = false;
    guard.bucket.reset(now_ms);
}

fn push_change(state: &mut LearnerState, cap: usize, ch: LearnChange) {
    if state.changes.len() >= cap {
        state.changes.pop_front();
        state.changes_overflow = true;
    }
    state.changes.push_back(ch);
}

fn duration_to_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/* -------------------------------------------------------------------------- */
/*  Production Tokio Strategy Prober (TCP + QUIC/UDP)                         */
/* -------------------------------------------------------------------------- */

/// Production [`StrategyProber`] executing real TCP stream desync and UDP/QUIC desync probes
/// using Tokio sockets with optional Linux `SO_MARK` and `SO_BINDTODEVICE`.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct TokioStrategyProber {
    pub mark: Option<u32>,
    pub bind_dev: Option<String>,
    pub send_timeout: Duration,
    pub verify_tls_reply: bool,
}

#[cfg(unix)]
impl Default for TokioStrategyProber {
    fn default() -> Self {
        Self {
            mark: None,
            bind_dev: None,
            send_timeout: Duration::from_secs(2),
            verify_tls_reply: true,
        }
    }
}

#[cfg(unix)]
impl StrategyProber for TokioStrategyProber {
    fn supports_raw(&self) -> bool {
        crate::sock::probe_raw_tcp_capability()
    }

    fn probe<'a>(
        &'a self,
        protocol: ProfileProtocol,
        dst: SocketAddr,
        target: &'a TargetHint,
        profile: &'a DesyncProfile,
        probe_payload: Option<&'a [u8]>,
        timeout: Duration,
    ) -> ProbeFuture<'a> {
        Box::pin(async move {
            match protocol {
                ProfileProtocol::Tcp => {
                    self.probe_tcp(dst, target, profile, probe_payload, timeout)
                        .await
                }
                ProfileProtocol::Quic => {
                    self.probe_quic(dst, target, profile, probe_payload, timeout)
                        .await
                }
            }
        })
    }
}

#[cfg(unix)]
fn valid_probe_sni(target: &TargetHint) -> &str {
    target
        .host
        .as_deref()
        .map(|s| s.trim().trim_end_matches('.'))
        .filter(|s| !s.is_empty() && is_valid_hostname_bytes(s.as_bytes()))
        .unwrap_or("www.google.com")
}

#[cfg(unix)]
impl TokioStrategyProber {
    async fn probe_tcp(
        &self,
        dst: SocketAddr,
        target: &TargetHint,
        profile: &DesyncProfile,
        probe_payload: Option<&[u8]>,
        timeout: Duration,
    ) -> std::result::Result<Duration, FailureKind> {
        let Some(tcp_cfg) = profile.tcp.as_ref() else {
            return Err(FailureKind::IoError);
        };
        let owned_hello;
        let payload: &[u8] = if let Some(p) = probe_payload
            && !p.is_empty()
        {
            p
        } else {
            let sni = valid_probe_sni(target);
            owned_hello = build_fake_tls_client_hello(sni, 0).map_err(|_| FailureKind::IoError)?;
            &owned_hello
        };
        let plan = plan_tcp_desync(payload, tcp_cfg).map_err(|_| FailureKind::IoError)?;
        if plan.requires_raw && !self.supports_raw() {
            return Err(FailureKind::IoError);
        }

        let started = Instant::now();
        let deadline = started
            .checked_add(timeout.min(Duration::from_secs(3600)))
            .unwrap_or(started);

        let connect_rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or(FailureKind::Timeout)?;
        let want_obs = plan.requires_raw || plan.autottl;
        let (mut stream, obs) = crate::dialer::connect_tcp_with_observer(
            dst,
            self.mark,
            self.bind_dev.as_deref(),
            connect_rem,
            want_obs,
        )
        .await
        .map_err(|e| crate::dialer::classify_desync_error(&e))?;

        let send_rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or(FailureKind::Timeout)?
            .min(self.send_timeout);
        match tokio::time::timeout(
            send_rem,
            crate::tcp::execute_tcp_plan_tokio(&mut stream, &plan, obs.as_ref(), send_rem),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(crate::dialer::classify_desync_error(&e)),
            Err(_) => return Err(FailureKind::Stall),
        }

        let recv_rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or(FailureKind::Timeout)?;
        let sent_was_tls = parse_tls_client_hello_any(payload).is_some();
        let reply = crate::dialer::read_first_server_reply(
            &mut stream,
            recv_rem,
            sent_was_tls && self.verify_tls_reply,
        )
        .await?;
        if reply.is_empty() {
            return Err(FailureKind::Reset);
        }
        Ok(started.elapsed())
    }

    async fn probe_quic(
        &self,
        dst: SocketAddr,
        target: &TargetHint,
        profile: &DesyncProfile,
        probe_payload: Option<&[u8]>,
        timeout: Duration,
    ) -> std::result::Result<Duration, FailureKind> {
        let Some(quic_cfg) = profile.quic.as_ref() else {
            return Err(FailureKind::IoError);
        };
        // Always probe with a self-contained single-packet QUIC Initial (never a truncated half of
        // a multi-packet PQ flight, which would lack SNI anchors and time out on real servers).
        let owned_init;
        let payload: &[u8] = if let Some(p) = probe_payload
            && parse_quic_initial_sni(p).is_ok()
        {
            p
        } else {
            let version = probe_payload
                .and_then(|p| parse_quic_initial_header(p).ok())
                .map_or(QuicVersion::V1, |h| h.version);
            let sni = valid_probe_sni(target);
            owned_init =
                build_fake_quic_initial(version, sni, 1200).map_err(|_| FailureKind::IoError)?;
            &owned_init
        };

        let norm_dst = crate::sock::normalize_socket_addr(dst);
        let is_v6 = norm_dst.is_ipv6();
        let plan =
            plan_quic_desync(&[payload], quic_cfg, is_v6).map_err(|_| FailureKind::IoError)?;

        let started = Instant::now();
        let deadline = started
            .checked_add(timeout.min(Duration::from_secs(3600)))
            .unwrap_or(started);
        let mut sock =
            crate::dialer::bind_udp_with_options(is_v6, self.mark, self.bind_dev.as_deref())
                .map_err(|e| crate::dialer::classify_desync_error(&e))?;

        let send_rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or(FailureKind::Timeout)?
            .min(self.send_timeout);
        match tokio::time::timeout(
            send_rem,
            crate::quic::execute_quic_plan_tokio(&mut sock, norm_dst, &plan),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(crate::dialer::classify_desync_error(&e)),
            Err(_) => return Err(FailureKind::Stall),
        }

        let mut buf = [0u8; 2048];
        loop {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(FailureKind::Timeout);
            };
            match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if crate::sock::normalize_socket_addr(from) != norm_dst {
                        continue;
                    }
                    return if n > 0 {
                        Ok(started.elapsed())
                    } else {
                        Err(FailureKind::Reset)
                    };
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(crate::dialer::classify_io_error(&e)),
                Err(_) => return Err(FailureKind::Timeout),
            }
        }
    }
}
