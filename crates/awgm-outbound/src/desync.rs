use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use log::warn;
use portable_atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;

use awgm_desync::{
    AdaptiveCacheConfig, AdaptiveStrategyCache, BackgroundLearner, DesyncDialerConfig,
    DesyncProfile, DesyncUdpSession, DetailedCacheSnapshot, FailureKind, FakePlacement, FlowVia,
    LearnerConfig, ProfileCatalog, ProfileProtocol, QuicDesyncConfig, QuicFakeKind, QuicFrameOrder,
    SegmentOrder, TargetHint, TcpDesyncConfig, TcpDesyncMode, TcpFooling, UdpIngressAction,
    apply_tcp_strategy_spec, classify_desync_error, is_replayable_client_hello,
    is_replayable_http_request, parse_http_request, parse_split_markers,
    parse_tls_client_hello_any, preset_by_name,
};
#[cfg(unix)]
use awgm_desync::{
    DesyncTcpDialer, FallbackConnectFuture, FallbackStream, FallbackTcpConnector,
    TokioDirectTcpConnector, TokioStrategyProber, bind_udp_with_options, connect_tcp_with_options,
    execute_quic_plan_tokio,
};
use awgm_proto::config::{DesyncAdaptiveConfig, OutboundConfig};
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DetourTarget, DialOptions, resolve_target_with_opts};

const DEFAULT_FALLBACK_SEND_TIMEOUT: Duration = Duration::from_secs(3);
const TLS_REASSEMBLY_WAIT_CAP: Duration = Duration::from_millis(250);
const QUIC_INITIAL_HOLD_TIMEOUT: Duration = Duration::from_millis(75);
const MAX_FOREIGN_INTERFACES: usize = 4;
const MAX_DIAG_ENTRIES: usize = 64;
const MAX_PERSIST_FILE_BYTES: u64 = 512 * 1024;
const MAX_ADAPTIVE_ENTRIES: usize = 16384;
const PERSIST_FLUSH_INTERVAL: Duration = Duration::from_secs(10);
const DEFAULT_PERSIST_DIR: &str = "/opt/var/lib/awgm-core";
const PERSIST_ENVELOPE_VERSION: u32 = 1;
static PERSIST_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Pure-Rust ISO-8601 UTC formatter (`YYYY-MM-DDTHH:MM:SSZ`) using Howard Hinnant's civil-from-days.
fn format_unix_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn sanitize_cache_filename(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars().take(64) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

fn validate_safe_cache_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty()
        || raw.len() > 512
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || raw.ends_with('/')
        || raw.ends_with('\\')
        || raw.split(['/', '\\']).any(|seg| seg == "." || seg == "..")
    {
        bail!(
            "adaptive.cache_file '{raw}' contains invalid characters, '.'/'..', or trailing separator"
        );
    }
    let p = std::path::Path::new(raw);
    if !p.is_absolute() {
        bail!("adaptive.cache_file '{raw}' must be an absolute path");
    }
    for comp in p.components() {
        if matches!(
            comp,
            std::path::Component::ParentDir | std::path::Component::CurDir
        ) {
            bail!("adaptive.cache_file '{raw}' must not contain '.' or '..'");
        }
    }
    if !matches!(
        p.components().next_back(),
        Some(std::path::Component::Normal(_))
    ) {
        bail!("adaptive.cache_file '{raw}' must specify a regular file name");
    }
    Ok(p.to_path_buf())
}

fn resolve_cache_file_path(tag: &str, network_id: &str, explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = explicit {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
        {
            return None;
        }
        return validate_safe_cache_path(trimmed).ok();
    }
    let key = if tag.is_empty() {
        sanitize_cache_filename(network_id)
    } else if network_id.is_empty() || network_id == "default" {
        sanitize_cache_filename(tag)
    } else {
        sanitize_cache_filename(&format!("{tag}-{network_id}"))
    };
    if let Ok(dir) = std::env::var("AWGM_DESYNC_CACHE_DIR") {
        let dir = dir.trim();
        if !dir.is_empty() {
            let candidate = PathBuf::from(dir).join(format!("desync-{key}.json"));
            return candidate
                .to_str()
                .and_then(|s| validate_safe_cache_path(s).ok());
        }
    }
    #[cfg(unix)]
    {
        let default_dir = std::path::Path::new(DEFAULT_PERSIST_DIR);
        if default_dir.is_dir() || std::path::Path::new("/opt/var").is_dir() {
            return Some(default_dir.join(format!("desync-{key}.json")));
        }
    }
    None
}

fn format_diag_entry_key(internal_key: &str, is_quic: bool) -> String {
    let (body, route) = match internal_key.rsplit_once("|r:") {
        Some((b, r)) => (b, Some(r)),
        None => (internal_key, None),
    };
    let clean = body.strip_prefix("host:").unwrap_or(body);
    let prefixed = if is_quic {
        format!("quic|{clean}")
    } else {
        clean.to_string()
    };
    match route {
        Some(r) => format!("{prefixed}|route:{r}"),
        None => prefixed,
    }
}

/// 32-bit MIPS-safe live connection & routing counters matching `firc` `FircDesyncHybridStats`.
#[derive(Default)]
struct DesyncLiveStats {
    ru_dpi: AtomicU64,
    foreign_tcp: AtomicU64,
    foreign_udp: AtomicU64,
    foreign_fallback: AtomicU64,
    dpi_fallback: AtomicU64,
    quic_rejected: AtomicU64,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedDesyncEnvelope {
    version: u32,
    saved_at_unix: u64,
    #[serde(default)]
    tcp: Option<String>,
    #[serde(default)]
    quic: Option<String>,
}

struct DesyncPersistence {
    path: PathBuf,
    loaded_tcp: AtomicU64,
    loaded_quic: AtomicU64,
    saved_at_unix: AtomicU64,
    last_saved_seq: AtomicU64,
    closed: AtomicBool,
    save_lock: std::sync::Mutex<()>,
    last_error: std::sync::Mutex<Option<String>>,
}

impl DesyncPersistence {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            loaded_tcp: AtomicU64::new(0),
            loaded_quic: AtomicU64::new(0),
            saved_at_unix: AtomicU64::new(0),
            last_saved_seq: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            save_lock: std::sync::Mutex::new(()),
            last_error: std::sync::Mutex::new(None),
        }
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn set_error(&self, err: Option<String>) {
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = err;
    }

    fn load_into(&self, tcp_cache: &AdaptiveStrategyCache, quic_cache: &AdaptiveStrategyCache) {
        use std::io::Read;
        let _save_guard = self.save_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(pm) = std::fs::symlink_metadata(parent)
            && (pm.file_type().is_symlink() || !pm.file_type().is_dir())
        {
            self.set_error(Some(format!(
                "refusing symlinked/non-dir cache parent {}",
                parent.display()
            )));
            return;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = match opts.open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                self.set_error(Some(format!("open {}: {e}", self.path.display())));
                return;
            }
        };
        let meta = match file.metadata() {
            Ok(m) => m,
            Err(e) => {
                self.set_error(Some(format!("metadata {}: {e}", self.path.display())));
                return;
            }
        };
        if !meta.is_file() || meta.len() > MAX_PERSIST_FILE_BYTES {
            self.set_error(Some(format!(
                "ignoring invalid/oversized desync cache file {}",
                self.path.display()
            )));
            return;
        }
        let mut buf =
            Vec::with_capacity((meta.len() as usize).min(MAX_PERSIST_FILE_BYTES as usize));
        if let Err(e) = file
            .take(MAX_PERSIST_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
        {
            self.set_error(Some(format!("read {}: {e}", self.path.display())));
            return;
        }
        if buf.len() as u64 > MAX_PERSIST_FILE_BYTES {
            self.set_error(Some(format!(
                "ignoring oversized desync cache file {}",
                self.path.display()
            )));
            return;
        }
        let raw = match String::from_utf8(buf) {
            Ok(s) => s,
            Err(e) => {
                self.set_error(Some(format!(
                    "invalid UTF-8 in {}: {e}",
                    self.path.display()
                )));
                return;
            }
        };
        let env: PersistedDesyncEnvelope =
            match serde_json::from_str::<PersistedDesyncEnvelope>(&raw) {
                Ok(v) if v.version == PERSIST_ENVELOPE_VERSION => v,
                Ok(v) => {
                    self.set_error(Some(format!(
                        "unsupported desync persistence version {}",
                        v.version
                    )));
                    return;
                }
                Err(e) => {
                    self.set_error(Some(format!("parse {}: {e}", self.path.display())));
                    return;
                }
            };
        if let Some(ref tcp_json) = env.tcp {
            match tcp_cache.import_json_for_current_route(tcp_json) {
                Ok(n) => self.loaded_tcp.store(n as u64, Ordering::Release),
                Err(e) => warn!("desync persistence TCP import error: {e}"),
            }
        }
        if let Some(ref quic_json) = env.quic {
            match quic_cache.import_json_for_current_route(quic_json) {
                Ok(n) => self.loaded_quic.store(n as u64, Ordering::Release),
                Err(e) => warn!("desync persistence QUIC import error: {e}"),
            }
        }
        if env.saved_at_unix > 0 {
            self.saved_at_unix
                .store(env.saved_at_unix, Ordering::Release);
        }
        let seq = tcp_cache
            .mutation_seq()
            .wrapping_add(quic_cache.mutation_seq());
        self.last_saved_seq.store(seq, Ordering::Release);
        self.set_error(None);
    }

    fn save_from(
        &self,
        tcp_cache: &AdaptiveStrategyCache,
        quic_cache: &AdaptiveStrategyCache,
        force: bool,
    ) -> Result<bool> {
        let _save_guard = self.save_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::Acquire) && !force {
            return Ok(false);
        }
        let cur_seq = tcp_cache
            .mutation_seq()
            .wrapping_add(quic_cache.mutation_seq());
        if !force && cur_seq == self.last_saved_seq.load(Ordering::Acquire) {
            return Ok(false);
        }
        let now = unix_now_secs();
        // Start at the validated `adaptive.max_entries` ceiling so caches that fit the file
        // limit are never truncated, while still bounding the first export.
        let mut cap = MAX_ADAPTIVE_ENTRIES;
        let payload = loop {
            let tcp_json = tcp_cache
                .export_json_bounded(cap)
                .map_err(|e| anyhow!("export TCP cache: {e}"))?;
            let quic_json = quic_cache
                .export_json_bounded(cap)
                .map_err(|e| anyhow!("export QUIC cache: {e}"))?;
            let bytes = serde_json::to_vec(&PersistedDesyncEnvelope {
                version: PERSIST_ENVELOPE_VERSION,
                saved_at_unix: now,
                tcp: Some(tcp_json),
                quic: Some(quic_json),
            })?;
            if bytes.len() as u64 <= MAX_PERSIST_FILE_BYTES {
                break bytes;
            }
            if cap == 0 {
                let msg = format!(
                    "desync cache payload exceeds {} bytes even when empty",
                    MAX_PERSIST_FILE_BYTES
                );
                self.set_error(Some(msg.clone()));
                bail!("{msg}");
            }
            cap /= 2;
        };
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            if let Ok(pm) = std::fs::symlink_metadata(parent) {
                if pm.file_type().is_symlink() || !pm.file_type().is_dir() {
                    let msg = format!(
                        "refusing symlinked/non-dir cache parent {}",
                        parent.display()
                    );
                    self.set_error(Some(msg.clone()));
                    bail!("{msg}");
                }
            } else if let Err(e) = std::fs::create_dir_all(parent) {
                let msg = format!("create dir {}: {e}", parent.display());
                self.set_error(Some(msg.clone()));
                bail!("{msg}");
            }
        }
        if let Ok(dst_meta) = std::fs::symlink_metadata(&self.path)
            && (dst_meta.file_type().is_symlink() || !dst_meta.file_type().is_file())
        {
            let msg = format!(
                "refusing to overwrite symlink or non-regular cache path {}",
                self.path.display()
            );
            self.set_error(Some(msg.clone()));
            bail!("{msg}");
        }
        let tmp_seq = PERSIST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            "{}.tmp.{}.{}",
            self.path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("desync-cache"),
            std::process::id(),
            tmp_seq
        );
        let tmp_path = self.path.with_file_name(tmp_name);
        let write_res = (|| -> io::Result<bool> {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(&payload)?;
            f.sync_all()?;
            drop(f);
            if self.closed.load(Ordering::Acquire) && !force {
                let _ = std::fs::remove_file(&tmp_path);
                return Ok(false);
            }
            std::fs::rename(&tmp_path, &self.path)?;
            Ok(true)
        })();
        match write_res {
            Ok(false) => return Ok(false),
            Ok(true) => {}
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                let msg = format!("save {}: {e}", self.path.display());
                self.set_error(Some(msg.clone()));
                bail!("{msg}");
            }
        }
        self.saved_at_unix.store(now, Ordering::Release);
        self.last_saved_seq.store(cur_seq, Ordering::Release);
        self.set_error(None);
        Ok(true)
    }

    fn snapshot_json(&self) -> (serde_json::Value, Option<String>) {
        let saved_at = self.saved_at_unix.load(Ordering::Acquire);
        let mut obj = serde_json::Map::new();
        obj.insert(
            "path".to_string(),
            serde_json::Value::String(self.path.display().to_string()),
        );
        obj.insert(
            "loaded_tcp".to_string(),
            serde_json::Value::from(self.loaded_tcp.load(Ordering::Acquire)),
        );
        obj.insert(
            "loaded_quic".to_string(),
            serde_json::Value::from(self.loaded_quic.load(Ordering::Acquire)),
        );
        if saved_at > 0 {
            obj.insert(
                "saved_at".to_string(),
                serde_json::Value::String(format_unix_iso8601(saved_at)),
            );
        }
        let err = self
            .last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        (serde_json::Value::Object(obj), err)
    }
}

struct ForeignIfaceSlot {
    dev: String,
    up: AtomicBool,
    ok: AtomicU64,
    fail: AtomicU64,
    consec_fail: AtomicU64,
    cooldown_until_ms: AtomicU64,
}

/// Ordered multi-interface fallback pool (`foreign_interface` 1..=4 comma-separated devices)
/// with per-interface health, exponential cooldown, and live `(ok, fail, up, cooldown_ms)` stats.
struct ForeignIfacePool {
    slots: Vec<ForeignIfaceSlot>,
    active_idx: std::sync::Mutex<Option<usize>>,
    started_at: Instant,
    mark: Option<u32>,
    send_timeout: Duration,
}

impl ForeignIfacePool {
    fn new(devs: &[String], mark: Option<u32>, send_timeout: Duration) -> Self {
        let slots = devs
            .iter()
            .map(|dev| ForeignIfaceSlot {
                dev: dev.clone(),
                up: AtomicBool::new(true),
                ok: AtomicU64::new(0),
                fail: AtomicU64::new(0),
                consec_fail: AtomicU64::new(0),
                cooldown_until_ms: AtomicU64::new(0),
            })
            .collect();
        let active_idx = if devs.is_empty() { None } else { Some(0) };
        Self {
            slots,
            active_idx: std::sync::Mutex::new(active_idx),
            started_at: Instant::now(),
            mark,
            send_timeout: send_timeout.max(Duration::from_millis(50)),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    fn ordered_indices(&self) -> Vec<usize> {
        let now = self.now_ms();
        let mut ready = Vec::with_capacity(self.slots.len());
        let mut cooled: Vec<(u64, usize)> = Vec::new();
        let mut down: Vec<(u64, usize)> = Vec::new();
        for (i, s) in self.slots.iter().enumerate() {
            let until = s.cooldown_until_ms.load(Ordering::Acquire);
            let is_up = s.up.load(Ordering::Acquire);
            if is_up && now >= until {
                ready.push(i);
            } else if is_up {
                cooled.push((until, i));
            } else {
                down.push((until, i));
            }
        }
        cooled.sort_by_key(|&(until, idx)| (until, idx));
        down.sort_by_key(|&(until, idx)| (until, idx));
        ready.extend(cooled.into_iter().map(|(_, i)| i));
        ready.extend(down.into_iter().map(|(_, i)| i));
        ready
    }

    fn dev_at(&self, idx: usize) -> Option<&str> {
        self.slots.get(idx).map(|s| s.dev.as_str())
    }

    fn has_ready_slot(&self) -> bool {
        let now = self.now_ms();
        self.slots.iter().any(|s| {
            s.up.load(Ordering::Acquire) && now >= s.cooldown_until_ms.load(Ordering::Acquire)
        })
    }

    fn record_ok(&self, idx: usize) {
        if let Some(s) = self.slots.get(idx) {
            s.up.store(true, Ordering::Release);
            s.consec_fail.store(0, Ordering::Release);
            s.cooldown_until_ms.store(0, Ordering::Release);
            s.ok.fetch_add(1, Ordering::Relaxed);
            *self.active_idx.lock().unwrap_or_else(|e| e.into_inner()) = Some(idx);
        }
    }

    fn record_fail(&self, idx: usize, hard_down: bool) {
        if let Some(s) = self.slots.get(idx) {
            s.fail.fetch_add(1, Ordering::Relaxed);
            let consec = s
                .consec_fail
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1);
            let shift = consec.saturating_sub(1).min(4) as u32;
            let cd_ms = (5_000u64 << shift).min(60_000);
            s.cooldown_until_ms
                .store(self.now_ms().saturating_add(cd_ms), Ordering::Release);
            if hard_down {
                s.up.store(false, Ordering::Release);
            }
        }
    }

    fn is_hard_down_io_error(err: &io::Error) -> bool {
        #[cfg(unix)]
        {
            if let Some(code) = err.raw_os_error() {
                return matches!(
                    code,
                    libc::ENODEV
                        | libc::ENETDOWN
                        | libc::ENETUNREACH
                        | libc::EADDRNOTAVAIL
                        | libc::ENXIO
                );
            }
        }
        let _ = err;
        false
    }

    fn is_hard_down_desync_error(err: &awgm_desync::DesyncError) -> bool {
        match err {
            awgm_desync::DesyncError::Io(e) => Self::is_hard_down_io_error(e),
            awgm_desync::DesyncError::SocketOption { source, .. } => {
                Self::is_hard_down_io_error(source)
            }
            _ => false,
        }
    }

    fn reset_health(&self) {
        for s in &self.slots {
            s.up.store(true, Ordering::Release);
            s.consec_fail.store(0, Ordering::Release);
            s.cooldown_until_ms.store(0, Ordering::Release);
        }
    }

    fn snapshot_devs(&self) -> (String, Vec<serde_json::Value>) {
        let now = self.now_ms();
        let active_dev = self
            .active_idx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .and_then(|i| self.slots.get(i))
            .filter(|s| s.up.load(Ordering::Acquire))
            .map(|s| s.dev.clone())
            .or_else(|| {
                self.slots
                    .iter()
                    .find(|s| s.up.load(Ordering::Acquire))
                    .map(|s| s.dev.clone())
            })
            .unwrap_or_default();
        let devs = self
            .slots
            .iter()
            .map(|s| {
                let until = s.cooldown_until_ms.load(Ordering::Acquire);
                let cooldown_ms = until.saturating_sub(now);
                serde_json::json!({
                    "dev": s.dev,
                    "up": s.up.load(Ordering::Acquire),
                    "cooldown_ms": cooldown_ms,
                    "ok": s.ok.load(Ordering::Relaxed),
                    "fail": s.fail.load(Ordering::Relaxed),
                })
            })
            .collect();
        (active_dev, devs)
    }
}

#[cfg(unix)]
fn is_replayable_tcp_payload(buf: &[u8]) -> bool {
    buf.is_empty()
        || is_replayable_client_hello(buf, buf.len())
        || is_replayable_http_request(buf, buf.len())
}

#[cfg(unix)]
impl ForeignIfacePool {
    /// Connects through ordered foreign interfaces under a shared overall `timeout`,
    /// dividing remaining connect budget fairly across remaining candidates so a single
    /// blackholed device cannot starve healthy secondary interfaces.
    /// Returns `Err((err, true))` when a non-replayable `initial_payload` write failed
    /// after TCP connect succeeded (callers MUST NOT replay on another channel).
    async fn connect_fallback_tracked(
        &self,
        dst: SocketAddr,
        initial_payload: &[u8],
        timeout: Duration,
    ) -> std::result::Result<FallbackStream, (awgm_desync::DesyncError, bool)> {
        let order = self.ordered_indices();
        let deadline = Instant::now() + timeout;
        let replayable = is_replayable_tcp_payload(initial_payload);
        let mut last_err: Option<awgm_desync::DesyncError> = None;
        for (pos, idx) in order.iter().copied().enumerate() {
            let Some(dev) = self.dev_at(idx) else {
                continue;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let rem_slots = (order.len() - pos) as u32;
            let attempt_budget = (remaining / rem_slots)
                .max(Duration::from_millis(50))
                .min(remaining);
            let mut stream =
                match connect_tcp_with_options(dst, self.mark, Some(dev), attempt_budget).await {
                    Ok(s) => s,
                    Err(e) => {
                        self.record_fail(idx, Self::is_hard_down_desync_error(&e));
                        last_err = Some(e);
                        continue;
                    }
                };
            if !initial_payload.is_empty() {
                let write_budget = self
                    .send_timeout
                    .min(deadline.saturating_duration_since(Instant::now()))
                    .max(Duration::from_millis(50));
                match tokio::time::timeout(write_budget, stream.write_all(initial_payload)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        self.record_fail(idx, Self::is_hard_down_io_error(&e));
                        let de = awgm_desync::DesyncError::Io(e);
                        if !replayable {
                            return Err((de, true));
                        }
                        last_err = Some(de);
                        continue;
                    }
                    Err(_) => {
                        self.record_fail(idx, false);
                        let de = awgm_desync::DesyncError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "fallback initial payload write timed out",
                        ));
                        if !replayable {
                            return Err((de, true));
                        }
                        last_err = Some(de);
                        continue;
                    }
                }
            }
            self.record_ok(idx);
            return Ok(FallbackStream {
                stream,
                initial_server_bytes: Vec::new(),
            });
        }
        Err((
            last_err.unwrap_or_else(|| {
                awgm_desync::DesyncError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "all foreign interfaces failed or timed out",
                ))
            }),
            false,
        ))
    }
}

#[cfg(unix)]
impl FallbackTcpConnector for ForeignIfacePool {
    fn connect_fallback<'a>(
        &'a self,
        dst: SocketAddr,
        _target: &'a TargetHint,
        initial_payload: &'a [u8],
        timeout: Duration,
    ) -> FallbackConnectFuture<'a> {
        Box::pin(async move {
            self.connect_fallback_tracked(dst, initial_payload, timeout)
                .await
                .map_err(|(e, _)| e)
        })
    }
}

fn format_route_token(network_id: &str, generation: u64) -> String {
    // Normalize and cap `network_id` to 24 chars BEFORE prepending `g{generation}-` so the
    // normalized token stays <= 40 chars and `strip_route_generation` remains invariant across
    // any generation count (g0..g99999999999999).
    let clean_net: String = network_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(24)
        .collect();
    let net = if clean_net.is_empty() {
        "default"
    } else {
        clean_net.as_str()
    };
    format!("g{generation}-{net}")
}

/// Normalized & validated options for a `type: "desync"` outbound (shared across
/// `DesyncOutbound`, `awgm-core check`, `awgm-core desync check`, and `awgm-core desync probe`).
#[derive(Debug, Clone)]
pub struct ResolvedDesyncOptions {
    pub preset_name: String,
    pub adaptive: bool,
    pub tcp_config: TcpDesyncConfig,
    pub quic_config: QuicDesyncConfig,
    pub quic_enabled: bool,
    pub quic_adaptive: bool,
    pub tcp_requires_raw: bool,
    pub cache_cfg: AdaptiveCacheConfig,
    pub dialer_cfg: DesyncDialerConfig,
    pub learner_cfg: LearnerConfig,
    pub network_id: String,
    pub cache_file: Option<String>,
    pub bind_interface: Option<String>,
    pub foreign_interface: Option<String>,
    pub foreign_interfaces: Vec<String>,
    pub desync_fallback: Option<String>,
}

impl ResolvedDesyncOptions {
    /// Emits a normalized JSON object matching `awg-manager`'s `desync check` contract.
    pub fn normalized_json(&self) -> serde_json::Value {
        let mode_str = tcp_mode_name(self.tcp_config.mode);
        let split_pos = format_split_markers(&self.tcp_config.split_markers);
        let tlsrec_pos = format_split_markers(&self.tcp_config.tlsrec_markers);
        let mut obj = serde_json::Map::new();
        obj.insert(
            "preset".to_string(),
            serde_json::Value::String(self.preset_name.clone()),
        );
        obj.insert(
            "mode".to_string(),
            serde_json::Value::String(mode_str.to_string()),
        );
        if !split_pos.is_empty() {
            obj.insert(
                "split_pos".to_string(),
                serde_json::Value::String(split_pos),
            );
        }
        if self.tcp_config.tlsrec_first {
            obj.insert("tlsrec_first".to_string(), serde_json::Value::Bool(true));
        }
        if !tlsrec_pos.is_empty() {
            obj.insert(
                "tlsrec_pos".to_string(),
                serde_json::Value::String(tlsrec_pos),
            );
        }
        if let Some(ttl) = self.tcp_config.fake_ttl {
            obj.insert("ttl".to_string(), serde_json::Value::from(ttl));
        }
        if self.tcp_config.autottl {
            obj.insert("autottl".to_string(), serde_json::Value::Bool(true));
        }
        if self.tcp_config.repeats > 0 {
            obj.insert(
                "repeats".to_string(),
                serde_json::Value::from(self.tcp_config.repeats),
            );
        }
        if !self.tcp_config.fake_sni.is_empty() {
            obj.insert(
                "fake_sni".to_string(),
                serde_json::Value::String(self.tcp_config.fake_sni.clone()),
            );
        }
        obj.insert(
            "requires_raw".to_string(),
            serde_json::Value::Bool(self.tcp_requires_raw),
        );
        if self.adaptive {
            obj.insert("auto_tune".to_string(), serde_json::Value::Bool(true));
        }
        if self.quic_enabled {
            obj.insert("quic_desync".to_string(), serde_json::Value::Bool(true));
        }
        if let Some(ref iface) = self.bind_interface {
            obj.insert(
                "bind_interface".to_string(),
                serde_json::Value::String(iface.clone()),
            );
        }
        if let Some(ref fi) = self.foreign_interface {
            obj.insert(
                "foreign_interface".to_string(),
                serde_json::Value::String(fi.clone()),
            );
        }
        if let Some(ref fb) = self.desync_fallback {
            obj.insert(
                "desync_fallback".to_string(),
                serde_json::Value::String(fb.clone()),
            );
        }
        serde_json::Value::Object(obj)
    }
}

fn tcp_mode_name(mode: TcpDesyncMode) -> &'static str {
    match mode {
        TcpDesyncMode::None => "none",
        TcpDesyncMode::Split => "split",
        TcpDesyncMode::MultiSplit => "multi_split",
        TcpDesyncMode::TlsRec => "tlsrec",
        TcpDesyncMode::Disorder => "disorder",
        TcpDesyncMode::MultiDisorder => "multi_disorder",
        TcpDesyncMode::Fake => "fake",
        TcpDesyncMode::FakeSplit => "fake_split",
        TcpDesyncMode::FakeDisorder => "fake_disorder",
        TcpDesyncMode::Oob => "oob",
        TcpDesyncMode::DisOob => "disoob",
        TcpDesyncMode::HostFakeSplit => "hostfakesplit",
    }
}

fn parse_tcp_mode(raw: &str) -> Result<TcpDesyncMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" | "passthrough" => Ok(TcpDesyncMode::None),
        "split" => Ok(TcpDesyncMode::Split),
        "multi_split" | "multisplit" => Ok(TcpDesyncMode::MultiSplit),
        "tlsrec" => Ok(TcpDesyncMode::TlsRec),
        "disorder" => Ok(TcpDesyncMode::Disorder),
        "multi_disorder" | "multidisorder" => Ok(TcpDesyncMode::MultiDisorder),
        "fake" => Ok(TcpDesyncMode::Fake),
        "fake_split" | "fakedsplit" => Ok(TcpDesyncMode::FakeSplit),
        "fake_disorder" | "fakeddisorder" => Ok(TcpDesyncMode::FakeDisorder),
        "oob" => Ok(TcpDesyncMode::Oob),
        "disoob" => Ok(TcpDesyncMode::DisOob),
        "hostfakesplit" => Ok(TcpDesyncMode::HostFakeSplit),
        other => bail!("unsupported desync mode '{other}'"),
    }
}

fn parse_segment_order(raw: &str) -> Result<SegmentOrder> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "forward" | "normal" => Ok(SegmentOrder::Forward),
        "reverse" => Ok(SegmentOrder::Reverse),
        "host_last" | "hostlast" => Ok(SegmentOrder::HostLast),
        other => bail!("unsupported segment_order '{other}'"),
    }
}

fn parse_quic_order(raw: &str) -> Result<QuicFrameOrder> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "forward" | "normal" => Ok(QuicFrameOrder::Forward),
        "reverse" => Ok(QuicFrameOrder::Reverse),
        "host_last" | "hostlast" => Ok(QuicFrameOrder::HostLast),
        other => bail!("unsupported quic_order '{other}'"),
    }
}

fn parse_fake_placement(raw: &str) -> Result<FakePlacement> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "before" => Ok(FakePlacement::Before),
        "between" => Ok(FakePlacement::Between),
        "before_between" | "beforebetween" => Ok(FakePlacement::BeforeBetween),
        "per_segment" | "persegment" => Ok(FakePlacement::PerSegment),
        other => bail!("unsupported fake_placement '{other}'"),
    }
}

fn format_split_markers(markers: &[awgm_desync::SplitMarker]) -> String {
    use awgm_desync::MarkerAnchor;
    markers
        .iter()
        .map(|m| {
            let base = match m.anchor {
                MarkerAnchor::Offset => return m.delta.to_string(),
                MarkerAnchor::Sni => "sni",
                MarkerAnchor::Host => "host",
                MarkerAnchor::MidHost => "midhost",
                MarkerAnchor::MidSld => "midsld",
                MarkerAnchor::SniExt => "sniext",
                MarkerAnchor::EndHost => "endhost",
                MarkerAnchor::ExtLen => "extlen",
            };
            if m.delta == 0 {
                base.to_string()
            } else if m.delta > 0 {
                format!("{base}+{}", m.delta)
            } else {
                format!("{base}{}", m.delta)
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Parses a Go/sing-box duration string (`"10s"`, `"1.5s"`, `"500ms"`, `"250us"`, `"24h"`, `"1m30s"`, `"5"`).
pub fn parse_go_duration_strict(raw: &str, field: &str) -> Result<Duration> {
    let mut s = raw.trim();
    if s.is_empty() {
        bail!("{field}: empty duration");
    }
    if s.starts_with('-') {
        bail!("{field}: negative duration '{raw}' is not allowed");
    }
    if let Some(stripped) = s.strip_prefix('+') {
        s = stripped;
        if s.is_empty() {
            bail!("{field}: invalid duration '{raw}'");
        }
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = s
            .parse()
            .map_err(|_| anyhow!("{field}: duration overflow in '{raw}'"))?;
        return Ok(Duration::from_secs(secs));
    }

    let mut total_ns: u128 = 0;
    let mut rest = s;
    while !rest.is_empty() {
        let mut idx = 0usize;
        let bytes = rest.as_bytes();
        let mut int_val: u128 = 0;
        let mut saw_int = false;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            saw_int = true;
            int_val = int_val
                .checked_mul(10)
                .and_then(|v| v.checked_add((bytes[idx] - b'0') as u128))
                .ok_or_else(|| anyhow!("{field}: duration overflow in '{raw}'"))?;
            idx += 1;
        }
        let mut frac_val: u128 = 0;
        let mut frac_scale: u128 = 1;
        let mut saw_frac = false;
        if idx < bytes.len() && bytes[idx] == b'.' {
            idx += 1;
            let mut frac_digits = 0u32;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                saw_frac = true;
                if frac_digits < 9 {
                    frac_val = frac_val * 10 + (bytes[idx] - b'0') as u128;
                    frac_scale *= 10;
                    frac_digits += 1;
                }
                idx += 1;
            }
            if idx < bytes.len() && bytes[idx] == b'.' {
                bail!("{field}: invalid duration '{raw}'");
            }
        }
        if !saw_int && !saw_frac {
            bail!("{field}: invalid duration '{raw}'");
        }
        rest = &rest[idx..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];
        let unit_ns: u128 = match unit {
            "ns" => 1,
            "us" | "\u{00b5}s" | "\u{03bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            "d" => 86_400_000_000_000,
            other => bail!("{field}: unsupported duration unit '{other}' in '{raw}'"),
        };
        let int_ns = int_val
            .checked_mul(unit_ns)
            .ok_or_else(|| anyhow!("{field}: duration overflow in '{raw}'"))?;
        let frac_ns = if frac_scale > 1 {
            frac_val
                .checked_mul(unit_ns)
                .map(|v| v / frac_scale)
                .ok_or_else(|| anyhow!("{field}: duration overflow in '{raw}'"))?
        } else {
            0
        };
        total_ns = total_ns
            .checked_add(int_ns)
            .and_then(|v| v.checked_add(frac_ns))
            .ok_or_else(|| anyhow!("{field}: duration overflow in '{raw}'"))?;
    }
    let secs = u64::try_from(total_ns / 1_000_000_000)
        .map_err(|_| anyhow!("{field}: duration overflow in '{raw}'"))?;
    let subsec_ns = (total_ns % 1_000_000_000) as u32;
    Ok(Duration::new(secs, subsec_ns))
}

fn validate_sni_hostname(raw: &str, field: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 253 {
        bail!("{field}: hostname must be 1..=253 bytes");
    }
    if s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("{field}: hostname contains control or whitespace characters");
    }
    Ok(s.to_string())
}

fn validate_iface_name(raw: Option<&str>, field: &str) -> Result<Option<String>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.len() > 15
        || s.bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b',')
    {
        bail!("{field}: invalid interface name '{s}'");
    }
    Ok(Some(s.to_string()))
}

fn parse_foreign_interfaces(raw: Option<&str>, field: &str) -> Result<Vec<String>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out: Vec<String> = Vec::new();
    for part in s.split(',') {
        let dev = part.trim();
        if dev.is_empty() {
            bail!("{field}: empty interface name in list '{s}'");
        }
        if dev.len() > 15 || dev.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'/') {
            bail!("{field}: invalid interface name '{dev}'");
        }
        if !out.iter().any(|existing| existing == dev) {
            if out.len() >= MAX_FOREIGN_INTERFACES {
                bail!("{field}: at most {MAX_FOREIGN_INTERFACES} interfaces are allowed");
            }
            out.push(dev.to_string());
        }
    }
    Ok(out)
}

/// Validates and resolves `OutboundConfig` flat desync fields into concrete `awgm-desync`
/// TCP/QUIC/adaptive/learner settings.
pub fn resolve_desync_options(ob: &OutboundConfig) -> Result<ResolvedDesyncOptions> {
    if !ob.outbound_type.is_empty() && ob.outbound_type != "desync" {
        bail!("outbound type must be 'desync', got '{}'", ob.outbound_type);
    }

    if let Some(ttl) = ob.ttl
        && !(1..=255).contains(&ttl)
    {
        bail!("ttl and udp_ttl must be 1..255 (got ttl={ttl})");
    }
    if let Some(udp_ttl) = ob.udp_ttl
        && !(1..=255).contains(&udp_ttl)
    {
        bail!("ttl and udp_ttl must be 1..255 (got udp_ttl={udp_ttl})");
    }
    if let Some(r) = ob.repeats
        && r > 16
    {
        bail!("repeats must be 0..=16 (got {r})");
    }
    if let Some(r) = ob.udp_repeats
        && r > 16
    {
        bail!("udp_repeats must be 0..=16 (got {r})");
    }
    if let Some(r) = ob.quic_repeats
        && r > 16
    {
        bail!("quic_repeats must be 0..=16 (got {r})");
    }

    let raw_preset = ob.preset.as_deref().map(str::trim).unwrap_or("");
    let lower_preset = raw_preset.to_ascii_lowercase();
    let has_explicit_mode = ob
        .mode
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_strategy = ob
        .strategy
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());

    let adaptive_has_tuning = ob.adaptive.as_ref().is_some_and(|a| {
        a.max_attempts.is_some()
            || a.max_concurrent.is_some()
            || a.max_entries.is_some()
            || a.ttl.is_some()
            || a.timeout.is_some()
            || a.network_id.is_some()
            || a.fallback_while_learning.is_some()
            || a.fallback_target.is_some()
    });
    let mut adaptive = lower_preset == "auto"
        || ob.auto_tune == Some(true)
        || (raw_preset.is_empty() && adaptive_has_tuning && !has_explicit_mode && !has_strategy);

    let mut tcp_cfg = TcpDesyncConfig::default();
    let mut quic_cfg = QuicDesyncConfig::default();
    let mut quic_enabled = ob.quic_desync.unwrap_or(false);
    let mut quic_adaptive = lower_preset == "auto";
    let preset_name: String;

    if raw_preset.is_empty() {
        if has_explicit_mode || has_strategy {
            preset_name = "custom".to_string();
        } else if adaptive {
            preset_name = "auto".to_string();
        } else {
            preset_name = "split".to_string();
        }
    } else if lower_preset == "auto" {
        adaptive = true;
        preset_name = "auto".to_string();
    } else if lower_preset == "custom" {
        preset_name = "custom".to_string();
    } else {
        let p = preset_by_name(raw_preset)
            .map_err(|e| anyhow!("invalid preset '{raw_preset}': {e}"))?;
        preset_name = p.id.clone();
        if let Some(tcp) = p.tcp {
            tcp_cfg = tcp;
        }
        if let Some(quic) = p.quic {
            quic_cfg = quic;
            quic_enabled = true;
            quic_adaptive = false;
        }
    }

    if let Some(spec) = ob
        .strategy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tcp_cfg = apply_tcp_strategy_spec(tcp_cfg, spec)
            .map_err(|e| anyhow!("invalid strategy '{spec}': {e}"))?;
    }

    if let Some(m) = ob.mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        tcp_cfg.mode = parse_tcp_mode(m)?;
    }
    if let Some(pos) = ob
        .split_pos
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tcp_cfg.split_markers =
            parse_split_markers(pos).map_err(|e| anyhow!("invalid split_pos '{pos}': {e}"))?;
    }
    if let Some(pos) = ob
        .tlsrec_pos
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tcp_cfg.tlsrec_markers =
            parse_split_markers(pos).map_err(|e| anyhow!("invalid tlsrec_pos '{pos}': {e}"))?;
    }
    if let Some(tf) = ob.tlsrec_first {
        tcp_cfg.tlsrec_first = tf;
    }
    if let Some(ord) = ob
        .segment_order
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tcp_cfg.segment_order = parse_segment_order(ord)?;
    }
    if let Some(ttl) = ob.ttl {
        tcp_cfg.fake_ttl = Some(ttl as u8);
    }
    if let Some(autottl) = ob.autottl {
        tcp_cfg.autottl = autottl;
    }
    if let Some(r) = ob.repeats {
        tcp_cfg.repeats = r as u8;
    }
    if let Some(f) = ob
        .fooling
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tcp_cfg.fooling =
            TcpFooling::parse(f).map_err(|e| anyhow!("invalid fooling '{f}': {e}"))?;
    }
    let mut explicit_fake_sni: Option<String> = None;
    if let Some(sni) = ob
        .fake_sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let validated = validate_sni_hostname(sni, "fake_sni")?;
        tcp_cfg.fake_sni = validated.clone();
        explicit_fake_sni = Some(validated);
    } else if !ob.fake_sni_pool.is_empty() {
        let mut validated_first = None;
        for entry in &ob.fake_sni_pool {
            let v = validate_sni_hostname(entry, "fake_sni_pool")?;
            if validated_first.is_none() {
                validated_first = Some(v);
            }
        }
        if let Some(first) = validated_first {
            tcp_cfg.fake_sni = first.clone();
            explicit_fake_sni = Some(first);
        }
    }
    if let Some(fh) = ob
        .fake_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = validate_sni_hostname(fh, "fake_host")?;
    }
    if let Some(fp) = ob
        .fake_placement
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tcp_cfg.fake_placement = parse_fake_placement(fp)?;
    }
    if let Some(fd) = ob
        .fake_delay
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let dur = parse_go_duration_strict(fd, "fake_delay")?;
        if dur > Duration::from_millis(500) {
            bail!("fake_delay must be <= 500ms (got {fd})");
        }
        tcp_cfg.fake_delay_ms = dur.as_millis() as u16;
    }
    if let Some(sz) = ob.fake_tls_size {
        if sz > 4096 {
            bail!("fake_tls_size must be <= 4096 (got {sz})");
        }
        tcp_cfg.fake_tls_pad = sz as usize;
    }

    // UDP / QUIC configuration
    let udp_mode_is_auto = ob
        .udp_mode
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| s.eq_ignore_ascii_case("auto"));
    let udp_mode_is_off = ob
        .udp_mode
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("off"));
    if let Some(um) = ob
        .udp_mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match um.to_ascii_lowercase().as_str() {
            "none" | "off" => {
                quic_enabled = false;
                quic_adaptive = false;
                quic_cfg = QuicDesyncConfig::default();
            }
            "auto" => {
                quic_enabled = true;
                quic_adaptive = true;
            }
            "fake" => {
                quic_enabled = true;
                quic_adaptive = false;
                quic_cfg.fake_kind = QuicFakeKind::Generic;
                if quic_cfg.repeats == 0 {
                    quic_cfg.repeats = 2;
                }
            }
            "sni_decoy" | "sni-decoy" | "decoy" => {
                quic_enabled = true;
                quic_adaptive = false;
                quic_cfg.fake_kind = QuicFakeKind::SniDecoy;
                if quic_cfg.repeats == 0 {
                    quic_cfg.repeats = 2;
                }
                if quic_cfg.fake_ttl.is_none() {
                    quic_cfg.fake_ttl = Some(ob.udp_ttl.unwrap_or(4) as u8);
                }
            }
            other if other.starts_with("quic-") => {
                let p =
                    preset_by_name(other).map_err(|e| anyhow!("invalid udp_mode '{um}': {e}"))?;
                quic_enabled = true;
                quic_adaptive = false;
                if let Some(q) = p.quic {
                    quic_cfg = q;
                }
            }
            other => bail!("unsupported udp_mode '{other}'"),
        }
    }
    if let Some(ttl) = ob.udp_ttl {
        quic_cfg.fake_ttl = Some(ttl as u8);
        if quic_adaptive && !udp_mode_is_auto {
            quic_adaptive = false;
            quic_enabled = true;
            if quic_cfg.fake_kind == QuicFakeKind::None
                && quic_cfg.repeats == 0
                && quic_cfg.split_markers.is_empty()
                && quic_cfg.order == QuicFrameOrder::Forward
            {
                quic_cfg.fake_kind = QuicFakeKind::Generic;
                quic_cfg.repeats = 2;
            }
        }
    }
    if let Some(r) = ob.quic_repeats.or(ob.udp_repeats) {
        quic_cfg.repeats = r as u8;
        if r > 0 {
            if quic_cfg.fake_kind == QuicFakeKind::None {
                quic_cfg.fake_kind = QuicFakeKind::Generic;
            }
            quic_enabled = true;
            if !udp_mode_is_auto {
                quic_adaptive = false;
            }
        }
    }
    if let Some(qpos) = ob
        .quic_split_pos
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        quic_cfg.split_markers = parse_split_markers(qpos)
            .map_err(|e| anyhow!("invalid quic_split_pos '{qpos}': {e}"))?;
        quic_enabled = true;
        if !udp_mode_is_auto {
            quic_adaptive = false;
        }
    }
    if let Some(qord) = ob
        .quic_order
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        quic_cfg.order = parse_quic_order(qord)?;
        if quic_cfg.order != QuicFrameOrder::Forward {
            quic_enabled = true;
            if !udp_mode_is_auto {
                quic_adaptive = false;
            }
        }
    }

    if ob.quic_desync == Some(false) || udp_mode_is_off {
        quic_enabled = false;
        quic_adaptive = false;
        quic_cfg = QuicDesyncConfig::default();
    } else if quic_adaptive {
        quic_enabled = true;
    } else if ob.quic_desync == Some(true)
        && quic_cfg.fake_kind == QuicFakeKind::None
        && quic_cfg.repeats == 0
        && quic_cfg.split_markers.is_empty()
        && quic_cfg.pad_extra_bytes == 0
        && quic_cfg.order == QuicFrameOrder::Forward
    {
        if adaptive {
            quic_adaptive = true;
        } else {
            quic_cfg.fake_kind = QuicFakeKind::Generic;
            quic_cfg.repeats = 2;
        }
        quic_enabled = true;
    }

    if quic_enabled && let Some(ref sni) = explicit_fake_sni {
        quic_cfg.decoy_sni = sni.clone();
    }

    tcp_cfg
        .validate()
        .map_err(|e| anyhow!("invalid TCP desync config: {e}"))?;
    quic_cfg
        .validate()
        .map_err(|e| anyhow!("invalid QUIC desync config: {e}"))?;

    let bind_interface = validate_iface_name(ob.bind_interface.as_deref(), "bind_interface")?;
    let foreign_interfaces =
        parse_foreign_interfaces(ob.foreign_interface.as_deref(), "foreign_interface")?;
    let foreign_interface = (!foreign_interfaces.is_empty()).then(|| foreign_interfaces.join(","));
    let desync_fallback = ob
        .desync_fallback
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut cache_cfg = AdaptiveCacheConfig {
        require_non_raw: true,
        ..AdaptiveCacheConfig::default()
    };
    let mut dialer_cfg = DesyncDialerConfig {
        bind_dev: bind_interface.clone(),
        ..DesyncDialerConfig::default()
    };
    let mut learner_cfg = LearnerConfig::default();
    let mut network_id = "default".to_string();
    let mut cache_file: Option<String> = None;

    if let Some(ad) = &ob.adaptive {
        apply_adaptive_config(
            ad,
            &mut cache_cfg,
            &mut dialer_cfg,
            &mut learner_cfg,
            &mut network_id,
            &mut cache_file,
        )?;
    }

    if learner_cfg.fallback_target.is_none() {
        learner_cfg.fallback_target = desync_fallback
            .clone()
            .or_else(|| foreign_interface.clone());
    }

    dialer_cfg
        .validate()
        .map_err(|e| anyhow!("invalid desync dialer config: {e}"))?;
    learner_cfg
        .validate()
        .map_err(|e| anyhow!("invalid desync learner config: {e}"))?;

    let probe_profile = DesyncProfile::tcp(&preset_name, "", tcp_cfg.clone());
    let tcp_requires_raw = probe_profile.requires_raw();

    Ok(ResolvedDesyncOptions {
        preset_name,
        adaptive,
        tcp_config: tcp_cfg,
        quic_config: quic_cfg,
        quic_enabled,
        quic_adaptive,
        tcp_requires_raw,
        cache_cfg,
        dialer_cfg,
        learner_cfg,
        network_id,
        cache_file,
        bind_interface,
        foreign_interface,
        foreign_interfaces,
        desync_fallback,
    })
}

fn apply_adaptive_config(
    ad: &DesyncAdaptiveConfig,
    cache_cfg: &mut AdaptiveCacheConfig,
    dialer_cfg: &mut DesyncDialerConfig,
    learner_cfg: &mut LearnerConfig,
    network_id: &mut String,
    cache_file: &mut Option<String>,
) -> Result<()> {
    if let Some(mb) = ad.max_buffer {
        if mb == 0 || mb > 65536 {
            bail!("adaptive.max_buffer must be 1..=65536 (got {mb})");
        }
        dialer_cfg.max_replay_buf = mb.max(256);
    }
    if let Some(ma) = ad.max_attempts {
        if !(1..=64).contains(&ma) {
            bail!("adaptive.max_attempts must be 1..=64 (got {ma})");
        }
        cache_cfg.max_attempts = ma;
        dialer_cfg.max_redials = ma.min(16);
        learner_cfg.max_candidates_per_job = ma;
    }
    if let Some(mc) = ad.max_concurrent {
        if !(1..=64).contains(&mc) {
            bail!("adaptive.max_concurrent must be 1..=64 (got {mc})");
        }
        cache_cfg.max_concurrent_probes = mc;
        learner_cfg.workers = mc.clamp(1, 8);
    }
    if let Some(me) = ad.max_entries {
        if !(1..=MAX_ADAPTIVE_ENTRIES).contains(&me) {
            bail!("adaptive.max_entries must be 1..={MAX_ADAPTIVE_ENTRIES} (got {me})");
        }
        cache_cfg.max_entries = me;
    }
    if let Some(ttl_str) = ad.ttl.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let d = parse_go_duration_strict(ttl_str, "adaptive.ttl")?;
        if d.is_zero() {
            bail!("adaptive.ttl must be > 0");
        }
        cache_cfg.entry_ttl = d;
    }
    if let Some(to_str) = ad
        .timeout
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let d = parse_go_duration_strict(to_str, "adaptive.timeout")?;
        if d < Duration::from_millis(50) || d > Duration::from_secs(60) {
            bail!("adaptive.timeout must be 50ms..=60s (got {to_str})");
        }
        dialer_cfg.connect_timeout = d;
        dialer_cfg.first_response_timeout = d.min(Duration::from_secs(30));
        learner_cfg.probe_timeout = d.min(Duration::from_secs(30));
    }
    if let Some(nid) = ad
        .network_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        *network_id = nid.to_string();
    }
    if let Some(fwl) = ad.fallback_while_learning {
        learner_cfg.fallback_while_learning = fwl;
    }
    if let Some(ft) = ad
        .fallback_target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        learner_cfg.fallback_target = Some(ft.to_string());
    }
    if let Some(cf) = ad.cache_file.as_deref() {
        let trimmed = cf.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("none")
            && !trimmed.eq_ignore_ascii_case("off")
        {
            validate_safe_cache_path(trimmed)?;
        }
        *cache_file = Some(trimmed.to_string());
    }
    Ok(())
}

/// Projects any raw-only TCP desync configuration onto a socket-safe equivalent (preserving
/// split markers, `tlsrec_first`, `tlsrec_markers`, `delay_ms`, `oob_byte`) so live kernel
/// TCP streams never blackhole when `CAP_NET_RAW` packet injection is unavailable.
pub fn project_socket_safe_tcp(cfg: &TcpDesyncConfig) -> TcpDesyncConfig {
    let probe = DesyncProfile::tcp("probe", "", cfg.clone());
    if !probe.requires_raw() {
        return cfg.clone();
    }
    let mut out = TcpDesyncConfig {
        mode: match cfg.mode {
            TcpDesyncMode::DisOob => TcpDesyncMode::Oob,
            TcpDesyncMode::TlsRec => TcpDesyncMode::TlsRec,
            _ if cfg.split_markers.len() > 1 => TcpDesyncMode::MultiSplit,
            _ if cfg.tlsrec_first && cfg.split_markers.is_empty() => TcpDesyncMode::TlsRec,
            _ => TcpDesyncMode::Split,
        },
        split_markers: cfg.split_markers.clone(),
        tlsrec_first: cfg.tlsrec_first,
        tlsrec_markers: cfg.tlsrec_markers.clone(),
        segment_order: SegmentOrder::Forward,
        fake_ttl: None,
        autottl: false,
        repeats: 1,
        fake_placement: FakePlacement::Before,
        fake_sni: cfg.fake_sni.clone(),
        custom_fake_payload: None,
        fake_tls_pad: 0,
        fooling: TcpFooling::default(),
        seqovl: 0,
        oob_byte: cfg.oob_byte,
        delay_ms: cfg.delay_ms,
        fake_delay_ms: 0,
    };
    if matches!(out.mode, TcpDesyncMode::Split | TcpDesyncMode::MultiSplit)
        && out.split_markers.is_empty()
    {
        out.split_markers = TcpDesyncConfig::default().split_markers;
    }
    out
}

/// Native pure-Rust DPI desync outbound (`type: "desync"`) backed by `awgm-desync`'s
/// `DesyncTcpDialer`, `DesyncUdpSession`, `AdaptiveStrategyCache`, and `BackgroundLearner`.
pub struct DesyncOutbound {
    tag: String,
    resolved: ResolvedDesyncOptions,
    dial_opts: DialOptions,
    tcp_cache: Arc<AdaptiveStrategyCache>,
    quic_cache: Arc<AdaptiveStrategyCache>,
    learner: Option<Arc<BackgroundLearner>>,
    learner_started: AtomicBool,
    persist_task_started: AtomicBool,
    persist_abort: std::sync::Mutex<Option<tokio::task::AbortHandle>>,
    stats: Arc<DesyncLiveStats>,
    foreign_pool: Option<Arc<ForeignIfacePool>>,
    persistence: Option<Arc<DesyncPersistence>>,
    #[cfg(unix)]
    dialer: Arc<DesyncTcpDialer>,
    fallback_outbound: Option<DetourTarget>,
    route_gen: std::sync::Mutex<u64>,
}

impl DesyncOutbound {
    pub fn from_config(ob: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        Self::from_config_with_fallback(ob, dial_opts, None)
    }

    pub fn from_config_with_fallback(
        ob: &OutboundConfig,
        dial_opts: DialOptions,
        fallback_outbound: Option<DetourTarget>,
    ) -> Result<Self> {
        Self::from_config_with_fallback_and_raw_cap(
            ob,
            dial_opts,
            fallback_outbound,
            awgm_desync::probe_raw_tcp_capability(),
        )
    }

    pub(crate) fn from_config_with_fallback_and_raw_cap(
        ob: &OutboundConfig,
        mut dial_opts: DialOptions,
        fallback_outbound: Option<DetourTarget>,
        raw_capable: bool,
    ) -> Result<Self> {
        let mut resolved = resolve_desync_options(ob)?;
        dial_opts.bind_interface = dial_opts
            .bind_interface
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| resolved.bind_interface.clone());
        resolved.dialer_cfg.mark = dial_opts.routing_mark;
        resolved.dialer_cfg.bind_dev = dial_opts.bind_interface.clone();
        if ob.connect_timeout.is_some() {
            resolved.dialer_cfg.connect_timeout = dial_opts
                .connect_timeout
                .clamp(Duration::from_millis(50), Duration::from_secs(60));
        }

        resolved.cache_cfg.require_non_raw = !raw_capable;
        let tcp_catalog = if resolved.adaptive {
            if raw_capable {
                ProfileCatalog::default_tcp()
            } else {
                ProfileCatalog::socket_safe_tcp()
            }
        } else {
            let eff_cfg = if resolved.tcp_requires_raw && !raw_capable {
                warn!(
                    "desync outbound '{}': preset/mode '{}' requires raw packet injection (CAP_NET_RAW + CAP_NET_ADMIN / TCP_REPAIR unavailable); projecting to socket-safe TCP split",
                    ob.tag, resolved.preset_name
                );
                project_socket_safe_tcp(&resolved.tcp_config)
            } else {
                resolved.tcp_config.clone()
            };
            ProfileCatalog::from_profiles(vec![DesyncProfile::tcp(
                &resolved.preset_name,
                format!("pinned {}", resolved.preset_name),
                eff_cfg,
            )])
            .map_err(|e| anyhow!("build TCP desync catalog: {e}"))?
        };

        let quic_catalog = if resolved.quic_adaptive {
            ProfileCatalog::default_quic()
        } else if resolved.quic_enabled {
            ProfileCatalog::from_profiles(vec![DesyncProfile::quic(
                "quic-custom",
                "configured QUIC desync",
                resolved.quic_config.clone(),
            )])
            .map_err(|e| anyhow!("build QUIC desync catalog: {e}"))?
        } else {
            ProfileCatalog::from_profiles(vec![DesyncProfile::quic(
                "quic-0",
                "passthrough",
                QuicDesyncConfig::default(),
            )])
            .map_err(|e| anyhow!("build QUIC passthrough catalog: {e}"))?
        };

        let tcp_cache = Arc::new(
            AdaptiveStrategyCache::new(tcp_catalog, resolved.cache_cfg.clone())
                .map_err(|e| anyhow!("init TCP desync cache: {e}"))?,
        );
        let quic_cache = Arc::new(
            AdaptiveStrategyCache::new(quic_catalog, resolved.cache_cfg.clone())
                .map_err(|e| anyhow!("init QUIC desync cache: {e}"))?,
        );
        let init_token = format_route_token(&resolved.network_id, 0);
        tcp_cache.set_route_token(&init_token);
        quic_cache.set_route_token(&init_token);

        let persistence = if resolved.adaptive || resolved.quic_adaptive {
            resolve_cache_file_path(
                &ob.tag,
                &resolved.network_id,
                resolved.cache_file.as_deref(),
            )
            .map(|p| {
                let ps = Arc::new(DesyncPersistence::new(p));
                ps.load_into(&tcp_cache, &quic_cache);
                ps
            })
        } else {
            None
        };

        let has_real_fallback = fallback_outbound.is_some() || resolved.foreign_interface.is_some();
        if !has_real_fallback {
            resolved.learner_cfg.fallback_target = None;
        } else if resolved.learner_cfg.fallback_target.is_none() {
            resolved.learner_cfg.fallback_target = fallback_outbound
                .as_ref()
                .map(|fb| fb.tag.clone())
                .or_else(|| resolved.foreign_interface.clone());
        }

        let learner = if resolved.adaptive || resolved.quic_adaptive {
            let quic_cache_for_learner = resolved.quic_adaptive.then(|| Arc::clone(&quic_cache));
            let l = Arc::new(
                BackgroundLearner::new(
                    Arc::clone(&tcp_cache),
                    quic_cache_for_learner,
                    resolved.learner_cfg.clone(),
                )
                .map_err(|e| anyhow!("init desync BackgroundLearner: {e}"))?,
            );
            l.set_route_token(&init_token);
            Some(l)
        } else {
            None
        };
        let tcp_learner = if resolved.adaptive {
            learner.clone()
        } else {
            None
        };

        let stats = Arc::new(DesyncLiveStats::default());
        let foreign_pool = (!resolved.foreign_interfaces.is_empty()).then(|| {
            Arc::new(ForeignIfacePool::new(
                &resolved.foreign_interfaces,
                dial_opts.routing_mark,
                resolved.dialer_cfg.send_timeout,
            ))
        });

        #[cfg(unix)]
        let dialer = {
            let direct = Arc::new(TokioDirectTcpConnector {
                mark: dial_opts.routing_mark,
                bind_dev: dial_opts.bind_interface.clone(),
            });
            let iface_fb: Option<Arc<dyn FallbackTcpConnector>> = foreign_pool
                .as_ref()
                .map(|pool| Arc::clone(pool) as Arc<dyn FallbackTcpConnector>);
            // When `desync_fallback` is also configured, `dial_desync_tcp` owns fallback ordering
            // (`desync_fallback` first, `foreign_interface` second) matching UDP & `fallback_target`.
            let dialer_iface_fb = if fallback_outbound.is_none() {
                iface_fb
            } else {
                None
            };
            Arc::new(
                DesyncTcpDialer::with_direct_connector(
                    Arc::clone(&tcp_cache),
                    tcp_learner,
                    direct,
                    dialer_iface_fb,
                    resolved.dialer_cfg.clone(),
                )
                .map_err(|e| anyhow!("init DesyncTcpDialer: {e}"))?,
            )
        };

        Ok(Self {
            tag: ob.tag.clone(),
            resolved,
            dial_opts,
            tcp_cache,
            quic_cache,
            learner,
            learner_started: AtomicBool::new(false),
            persist_task_started: AtomicBool::new(false),
            persist_abort: std::sync::Mutex::new(None),
            stats,
            foreign_pool,
            persistence,
            #[cfg(unix)]
            dialer,
            fallback_outbound,
            route_gen: std::sync::Mutex::new(0),
        })
    }

    /// Starts the `BackgroundLearner` worker pool and debounced persistence flusher once
    /// (idempotent; skipped during `awgm-core check`).
    pub fn ensure_learner_started(&self) {
        #[cfg(unix)]
        if let Some(ref learner) = self.learner
            && !self.learner_started.swap(true, Ordering::AcqRel)
        {
            let prober = Arc::new(TokioStrategyProber {
                mark: self.dial_opts.routing_mark,
                bind_dev: self.dial_opts.bind_interface.clone(),
                send_timeout: self.resolved.dialer_cfg.send_timeout,
                verify_tls_reply: self.resolved.dialer_cfg.verify_tls_reply,
            });
            learner.start(prober);
        }
        if let Some(ref persistence) = self.persistence
            && tokio::runtime::Handle::try_current().is_ok()
            && !self.persist_task_started.swap(true, Ordering::AcqRel)
        {
            let weak_ps: Weak<DesyncPersistence> = Arc::downgrade(persistence);
            let weak_tcp: Weak<AdaptiveStrategyCache> = Arc::downgrade(&self.tcp_cache);
            let weak_quic: Weak<AdaptiveStrategyCache> = Arc::downgrade(&self.quic_cache);
            let jh = tokio::spawn(async move {
                let mut tick = tokio::time::interval(PERSIST_FLUSH_INTERVAL);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let (Some(ps), Some(tcp), Some(quic)) =
                        (weak_ps.upgrade(), weak_tcp.upgrade(), weak_quic.upgrade())
                    else {
                        break;
                    };
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = ps.save_from(&tcp, &quic, false);
                    })
                    .await;
                }
            });
            *self.persist_abort.lock().unwrap_or_else(|e| e.into_inner()) = Some(jh.abort_handle());
        }
    }

    #[cfg(unix)]
    fn dial_context(&self) -> Arc<DesyncDialContext> {
        self.ensure_learner_started();
        Arc::new(DesyncDialContext {
            dial_opts: self.dial_opts.clone(),
            tcp_cache: Arc::clone(&self.tcp_cache),
            dialer: Arc::clone(&self.dialer),
            learner: if self.resolved.adaptive {
                self.learner.clone()
            } else {
                None
            },
            fallback_outbound: self.fallback_outbound.clone(),
            foreign_pool: self.foreign_pool.clone(),
            stats: Arc::clone(&self.stats),
            connect_timeout: self.resolved.dialer_cfg.connect_timeout,
            max_replay_buf: self.resolved.dialer_cfg.max_replay_buf,
            client_hello_timeout: self.resolved.dialer_cfg.client_hello_timeout,
            send_timeout: self
                .resolved
                .dialer_cfg
                .send_timeout
                .max(DEFAULT_FALLBACK_SEND_TIMEOUT),
        })
    }
}

impl Outbound for DesyncOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Desync"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn udp_multiplexes_targets(&self) -> bool {
        false
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        let target = target.clone();
        #[cfg(unix)]
        let ctx = self.dial_context();
        Box::pin(async move {
            #[cfg(unix)]
            {
                let stream = DesyncTcpStream::new(ctx, target);
                Ok(Box::new(stream) as ProxyStream)
            }
            #[cfg(not(unix))]
            {
                let _ = target;
                bail!("desync outbound requires Unix/Linux")
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        let target = target.clone();
        self.ensure_learner_started();
        let dial_opts = self.dial_opts.clone();
        let quic_cache = Arc::clone(&self.quic_cache);
        let learner = if self.resolved.quic_adaptive {
            self.learner.clone()
        } else {
            None
        };
        let fallback_outbound = self.fallback_outbound.clone();
        let foreign_pool = self.foreign_pool.clone();
        let stats = Arc::clone(&self.stats);
        let quic_reply_timeout = self.resolved.dialer_cfg.first_response_timeout;
        Box::pin(async move {
            #[cfg(unix)]
            {
                let addrs = match resolve_target_with_opts(&target, &dial_opts).await {
                    Ok(a) if !a.is_empty() => a,
                    Ok(_) | Err(_) => {
                        if let Some(ref fb) = fallback_outbound
                            && let Ok(ob) = fb.resolve()
                            && ob.supports_udp()
                        {
                            let start_epoch = learner.as_ref().map(|l| l.epoch());
                            match ob.dial_udp(&target).await {
                                Ok(ps) => {
                                    stats.foreign_udp.fetch_add(1, Ordering::Relaxed);
                                    stats.foreign_fallback.fetch_add(1, Ordering::Relaxed);
                                    if let Some(ref l) = learner
                                        && start_epoch.is_none_or(|ep| l.epoch() == ep)
                                    {
                                        l.set_fallback_up(true);
                                    }
                                    return Ok(ps);
                                }
                                Err(fb_err) => {
                                    if let Some(ref l) = learner
                                        && start_epoch.is_none_or(|ep| l.epoch() == ep)
                                    {
                                        l.mark_fallback_down();
                                    }
                                    return Err(anyhow!(
                                        "DNS resolution failed for {target}; UDP fallback '{}' failed: {fb_err}",
                                        fb.tag
                                    ));
                                }
                            }
                        }
                        return Err(anyhow!("no addresses resolved for {target}"));
                    }
                };
                let dst = normalize_sockaddr(addrs[0]);
                let hint = target_hint_from(&target, dst);
                let is_v6 = dst.is_ipv6();
                let sock = bind_udp_with_options(
                    is_v6,
                    dial_opts.routing_mark,
                    dial_opts.bind_interface.as_deref(),
                )
                .map_err(|e| anyhow!("bind desync UDP socket: {e}"))?;
                let std_sock = sock
                    .into_std()
                    .map_err(|e| anyhow!("convert desync UDP socket: {e}"))?;
                let send_std = std_sock
                    .try_clone()
                    .map_err(|e| anyhow!("clone desync UDP socket: {e}"))?;
                let primary_recv = tokio::net::UdpSocket::from_std(std_sock)
                    .map_err(|e| anyhow!("tokio desync UDP recv socket: {e}"))?;
                let primary_send = tokio::net::UdpSocket::from_std(send_std)
                    .map_err(|e| anyhow!("tokio desync UDP send socket: {e}"))?;
                let session = DesyncUdpSession::new(dst, hint, quic_cache, learner.clone());
                let inner = Arc::new(DesyncUdpInner {
                    primary_recv,
                    primary_send: AsyncMutex::new(primary_send),
                    dst,
                    target,
                    tx_order_lock: AsyncMutex::new(()),
                    session: AsyncMutex::new(session),
                    learner,
                    fallback_outbound,
                    foreign_pool,
                    stats,
                    routing_mark: dial_opts.routing_mark,
                    quic_reply_timeout,
                    quic_hold_timeout: QUIC_INITIAL_HOLD_TIMEOUT,
                    desync_sent: AtomicBool::new(false),
                    replied: AtomicBool::new(false),
                    timeout_recorded: AtomicBool::new(false),
                    counted_dpi: AtomicBool::new(false),
                    counted_foreign: AtomicBool::new(false),
                    counted_quic_rejected: AtomicBool::new(false),
                    hold_deadline: std::sync::Mutex::new(None),
                    fallback_init_lock: AsyncMutex::new(()),
                    fallback_stream: std::sync::Mutex::new(FallbackSlot::Uninit),
                    fallback_udp_sock: std::sync::Mutex::new(FallbackSlot::Uninit),
                    fallback_udp_dev_idx: std::sync::Mutex::new(None),
                    fallback_ready: tokio::sync::Notify::new(),
                });
                Ok(Box::new(DesyncUdpStream {
                    inner,
                    flush_task: std::sync::Mutex::new(None),
                }) as Box<dyn PacketStream>)
            }
            #[cfg(not(unix))]
            {
                let _ = (
                    target,
                    dial_opts,
                    quic_cache,
                    learner,
                    fallback_outbound,
                    foreign_pool,
                    stats,
                    quic_reply_timeout,
                );
                bail!("desync UDP outbound requires Unix/Linux")
            }
        })
    }

    fn on_network_change(&self) {
        // Serialize generation bump + propagation so concurrent WAN events cannot leave
        // learner / tcp_cache / quic_cache on mismatched route tokens.
        let mut gen_guard = self.route_gen.lock().unwrap_or_else(|e| e.into_inner());
        *gen_guard = gen_guard.saturating_add(1);
        let token = format_route_token(&self.resolved.network_id, *gen_guard);
        if let Some(ref learner) = self.learner {
            learner.set_route_token(&token);
        }
        if let Some(ref pool) = self.foreign_pool {
            pool.reset_health();
        }
        // Always update both caches in case learner only owns tcp_cache (when quic_adaptive == false).
        self.tcp_cache.set_route_token(&token);
        self.quic_cache.set_route_token(&token);
        drop(gen_guard);
    }

    fn desync_status(&self) -> Option<serde_json::Value> {
        let learner_card = self
            .learner
            .as_ref()
            .map(|l| l.card_snapshot(MAX_DIAG_ENTRIES));
        let fallback_status = self.learner.as_ref().map(|l| l.fallback_status());
        let tcp_detail: DetailedCacheSnapshot = self.tcp_cache.detailed_snapshot(MAX_DIAG_ENTRIES);
        let quic_detail: DetailedCacheSnapshot =
            self.quic_cache.detailed_snapshot(MAX_DIAG_ENTRIES);

        let tcp_catalog_map: serde_json::Map<String, serde_json::Value> = self
            .tcp_cache
            .catalog()
            .profiles()
            .iter()
            .map(|p| {
                (
                    p.id.clone(),
                    serde_json::Value::String(p.description.clone()),
                )
            })
            .collect();
        let quic_catalog_map: serde_json::Map<String, serde_json::Value> = self
            .quic_cache
            .catalog()
            .profiles()
            .iter()
            .map(|p| {
                (
                    p.id.clone(),
                    serde_json::Value::String(p.description.clone()),
                )
            })
            .collect();

        let mut entries_map = serde_json::Map::with_capacity(tcp_detail.entries.len());
        for e in &tcp_detail.entries {
            let key = format_diag_entry_key(&e.key, false);
            let mut strategies_obj = serde_json::Map::with_capacity(e.strategies.len());
            for (sid, sc) in &e.strategies {
                strategies_obj.insert(
                    sid.clone(),
                    serde_json::json!({
                        "success": sc.success,
                        "failure": sc.failure,
                        "latency_ms": sc.latency_ms,
                        "last_reason": sc.last_reason,
                    }),
                );
            }
            entries_map.insert(
                key,
                serde_json::json!({
                    "updated": format_unix_iso8601(e.updated_unix_secs),
                    "strategies": strategies_obj,
                }),
            );
        }

        let mut quic_entries_map = serde_json::Map::with_capacity(quic_detail.entries.len());
        for e in &quic_detail.entries {
            let key = format_diag_entry_key(&e.key, true);
            let mut strategies_obj = serde_json::Map::with_capacity(e.strategies.len());
            for (sid, sc) in &e.strategies {
                strategies_obj.insert(
                    sid.clone(),
                    serde_json::json!({
                        "success": sc.success,
                        "failure": sc.failure,
                        "latency_ms": sc.latency_ms,
                        "last_reason": sc.last_reason,
                    }),
                );
            }
            quic_entries_map.insert(
                key,
                serde_json::json!({
                    "updated": format_unix_iso8601(e.updated_unix_secs),
                    "closed": e.in_backoff,
                    "strategies": strategies_obj,
                }),
            );
        }

        let learner_in_flight = learner_card
            .as_ref()
            .map(|c| c.running_jobs.saturating_add(c.queued_jobs))
            .unwrap_or(0);
        let active_probes = tcp_detail
            .active_probes
            .saturating_add(quic_detail.active_probes)
            .saturating_add(learner_in_flight);

        let current_tcp = tcp_detail
            .current_winner
            .clone()
            .or_else(|| (!self.resolved.adaptive).then(|| self.resolved.preset_name.clone()));
        let last_switch = match (
            tcp_detail.last_switch_unix_secs,
            quic_detail.last_switch_unix_secs,
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
        .map(format_unix_iso8601);

        let ru_dpi = self.stats.ru_dpi.load(Ordering::Relaxed);
        let foreign_tcp = self.stats.foreign_tcp.load(Ordering::Relaxed);
        let foreign_udp = self.stats.foreign_udp.load(Ordering::Relaxed);
        let foreign_fallback = self.stats.foreign_fallback.load(Ordering::Relaxed);
        let dpi_fallback = self.stats.dpi_fallback.load(Ordering::Relaxed);
        let quic_rejected = self.stats.quic_rejected.load(Ordering::Relaxed);

        let (active_foreign, foreign_devs) = if let Some(ref pool) = self.foreign_pool {
            pool.snapshot_devs()
        } else if let Some(ref fb) = self.fallback_outbound {
            let is_up = fallback_status.as_ref().is_none_or(|s| s.up);
            let active = if is_up { fb.tag.clone() } else { String::new() };
            let dev = serde_json::json!({
                "dev": fb.tag,
                "up": is_up,
                "cooldown_ms": 0u64,
                "ok": foreign_tcp.saturating_add(foreign_udp),
                "fail": dpi_fallback,
            });
            (active, vec![dev])
        } else {
            (String::new(), Vec::new())
        };

        let has_hybrid = self.foreign_pool.is_some() || self.fallback_outbound.is_some();
        let hybrid_val = has_hybrid.then(|| {
            let foreign_label = self
                .resolved
                .foreign_interface
                .clone()
                .or_else(|| self.fallback_outbound.as_ref().map(|f| f.tag.clone()))
                .unwrap_or_default();
            serde_json::json!({
                "foreign_interface": foreign_label,
                "geoip_file": "",
                "geoip_tag": "",
                "dpi_sni": "",
                "active_foreign": active_foreign,
                "geoip_v4": 0,
                "geoip_v6": 0,
                "ru_dpi": ru_dpi,
                "dpi_sni_hits": 0,
                "foreign_tcp": foreign_tcp,
                "foreign_udp": foreign_udp,
                "foreign_fallback": foreign_fallback,
                "dpi_fallback": dpi_fallback,
                "geoip_miss": 0,
                "egress_resets": 0,
                "foreign_devs": foreign_devs,
            })
        });

        let reason = if !self.resolved.adaptive {
            Some(format!("pinned: {}", self.resolved.preset_name))
        } else if has_hybrid && self.resolved.learner_cfg.fallback_while_learning {
            Some("adaptive + fallback_while_learning".to_string())
        } else {
            Some("adaptive".to_string())
        };

        let mut obj = serde_json::Map::new();
        obj.insert(
            "tag".to_string(),
            serde_json::Value::String(self.tag.clone()),
        );
        obj.insert(
            "partition".to_string(),
            serde_json::Value::String(if self.tag.is_empty() {
                self.resolved.network_id.clone()
            } else {
                self.tag.clone()
            }),
        );
        obj.insert(
            "route_token".to_string(),
            serde_json::Value::String(tcp_detail.route_token.clone()),
        );
        obj.insert(
            "preset".to_string(),
            serde_json::Value::String(self.resolved.preset_name.clone()),
        );
        obj.insert(
            "adaptive".to_string(),
            serde_json::Value::Bool(self.resolved.adaptive),
        );
        obj.insert(
            "quic_enabled".to_string(),
            serde_json::Value::Bool(self.resolved.quic_enabled),
        );
        obj.insert(
            "quic_adaptive".to_string(),
            serde_json::Value::Bool(self.resolved.quic_adaptive),
        );
        obj.insert(
            "requires_raw".to_string(),
            serde_json::Value::Bool(self.resolved.tcp_requires_raw),
        );
        obj.insert(
            "catalog".to_string(),
            serde_json::Value::Object(tcp_catalog_map),
        );
        obj.insert(
            "entries".to_string(),
            serde_json::Value::Object(entries_map),
        );
        obj.insert(
            "entry_count".to_string(),
            serde_json::Value::from(tcp_detail.entry_count),
        );
        obj.insert(
            "entries_truncated".to_string(),
            serde_json::Value::Bool(tcp_detail.entries_truncated || quic_detail.entries_truncated),
        );
        obj.insert("active".to_string(), serde_json::Value::from(active_probes));
        if let Some(cur) = current_tcp {
            obj.insert("current".to_string(), serde_json::Value::String(cur));
        }
        if let Some(r) = reason {
            obj.insert("reason".to_string(), serde_json::Value::String(r));
        }
        if let Some(sw) = last_switch {
            obj.insert("last_switch".to_string(), serde_json::Value::String(sw));
        }
        if let Some(ref ps) = self.persistence {
            let (ps_json, ps_err) = ps.snapshot_json();
            obj.insert("persistence".to_string(), ps_json);
            if let Some(err) = ps_err {
                obj.insert(
                    "persistence_error".to_string(),
                    serde_json::Value::String(err),
                );
            }
        }
        obj.insert(
            "quic_entry_count".to_string(),
            serde_json::Value::from(quic_detail.entry_count),
        );
        if let Some(qcur) = quic_detail.current_winner {
            obj.insert("quic_current".to_string(), serde_json::Value::String(qcur));
        }
        obj.insert(
            "quic_rejected".to_string(),
            serde_json::Value::from(quic_rejected),
        );
        obj.insert(
            "quic_catalog".to_string(),
            serde_json::Value::Object(quic_catalog_map),
        );
        obj.insert(
            "quic_entries".to_string(),
            serde_json::Value::Object(quic_entries_map),
        );
        if let Some(h) = hybrid_val {
            obj.insert("hybrid".to_string(), h);
        }
        obj.insert("via_desync".to_string(), serde_json::Value::from(ru_dpi));
        obj.insert(
            "via_fallback".to_string(),
            serde_json::Value::from(foreign_tcp.saturating_add(foreign_udp)),
        );
        obj.insert(
            "fallback".to_string(),
            serde_json::to_value(&fallback_status).unwrap_or(serde_json::Value::Null),
        );
        obj.insert(
            "learner".to_string(),
            serde_json::to_value(&learner_card).unwrap_or(serde_json::Value::Null),
        );
        obj.insert(
            "tcp_cache".to_string(),
            serde_json::to_value(self.tcp_cache.snapshot_bounded(MAX_DIAG_ENTRIES))
                .unwrap_or(serde_json::Value::Null),
        );
        obj.insert(
            "quic_cache".to_string(),
            serde_json::to_value(self.quic_cache.snapshot_bounded(MAX_DIAG_ENTRIES))
                .unwrap_or(serde_json::Value::Null),
        );

        Some(serde_json::Value::Object(obj))
    }

    fn clear_desync_cache(&self) -> Result<()> {
        if let Some(ref learner) = self.learner {
            learner.clear();
        }
        if let Some(ref pool) = self.foreign_pool {
            pool.reset_health();
        }
        self.tcp_cache.clear();
        self.quic_cache.clear();
        if let Some(ref ps) = self.persistence {
            let _ = ps.save_from(&self.tcp_cache, &self.quic_cache, true);
        }
        Ok(())
    }

    fn flush_desync_cache(&self) {
        if let Some(ref ps) = self.persistence {
            let _ = ps.save_from(&self.tcp_cache, &self.quic_cache, false);
        }
    }
}

impl Drop for DesyncOutbound {
    fn drop(&mut self) {
        if let Some(handle) = self
            .persist_abort
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handle.abort();
        }
        if let Some(ref ps) = self.persistence {
            ps.mark_closed();
        }
    }
}

#[cfg(unix)]
fn normalize_sockaddr(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                SocketAddr::V6(v6)
            }
        }
        other => other,
    }
}

#[cfg(unix)]
fn target_hint_from(target: &TargetAddr, dst: SocketAddr) -> TargetHint {
    let norm = normalize_sockaddr(dst);
    match target {
        TargetAddr::Domain(host, port) => TargetHint::host_and_ip(host.clone(), norm.ip(), *port),
        TargetAddr::Ip(_) => TargetHint::ip(norm.ip(), norm.port()),
    }
}

#[cfg(unix)]
struct DesyncDialContext {
    dial_opts: DialOptions,
    tcp_cache: Arc<AdaptiveStrategyCache>,
    dialer: Arc<DesyncTcpDialer>,
    learner: Option<Arc<BackgroundLearner>>,
    fallback_outbound: Option<DetourTarget>,
    foreign_pool: Option<Arc<ForeignIfacePool>>,
    stats: Arc<DesyncLiveStats>,
    connect_timeout: Duration,
    max_replay_buf: usize,
    client_hello_timeout: Duration,
    send_timeout: Duration,
}

#[cfg(unix)]
enum ConnectedDesyncStream {
    Direct {
        stream: tokio::net::TcpStream,
        initial_server_bytes: Vec<u8>,
        initial_pos: usize,
    },
    FallbackProxy(ProxyStream),
}

#[cfg(unix)]
impl AsyncRead for ConnectedDesyncStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct {
                stream,
                initial_server_bytes,
                initial_pos,
            } => {
                if *initial_pos < initial_server_bytes.len() {
                    let avail = &initial_server_bytes[*initial_pos..];
                    let n = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..n]);
                    *initial_pos += n;
                    if *initial_pos >= initial_server_bytes.len() {
                        *initial_server_bytes = Vec::new();
                        *initial_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                Pin::new(stream).poll_read(cx, buf)
            }
            Self::FallbackProxy(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

#[cfg(unix)]
impl AsyncWrite for ConnectedDesyncStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct { stream, .. } => Pin::new(stream).poll_write(cx, buf),
            Self::FallbackProxy(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct { stream, .. } => Pin::new(stream).poll_flush(cx),
            Self::FallbackProxy(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct { stream, .. } => Pin::new(stream).poll_shutdown(cx),
            Self::FallbackProxy(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

#[cfg(unix)]
struct PendingDesyncTcp {
    ctx: Arc<DesyncDialContext>,
    target: TargetAddr,
    write_buf: Vec<u8>,
    reassembly_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    read_waker: Option<Waker>,
}

#[cfg(unix)]
struct DialSlot {
    result: std::sync::Mutex<Option<io::Result<ConnectedDesyncStream>>>,
    wakers: std::sync::Mutex<Vec<Waker>>,
}

#[cfg(unix)]
impl DialSlot {
    fn new(initial_waker: Option<Waker>) -> Self {
        let mut wakers = Vec::with_capacity(2);
        if let Some(w) = initial_waker {
            wakers.push(w);
        }
        Self {
            result: std::sync::Mutex::new(None),
            wakers: std::sync::Mutex::new(wakers),
        }
    }

    fn complete(&self, res: io::Result<ConnectedDesyncStream>) {
        {
            let mut r = self.result.lock().unwrap_or_else(|e| e.into_inner());
            *r = Some(res);
        }
        let to_wake = {
            let mut w = self.wakers.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *w)
        };
        for waker in to_wake {
            waker.wake();
        }
    }

    fn poll_take(&self, cx: &mut Context<'_>) -> Poll<io::Result<ConnectedDesyncStream>> {
        if let Some(res) = self.result.lock().unwrap_or_else(|e| e.into_inner()).take() {
            return Poll::Ready(res);
        }
        {
            let mut w = self.wakers.lock().unwrap_or_else(|e| e.into_inner());
            if !w.iter().any(|existing| existing.will_wake(cx.waker())) {
                w.push(cx.waker().clone());
            }
        }
        // Re-check after registering waker to eliminate lost-wakeup race with `complete`.
        if let Some(res) = self.result.lock().unwrap_or_else(|e| e.into_inner()).take() {
            return Poll::Ready(res);
        }
        Poll::Pending
    }
}

#[cfg(unix)]
enum DesyncTcpState {
    Pending(Box<PendingDesyncTcp>),
    Dialing {
        slot: Arc<DialSlot>,
        abort: tokio::task::AbortHandle,
    },
    Connected(ConnectedDesyncStream),
    Closed,
}

/// Deferred-dial TCP stream returned by `DesyncOutbound::dial_tcp`.
/// Captures the client's initial TLS ClientHello / HTTP payload (reassembling multi-segment
/// PQ TLS ClientHellos across `relay.rs` `write_all` + `flush` + `copy_bidirectional_tracked`),
/// runs `DesyncTcpDialer` (with redial + `desyncFallback`), drains any server bytes read during
/// verification, and transitions seamlessly to direct bidirectional I/O.
#[cfg(unix)]
struct DesyncTcpStream {
    state: DesyncTcpState,
}

#[cfg(unix)]
impl Drop for DesyncTcpStream {
    fn drop(&mut self) {
        if let DesyncTcpState::Dialing { abort, .. } = &self.state {
            abort.abort();
        }
    }
}

#[cfg(unix)]
impl DesyncTcpStream {
    fn new(ctx: Arc<DesyncDialContext>, target: TargetAddr) -> Self {
        Self {
            state: DesyncTcpState::Pending(Box::new(PendingDesyncTcp {
                ctx,
                target,
                write_buf: Vec::new(),
                reassembly_deadline: None,
                read_waker: None,
            })),
        }
    }

    fn start_dial(&mut self) {
        let prev = std::mem::replace(&mut self.state, DesyncTcpState::Closed);
        if let DesyncTcpState::Pending(p) = prev {
            let PendingDesyncTcp {
                ctx,
                target,
                write_buf,
                reassembly_deadline: _,
                read_waker,
            } = *p;
            let slot = Arc::new(DialSlot::new(read_waker));
            let slot_bg = Arc::clone(&slot);
            let task = tokio::spawn(async move {
                let res = dial_desync_tcp(ctx, target, write_buf)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()));
                slot_bg.complete(res);
            });
            self.state = DesyncTcpState::Dialing {
                slot,
                abort: task.abort_handle(),
            };
        } else {
            self.state = prev;
        }
    }

    fn poll_until_connected(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                DesyncTcpState::Pending(_) => self.start_dial(),
                DesyncTcpState::Dialing { slot, .. } => match slot.poll_take(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(conn)) => {
                        self.state = DesyncTcpState::Connected(conn);
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(e)) => {
                        self.state = DesyncTcpState::Closed;
                        return Poll::Ready(Err(e));
                    }
                },
                DesyncTcpState::Connected(_) => return Poll::Ready(Ok(())),
                DesyncTcpState::Closed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "desync TCP stream closed",
                    )));
                }
            }
        }
    }
}

#[cfg(unix)]
async fn dial_fallback_outbound(
    fb: &DetourTarget,
    target: &TargetAddr,
    payload: &[u8],
    send_timeout: Duration,
) -> std::result::Result<ConnectedDesyncStream, (anyhow::Error, bool)> {
    let ob = fb.resolve().map_err(|e| (e, false))?;
    let mut stream = ob.dial_tcp(target).await.map_err(|e| (e, false))?;
    if !payload.is_empty() {
        tokio::time::timeout(send_timeout, async {
            stream.write_all(payload).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| (anyhow!("desync fallback write timeout"), true))?
        .map_err(|e| (anyhow!("desync fallback write failed: {e}"), true))?;
    }
    Ok(ConnectedDesyncStream::FallbackProxy(stream))
}

#[cfg(unix)]
fn enrich_hint_from_payload(hint: &mut TargetHint, first_payload: &[u8]) {
    if hint.host.is_some() || first_payload.is_empty() {
        return;
    }
    if let Some(tls) = parse_tls_client_hello_any(first_payload) {
        if let Some(sni) = tls.sni {
            hint.host = Some(sni.host);
        }
    } else if let Ok(http) = parse_http_request(first_payload) {
        hint.host = Some(http.host);
    }
}

/// Tries TCP fallbacks in unified precedence (`desync_fallback` first, `foreign_interface` second),
/// matching UDP and `learner_cfg.fallback_target`. Marks learner fallback down only when ALL
/// configured fallback channels fail. Returns `Ok(Some(conn))` on success, `Ok(None)` when no
/// fallback is configured, or `Err((err, payload_sent_non_replayable))`.
#[cfg(unix)]
async fn try_tcp_fallbacks_ordered(
    ctx: &DesyncDialContext,
    target: &TargetAddr,
    dst: SocketAddr,
    first_payload: &[u8],
    replayable: bool,
    start_epoch: Option<u64>,
) -> Result<Option<ConnectedDesyncStream>, (anyhow::Error, bool)> {
    let same_epoch =
        |learner: &BackgroundLearner| start_epoch.is_none_or(|ep| learner.epoch() == ep);
    let mut last_err: Option<anyhow::Error> = None;
    if let Some(ref fb) = ctx.fallback_outbound {
        match dial_fallback_outbound(fb, target, first_payload, ctx.send_timeout).await {
            Ok(conn) => {
                if let Some(ref learner) = ctx.learner
                    && same_epoch(learner)
                {
                    learner.set_fallback_up(true);
                }
                return Ok(Some(conn));
            }
            Err((fb_err, payload_sent)) => {
                if payload_sent && !replayable {
                    if let Some(ref learner) = ctx.learner
                        && same_epoch(learner)
                    {
                        learner.mark_fallback_down();
                    }
                    return Err((
                        anyhow!("desync fallback '{}' failed after write ({fb_err})", fb.tag),
                        true,
                    ));
                }
                warn!(
                    "desync fallback outbound '{}' failed for {}: {}",
                    fb.tag, target, fb_err
                );
                last_err = Some(fb_err);
            }
        }
    }
    if let Some(ref pool) = ctx.foreign_pool {
        match pool
            .connect_fallback_tracked(dst, first_payload, ctx.connect_timeout)
            .await
        {
            Ok(fs) => {
                if let Some(ref learner) = ctx.learner
                    && same_epoch(learner)
                {
                    learner.set_fallback_up(true);
                }
                return Ok(Some(ConnectedDesyncStream::Direct {
                    stream: fs.stream,
                    initial_server_bytes: fs.initial_server_bytes,
                    initial_pos: 0,
                }));
            }
            Err((iface_err, payload_sent)) => {
                if payload_sent && !replayable {
                    if let Some(ref learner) = ctx.learner
                        && same_epoch(learner)
                    {
                        learner.mark_fallback_down();
                    }
                    return Err((
                        anyhow!(
                            "desync foreign_interface fallback failed after write ({iface_err})"
                        ),
                        true,
                    ));
                }
                warn!("desync foreign_interface fallback failed for {target}: {iface_err}");
                last_err = Some(anyhow!("{iface_err}"));
            }
        }
    }
    if let Some(err) = last_err {
        if let Some(ref learner) = ctx.learner
            && same_epoch(learner)
        {
            learner.mark_fallback_down();
        }
        return Err((err, false));
    }
    Ok(None)
}

#[cfg(unix)]
async fn dial_desync_tcp(
    ctx: Arc<DesyncDialContext>,
    target: TargetAddr,
    first_payload: Vec<u8>,
) -> Result<ConnectedDesyncStream> {
    let start_epoch = ctx.learner.as_ref().map(|l| l.epoch());
    let same_epoch =
        |learner: &BackgroundLearner| start_epoch.is_none_or(|ep| learner.epoch() == ep);
    let replayable = !first_payload.is_empty()
        && (is_replayable_client_hello(&first_payload, ctx.max_replay_buf)
            || is_replayable_http_request(&first_payload, ctx.max_replay_buf));

    // Resolve locally; if local DNS fails (e.g., ISP NXDOMAIN/timeout on a blocked domain)
    // and a named fallback outbound is configured, fall back so the remote proxy resolves it.
    let addrs = match resolve_target_with_opts(&target, &ctx.dial_opts).await {
        Ok(a) if !a.is_empty() => a,
        Ok(_) | Err(_) => {
            if let Some(ref fb) = ctx.fallback_outbound {
                match dial_fallback_outbound(fb, &target, &first_payload, ctx.send_timeout).await {
                    Ok(conn) => {
                        ctx.stats.foreign_tcp.fetch_add(1, Ordering::Relaxed);
                        ctx.stats.foreign_fallback.fetch_add(1, Ordering::Relaxed);
                        if let Some(ref learner) = ctx.learner
                            && same_epoch(learner)
                        {
                            learner.set_fallback_up(true);
                        }
                        return Ok(conn);
                    }
                    Err((fb_err, _)) => {
                        if let Some(ref learner) = ctx.learner
                            && same_epoch(learner)
                        {
                            learner.mark_fallback_down();
                        }
                        return Err(anyhow!(
                            "DNS resolution failed for {target}; fallback '{}' also failed ({fb_err})",
                            fb.tag
                        ));
                    }
                }
            }
            return Err(anyhow!("no addresses resolved for {target}"));
        }
    };
    let dst = normalize_sockaddr(addrs[0]);
    let mut hint = target_hint_from(&target, dst);
    enrich_hint_from_payload(&mut hint, &first_payload);

    // Fast path for named `desync_fallback` outbound (with optional secondary `foreign_interface`):
    // - Always prefers `desync_fallback` first, then `foreign_interface`, matching UDP & `fallback_target`.
    // - Adaptive (`ctx.learner.is_some()`): pure read-only `peek_prefers_fallback` (zero metric
    //   double-counting, covers both cache backoff AND learner-only backoff); only invokes
    //   `learner.route_decision` once when fallback is preferred, and NEVER passes non-replayable
    //   payloads (e.g., HTTP POST/cookies) into `BackgroundLearner`.
    // - Non-adaptive (`ctx.learner.is_none()`): pure read-only `peek_candidates` so pinned presets
    //   in exhausted 60s cache backoff route immediately via `fallback_outbound` with zero 3s stall.
    let mut fallback_tried = false;
    if ctx.fallback_outbound.is_some() {
        let use_fast_fallback = if let Some(ref learner) = ctx.learner {
            if learner.peek_prefers_fallback(ProfileProtocol::Tcp, &hint) {
                let probe_payload = replayable.then(|| first_payload.clone());
                let decision =
                    learner.route_decision(ProfileProtocol::Tcp, &hint, Some(dst), probe_payload);
                decision.via == FlowVia::Fallback
            } else {
                false
            }
        } else {
            ctx.tcp_cache.peek_candidates(&hint).fallback_recommended
        };
        if use_fast_fallback {
            fallback_tried = true;
            match try_tcp_fallbacks_ordered(
                &ctx,
                &target,
                dst,
                &first_payload,
                replayable,
                start_epoch,
            )
            .await
            {
                Ok(Some(conn)) => {
                    ctx.stats.foreign_tcp.fetch_add(1, Ordering::Relaxed);
                    return Ok(conn);
                }
                Ok(None) => {}
                Err((fatal_err, true)) => return Err(fatal_err),
                Err((fb_err, false)) => {
                    ctx.stats.dpi_fallback.fetch_add(1, Ordering::Relaxed);
                    warn!(
                        "desync fast fallback failed for {target}: {fb_err}; trying direct desync"
                    );
                }
            }
        }
    }

    match ctx
        .dialer
        .dial_with_payload(dst, hint.clone(), &first_payload)
        .await
    {
        Ok(dialed) => {
            if dialed.via == FlowVia::Fallback {
                ctx.stats.foreign_tcp.fetch_add(1, Ordering::Relaxed);
                if dialed.attempts > 0 {
                    ctx.stats.foreign_fallback.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                ctx.stats.ru_dpi.fetch_add(1, Ordering::Relaxed);
            }
            Ok(ConnectedDesyncStream::Direct {
                stream: dialed.stream,
                initial_server_bytes: dialed.initial_server_bytes,
                initial_pos: 0,
            })
        }
        Err(desync_err) => {
            // Only rescue via fallback chain when fallback was not already tried, fallback health
            // is not in cooldown (matching `DesyncTcpDialer::dial_with_payload`), AND either the
            // payload is safe to replay (ClientHello/GET/HEAD or empty) or desync rejected purely
            // pre-flight (`InvalidProfile` / `Unsupported`) before transmitting any wire bytes.
            let preflight_err = matches!(
                desync_err,
                awgm_desync::DesyncError::InvalidProfile(_)
                    | awgm_desync::DesyncError::Unsupported(_)
            );
            if !fallback_tried
                && (replayable || first_payload.is_empty() || preflight_err)
                && ctx.fallback_outbound.is_some()
                && ctx.learner.as_ref().is_none_or(|l| l.fallback_status().up)
            {
                match try_tcp_fallbacks_ordered(
                    &ctx,
                    &target,
                    dst,
                    &first_payload,
                    replayable,
                    start_epoch,
                )
                .await
                {
                    Ok(Some(conn)) => {
                        ctx.stats.foreign_tcp.fetch_add(1, Ordering::Relaxed);
                        ctx.stats.foreign_fallback.fetch_add(1, Ordering::Relaxed);
                        if let Some(ref learner) = ctx.learner
                            && replayable
                            && same_epoch(learner)
                        {
                            let _ = learner.submit(
                                ProfileProtocol::Tcp,
                                hint,
                                dst,
                                Some(first_payload),
                            );
                        }
                        return Ok(conn);
                    }
                    Ok(None) => {}
                    Err((fb_err, _)) => {
                        return Err(anyhow!(
                            "desync failed ({desync_err}); fallback also failed ({fb_err})"
                        ));
                    }
                }
            }
            Err(anyhow!("{desync_err}"))
        }
    }
}

/// Returns `true` if `buf` looks like an incomplete TLS ClientHello record that needs more bytes
/// (up to `max_replay_buf`) before playing a TCP desync plan. Matches `awgm-desync`'s strict
/// version header check (`0x16 0x03 0x00..=0x04`) so non-TLS protocols never stall.
#[cfg(unix)]
fn needs_more_tls_record_bytes(buf: &[u8], max_replay_buf: usize) -> bool {
    if buf.is_empty() || buf.len() >= max_replay_buf {
        return false;
    }
    if buf[0] != 0x16 {
        return false;
    }
    if buf.len() == 1 {
        return true;
    }
    if buf[1] != 0x03 {
        return false;
    }
    if buf.len() == 2 {
        return true;
    }
    if buf[2] > 0x04 {
        return false;
    }
    if buf.len() < 5 {
        return true;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let total = 5usize.saturating_add(rec_len);
    total <= max_replay_buf && buf.len() < total
}

#[cfg(unix)]
impl AsyncRead for DesyncTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let DesyncTcpState::Pending(ref mut p) = self.state
            && !p.write_buf.is_empty()
            && needs_more_tls_record_bytes(&p.write_buf, p.ctx.max_replay_buf)
        {
            let wait = p.ctx.client_hello_timeout.min(TLS_REASSEMBLY_WAIT_CAP);
            let deadline = p
                .reassembly_deadline
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(wait)));
            if deadline.as_mut().poll(cx).is_pending() {
                p.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            // Reassembly timeout elapsed without continuation bytes: proceed to dial now.
        }
        match self.poll_until_connected(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if let DesyncTcpState::Connected(ref mut conn) = self.state {
            Pin::new(conn).poll_read(cx, buf)
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

#[cfg(unix)]
impl AsyncWrite for DesyncTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let DesyncTcpState::Pending(ref mut p) = self.state {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let room = p.ctx.max_replay_buf.saturating_sub(p.write_buf.len());
            if room > 0 {
                let take = buf.len().min(room);
                p.write_buf.extend_from_slice(&buf[..take]);
                if !needs_more_tls_record_bytes(&p.write_buf, p.ctx.max_replay_buf) {
                    self.start_dial();
                    if let Poll::Ready(Err(e)) = self.poll_until_connected(cx) {
                        return Poll::Ready(Err(e));
                    }
                }
                return Poll::Ready(Ok(take));
            }
            // Buffer already at cap: transition to Dialing before accepting more bytes.
            self.start_dial();
        }
        match self.poll_until_connected(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if let DesyncTcpState::Connected(ref mut conn) = self.state {
            Pin::new(conn).poll_write(cx, buf)
        } else {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "desync TCP stream closed",
            )))
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // When `relay.rs` flushes an incomplete first TCP segment of a split PQ TLS ClientHello
        // before entering `copy_bidirectional_tracked`, return `Poll::Ready(Ok(()))` so the relay
        // proceeds to forward the second ClientHello segment before dialing; `poll_read`'s bounded
        // `reassembly_deadline` guarantees progress even if no second segment arrives.
        if let DesyncTcpState::Pending(ref p) = self.state
            && !p.write_buf.is_empty()
            && needs_more_tls_record_bytes(&p.write_buf, p.ctx.max_replay_buf)
        {
            return Poll::Ready(Ok(()));
        }
        match self.poll_until_connected(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if let DesyncTcpState::Connected(ref mut conn) = self.state {
            Pin::new(conn).poll_flush(cx)
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let DesyncTcpState::Pending(ref p) = self.state
            && p.write_buf.is_empty()
        {
            self.state = DesyncTcpState::Closed;
            return Poll::Ready(Ok(()));
        }
        match self.poll_until_connected(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if let DesyncTcpState::Connected(ref mut conn) = self.state {
            Pin::new(conn).poll_shutdown(cx)
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

#[cfg(unix)]
enum FallbackSlot<T: ?Sized> {
    Uninit,
    Ready(Arc<T>, Option<u64>),
    TcpOnly,
    Unavailable,
}

#[cfg(unix)]
impl<T: ?Sized> Clone for FallbackSlot<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Uninit => Self::Uninit,
            Self::Ready(arc, ep) => Self::Ready(Arc::clone(arc), *ep),
            Self::TcpOnly => Self::TcpOnly,
            Self::Unavailable => Self::Unavailable,
        }
    }
}

#[cfg(unix)]
struct DesyncUdpInner {
    primary_recv: tokio::net::UdpSocket,
    primary_send: AsyncMutex<tokio::net::UdpSocket>,
    dst: SocketAddr,
    target: TargetAddr,
    /// Strictly serializes TX wire order (`send_to` vs hold-timeout `flush_held`) so held packet 1
    /// always hits the wire ahead of packet 2. Lock order: `tx_order_lock -> session` (never inverted).
    tx_order_lock: AsyncMutex<()>,
    session: AsyncMutex<DesyncUdpSession>,
    learner: Option<Arc<BackgroundLearner>>,
    fallback_outbound: Option<DetourTarget>,
    foreign_pool: Option<Arc<ForeignIfacePool>>,
    stats: Arc<DesyncLiveStats>,
    routing_mark: Option<u32>,
    quic_reply_timeout: Duration,
    quic_hold_timeout: Duration,
    desync_sent: AtomicBool,
    replied: AtomicBool,
    timeout_recorded: AtomicBool,
    counted_dpi: AtomicBool,
    counted_foreign: AtomicBool,
    counted_quic_rejected: AtomicBool,
    hold_deadline: std::sync::Mutex<Option<tokio::time::Instant>>,
    /// Serializes one-time fallback dial/bind strictly inside `send_via_fallback` so `recv_from`
    /// never blocks behind `ob.dial_udp().await`.
    fallback_init_lock: AsyncMutex<()>,
    fallback_stream: std::sync::Mutex<FallbackSlot<dyn PacketStream>>,
    fallback_udp_sock: std::sync::Mutex<FallbackSlot<tokio::net::UdpSocket>>,
    fallback_udp_dev_idx: std::sync::Mutex<Option<usize>>,
    fallback_ready: tokio::sync::Notify,
}

#[cfg(unix)]
impl Drop for DesyncUdpInner {
    fn drop(&mut self) {
        if self.desync_sent.load(Ordering::Acquire)
            && !self.replied.load(Ordering::Acquire)
            && !self.timeout_recorded.swap(true, Ordering::AcqRel)
        {
            self.stats.quic_rejected.fetch_add(1, Ordering::Relaxed);
            self.session.get_mut().record_failure(FailureKind::Timeout);
        }
    }
}

#[cfg(unix)]
struct DesyncUdpStream {
    inner: Arc<DesyncUdpInner>,
    flush_task: std::sync::Mutex<Option<tokio::task::AbortHandle>>,
}

#[cfg(unix)]
impl Drop for DesyncUdpStream {
    fn drop(&mut self) {
        if let Some(handle) = self
            .flush_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handle.abort();
        }
    }
}

#[cfg(unix)]
impl DesyncUdpInner {
    fn ready_fallback_stream(&self) -> Option<Arc<dyn PacketStream>> {
        match &*self
            .fallback_stream
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            FallbackSlot::Ready(ps, _) => Some(Arc::clone(ps)),
            _ => None,
        }
    }

    fn ready_fallback_udp_sock(&self) -> Option<Arc<tokio::net::UdpSocket>> {
        match &*self
            .fallback_udp_sock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            FallbackSlot::Ready(sock, _) => Some(Arc::clone(sock)),
            _ => None,
        }
    }

    fn has_healthy_tcp_only_fallback(&self) -> bool {
        matches!(
            &*self
                .fallback_stream
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            FallbackSlot::TcpOnly
        )
    }

    async fn send_datagrams_over_stream(
        &self,
        ps: &Arc<dyn PacketStream>,
        datagrams: &[Vec<u8>],
        created_epoch: Option<u64>,
    ) -> io::Result<()> {
        if datagrams.is_empty() {
            return Ok(());
        }
        for dg in datagrams {
            if let Err(e) = ps.send_to(dg, &self.target).await {
                let other_ready = self
                    .foreign_pool
                    .as_ref()
                    .is_some_and(|pool| pool.has_ready_slot());
                if !other_ready
                    && let Some(ref l) = self.learner
                    && created_epoch.is_none_or(|ep| l.epoch() == ep)
                {
                    l.mark_fallback_down();
                }
                return Err(e);
            }
        }
        if let Some(ref l) = self.learner
            && created_epoch.is_none_or(|ep| l.epoch() == ep)
        {
            l.set_fallback_up(true);
        }
        Ok(())
    }

    async fn send_datagrams_over_sock(
        &self,
        sock: &Arc<tokio::net::UdpSocket>,
        datagrams: &[Vec<u8>],
        created_epoch: Option<u64>,
    ) -> io::Result<()> {
        if datagrams.is_empty() {
            return Ok(());
        }
        for dg in datagrams {
            if let Err(e) = sock.send_to(dg, self.dst).await {
                let mut other_ready = false;
                if let Some(ref pool) = self.foreign_pool {
                    if let Some(idx) = *self
                        .fallback_udp_dev_idx
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                    {
                        pool.record_fail(idx, ForeignIfacePool::is_hard_down_io_error(&e));
                    }
                    other_ready = pool.has_ready_slot();
                }
                if !other_ready
                    && !self.has_healthy_tcp_only_fallback()
                    && let Some(ref l) = self.learner
                    && created_epoch.is_none_or(|ep| l.epoch() == ep)
                {
                    l.mark_fallback_down();
                }
                return Err(e);
            }
        }
        if let Some(ref l) = self.learner
            && created_epoch.is_none_or(|ep| l.epoch() == ep)
        {
            l.set_fallback_up(true);
        }
        Ok(())
    }

    async fn send_via_fallback(&self, datagrams: &[Vec<u8>]) -> io::Result<()> {
        if datagrams.is_empty() {
            return Ok(());
        }
        // Fast path: check already-latched slots (with their creation WAN epoch) without blocking
        // or retrying dead fallbacks.
        let stream_state = self
            .fallback_stream
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let need_stream_init = match stream_state {
            FallbackSlot::Ready(ps, created_epoch) => {
                return self
                    .send_datagrams_over_stream(&ps, datagrams, created_epoch)
                    .await;
            }
            FallbackSlot::Uninit => self.fallback_outbound.is_some(),
            FallbackSlot::TcpOnly | FallbackSlot::Unavailable => false,
        };
        let sock_state = self
            .fallback_udp_sock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let need_sock_init = match sock_state {
            FallbackSlot::Ready(sock, created_epoch) => {
                return self
                    .send_datagrams_over_sock(&sock, datagrams, created_epoch)
                    .await;
            }
            FallbackSlot::Uninit => self.foreign_pool.is_some(),
            FallbackSlot::TcpOnly | FallbackSlot::Unavailable => false,
        };

        let start_epoch = self.learner.as_ref().map(|l| l.epoch());
        let mut fallback_failed = false;
        if need_stream_init || need_sock_init {
            let _init_guard = self.fallback_init_lock.lock().await;

            // 1. Named `desync_fallback` outbound (dialed at most once per UDP flow, without
            //    holding `fallback_stream` across `.await` so `recv_from` never stalls).
            if let Some(ref fb) = self.fallback_outbound {
                let state = self
                    .fallback_stream
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                match state {
                    FallbackSlot::Ready(ps, created_epoch) => {
                        drop(_init_guard);
                        return self
                            .send_datagrams_over_stream(&ps, datagrams, created_epoch)
                            .await;
                    }
                    FallbackSlot::Uninit => match fb.resolve() {
                        Ok(ob) if !ob.supports_udp() => {
                            // Healthy TCP-only fallback outbound: latch TcpOnly for this UDP flow
                            // without poisoning shared TCP+QUIC learner fallback health (even if a
                            // secondary `foreign_interface` fails on UDP).
                            *self
                                .fallback_stream
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = FallbackSlot::TcpOnly;
                        }
                        Ok(ob) => match ob.dial_udp(&self.target).await {
                            Ok(ps) => {
                                let ps: Arc<dyn PacketStream> = Arc::from(ps);
                                // Verify the first datagram actually transmits before latching
                                // `FallbackSlot::Ready`: for `DirectOutbound`, `dial_udp` only
                                // binds a local socket and route errors (e.g. ENETUNREACH on an
                                // unrouted `bind_interface`) surface on the first `send_to`.
                                // Once `idx == 0` succeeds, immediately latch `Ready` and wake
                                // `recv_from` before sending `idx >= 1` so cancellation mid-flight
                                // never drops replies to already-transmitted datagrams.
                                let mut first_send_failed = false;
                                for (idx, dg) in datagrams.iter().enumerate() {
                                    match ps.send_to(dg, &self.target).await {
                                        Ok(_) => {
                                            if idx == 0 {
                                                if !self
                                                    .counted_foreign
                                                    .swap(true, Ordering::AcqRel)
                                                {
                                                    self.stats
                                                        .foreign_udp
                                                        .fetch_add(1, Ordering::Relaxed);
                                                }
                                                *self
                                                    .fallback_stream
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner()) =
                                                    FallbackSlot::Ready(
                                                        Arc::clone(&ps),
                                                        start_epoch,
                                                    );
                                                self.fallback_ready.notify_waiters();
                                            }
                                        }
                                        Err(_) if idx == 0 => {
                                            *self
                                                .fallback_stream
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner()) =
                                                FallbackSlot::Unavailable;
                                            fallback_failed = true;
                                            first_send_failed = true;
                                            break;
                                        }
                                        Err(e) => {
                                            let other_ready = self
                                                .foreign_pool
                                                .as_ref()
                                                .is_some_and(|pool| pool.has_ready_slot());
                                            if !other_ready
                                                && let Some(ref l) = self.learner
                                                && start_epoch.is_none_or(|ep| l.epoch() == ep)
                                            {
                                                l.mark_fallback_down();
                                            }
                                            return Err(e);
                                        }
                                    }
                                }
                                if !first_send_failed {
                                    if let Some(ref l) = self.learner
                                        && start_epoch.is_none_or(|ep| l.epoch() == ep)
                                    {
                                        l.set_fallback_up(true);
                                    }
                                    return Ok(());
                                }
                            }
                            Err(_) => {
                                *self
                                    .fallback_stream
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) = FallbackSlot::Unavailable;
                                fallback_failed = true;
                            }
                        },
                        Err(_) => {
                            *self
                                .fallback_stream
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = FallbackSlot::Unavailable;
                            fallback_failed = true;
                        }
                    },
                    FallbackSlot::TcpOnly | FallbackSlot::Unavailable => {}
                }
            }

            // 2. Interface fallback (`foreign_interface` 1..=4), trying healthy devices in order.
            if let Some(ref pool) = self.foreign_pool {
                let state = self
                    .fallback_udp_sock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                match state {
                    FallbackSlot::Ready(sock, created_epoch) => {
                        drop(_init_guard);
                        return self
                            .send_datagrams_over_sock(&sock, datagrams, created_epoch)
                            .await;
                    }
                    FallbackSlot::Uninit => {
                        let is_v6 = self.dst.is_ipv6();
                        let mut bound_ok = false;
                        for dev_idx in pool.ordered_indices() {
                            let Some(dev_name) = pool.dev_at(dev_idx) else {
                                continue;
                            };
                            match bind_udp_with_options(is_v6, self.routing_mark, Some(dev_name)) {
                                Ok(sock) => {
                                    let sock = Arc::new(sock);
                                    let mut first_send_failed = false;
                                    for (idx, dg) in datagrams.iter().enumerate() {
                                        match sock.send_to(dg, self.dst).await {
                                            Ok(_) => {
                                                if idx == 0 {
                                                    pool.record_ok(dev_idx);
                                                    if !self
                                                        .counted_foreign
                                                        .swap(true, Ordering::AcqRel)
                                                    {
                                                        self.stats
                                                            .foreign_udp
                                                            .fetch_add(1, Ordering::Relaxed);
                                                    }
                                                    *self
                                                        .fallback_udp_dev_idx
                                                        .lock()
                                                        .unwrap_or_else(|e| e.into_inner()) =
                                                        Some(dev_idx);
                                                    *self
                                                        .fallback_udp_sock
                                                        .lock()
                                                        .unwrap_or_else(|e| e.into_inner()) =
                                                        FallbackSlot::Ready(
                                                            Arc::clone(&sock),
                                                            start_epoch,
                                                        );
                                                    self.fallback_ready.notify_waiters();
                                                }
                                            }
                                            Err(e) if idx == 0 => {
                                                pool.record_fail(
                                                    dev_idx,
                                                    ForeignIfacePool::is_hard_down_io_error(&e),
                                                );
                                                first_send_failed = true;
                                                break;
                                            }
                                            Err(e) => {
                                                pool.record_fail(
                                                    dev_idx,
                                                    ForeignIfacePool::is_hard_down_io_error(&e),
                                                );
                                                if !pool.has_ready_slot()
                                                    && !self.has_healthy_tcp_only_fallback()
                                                    && let Some(ref l) = self.learner
                                                    && start_epoch.is_none_or(|ep| l.epoch() == ep)
                                                {
                                                    l.mark_fallback_down();
                                                }
                                                return Err(e);
                                            }
                                        }
                                    }
                                    if !first_send_failed {
                                        if let Some(ref l) = self.learner
                                            && start_epoch.is_none_or(|ep| l.epoch() == ep)
                                        {
                                            l.set_fallback_up(true);
                                        }
                                        bound_ok = true;
                                        break;
                                    }
                                }
                                Err(e) => {
                                    pool.record_fail(
                                        dev_idx,
                                        ForeignIfacePool::is_hard_down_desync_error(&e),
                                    );
                                }
                            }
                        }
                        if bound_ok {
                            return Ok(());
                        }
                        *self
                            .fallback_udp_sock
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = FallbackSlot::Unavailable;
                        fallback_failed = true;
                    }
                    FallbackSlot::TcpOnly | FallbackSlot::Unavailable => {}
                }
            }
        }

        // Only mark fallback down once ALL configured UDP fallback channels failed, there is no
        // healthy TCP-only `desync_fallback`, and WAN epoch has not changed while dialing.
        if !self.has_healthy_tcp_only_fallback()
            && (fallback_failed
                || (self.fallback_outbound.is_none() && self.foreign_pool.is_none()))
            && let Some(ref l) = self.learner
            && start_epoch.is_none_or(|ep| l.epoch() == ep)
        {
            l.mark_fallback_down();
        }
        if fallback_failed {
            self.stats.dpi_fallback.fetch_add(1, Ordering::Relaxed);
        }
        if self.has_healthy_tcp_only_fallback()
            && !self.counted_quic_rejected.swap(true, Ordering::AcqRel)
        {
            self.stats.quic_rejected.fetch_add(1, Ordering::Relaxed);
        }
        let sock = self.primary_send.lock().await;
        for dg in datagrams {
            sock.send_to(dg, self.dst).await?;
        }
        Ok(())
    }

    async fn execute_udp_action(&self, action: UdpIngressAction) -> io::Result<()> {
        match action {
            UdpIngressAction::Hold => {
                // `hold_deadline` was already armed under the `session` lock; wake `recv_from`
                // so it schedules the bounded flush timer if packet 2 never arrives.
                self.fallback_ready.notify_waiters();
                Ok(())
            }
            UdpIngressAction::SendDesync { plan, .. } => {
                let res = {
                    let mut sock = self.primary_send.lock().await;
                    execute_quic_plan_tokio(&mut sock, self.dst, &plan).await
                };
                if let Err(e) = res {
                    let kind = classify_desync_error(&e);
                    let mut sess = self.session.lock().await;
                    sess.record_failure(kind);
                    return Err(io::Error::other(e.to_string()));
                }
                if !self.counted_dpi.swap(true, Ordering::AcqRel) {
                    self.stats.ru_dpi.fetch_add(1, Ordering::Relaxed);
                }
                self.desync_sent.store(true, Ordering::Release);
                // Wake any concurrently parked `recv_from` so it arms `quic_reply_timeout`.
                self.fallback_ready.notify_waiters();
                Ok(())
            }
            UdpIngressAction::SendFallback { datagrams, .. } => {
                self.send_via_fallback(&datagrams).await
            }
            UdpIngressAction::Passthrough(bytes) => {
                let sock = self.primary_send.lock().await;
                sock.send_to(&bytes, self.dst).await?;
                Ok(())
            }
        }
    }
}

#[cfg(unix)]
impl PacketStream for DesyncUdpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let _tx_guard = self.inner.tx_order_lock.lock().await;
            let action = {
                let mut sess = self.inner.session.lock().await;
                let act = sess
                    .feed_client_datagram(data)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let mut hdl = self
                    .inner
                    .hold_deadline
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if matches!(act, UdpIngressAction::Hold) {
                    hdl.get_or_insert_with(|| {
                        tokio::time::Instant::now() + self.inner.quic_hold_timeout
                    });
                } else {
                    *hdl = None;
                }
                act
            };
            self.inner.execute_udp_action(action).await?;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut reply_deadline: Option<tokio::time::Instant> = None;
            loop {
                if let Some(ps) = self.inner.ready_fallback_stream() {
                    return ps.recv_from(buf).await;
                }
                if let Some(sock) = self.inner.ready_fallback_udp_sock() {
                    let (n, src) = sock.recv_from(buf).await?;
                    let norm_src = normalize_sockaddr(src);
                    if norm_src != self.inner.dst {
                        continue;
                    }
                    return Ok((n, TargetAddr::Ip(norm_src)));
                }
                let notified = self.inner.fallback_ready.notified();
                tokio::pin!(notified);
                // Register waiter before re-checking slots, hold deadline & `desync_sent` so no wakeup is lost.
                notified.as_mut().enable();
                if self.inner.ready_fallback_stream().is_some()
                    || self.inner.ready_fallback_udp_sock().is_some()
                {
                    continue;
                }
                let hold_dl = *self
                    .inner
                    .hold_deadline
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let track_timeout = self.inner.desync_sent.load(Ordering::Acquire)
                    && !self.inner.replied.load(Ordering::Acquire)
                    && !self.inner.timeout_recorded.load(Ordering::Acquire);
                let reply_dl = if track_timeout {
                    Some(*reply_deadline.get_or_insert_with(|| {
                        tokio::time::Instant::now() + self.inner.quic_reply_timeout
                    }))
                } else {
                    None
                };

                let next_timer: Option<(tokio::time::Instant, bool)> = match (hold_dl, reply_dl) {
                    (Some(h), Some(r)) => {
                        if h <= r {
                            Some((h, true))
                        } else {
                            Some((r, false))
                        }
                    }
                    (Some(h), None) => Some((h, true)),
                    (None, Some(r)) => Some((r, false)),
                    (None, None) => None,
                };

                if let Some((dl, is_hold)) = next_timer {
                    let timer_sleep = tokio::time::sleep_until(dl);
                    tokio::pin!(timer_sleep);
                    tokio::select! {
                        res = self.inner.primary_recv.recv_from(buf) => {
                            let (n, src) = res?;
                            let norm_src = normalize_sockaddr(src);
                            if norm_src != self.inner.dst {
                                continue;
                            }
                            self.inner.replied.store(true, Ordering::Release);
                            {
                                let mut sess = self.inner.session.lock().await;
                                sess.record_server_reply();
                            }
                            return Ok((n, TargetAddr::Ip(norm_src)));
                        }
                        _ = notified => {
                            continue;
                        }
                        _ = &mut timer_sleep => {
                            if is_hold {
                                let due = {
                                    let mut hdl = self
                                        .inner
                                        .hold_deadline
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if hdl.is_some_and(|t| tokio::time::Instant::now() >= t) {
                                        *hdl = None;
                                        true
                                    } else {
                                        false
                                    }
                                };
                                if due {
                                    // Spawn bounded flush task holding `tx_order_lock` so held pkt 1
                                    // strictly precedes any concurrent `send_to(pkt 2)` while
                                    // `recv_from` never stalls behind slow fallback dials.
                                    let inner = Arc::clone(&self.inner);
                                    let jh = tokio::spawn(async move {
                                        let _tx_guard = inner.tx_order_lock.lock().await;
                                        let flushed = {
                                            let mut sess = inner.session.lock().await;
                                            sess.flush_held().ok().flatten()
                                        };
                                        if let Some(action) = flushed {
                                            let _ = inner.execute_udp_action(action).await;
                                        }
                                    });
                                    let mut ft = self
                                        .flush_task
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if let Some(prev) = ft.replace(jh.abort_handle()) {
                                        prev.abort();
                                    }
                                }
                            } else if !self.inner.replied.load(Ordering::Acquire)
                                && !self.inner.timeout_recorded.swap(true, Ordering::AcqRel)
                            {
                                self.inner.stats.quic_rejected.fetch_add(1, Ordering::Relaxed);
                                let mut sess = self.inner.session.lock().await;
                                sess.record_failure(FailureKind::Timeout);
                            }
                            continue;
                        }
                    }
                } else {
                    tokio::select! {
                        res = self.inner.primary_recv.recv_from(buf) => {
                            let (n, src) = res?;
                            let norm_src = normalize_sockaddr(src);
                            if norm_src != self.inner.dst {
                                continue;
                            }
                            self.inner.replied.store(true, Ordering::Release);
                            {
                                let mut sess = self.inner.session.lock().await;
                                sess.record_server_reply();
                            }
                            return Ok((n, TargetAddr::Ip(norm_src)));
                        }
                        _ = notified => {
                            continue;
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_and_validates_desync_options() {
        let ob = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi".to_string(),
            preset: Some("auto".to_string()),
            ttl: Some(3),
            udp_mode: Some("auto".to_string()),
            ..Default::default()
        };
        let resolved = resolve_desync_options(&ob).unwrap();
        assert!(resolved.adaptive);
        assert!(resolved.quic_enabled);
        assert!(resolved.quic_adaptive);
        assert_eq!(resolved.tcp_config.fake_ttl, Some(3));

        // Rejects invalid ttl / max_buffer=0 / unknown preset
        let bad_ttl = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi".to_string(),
            ttl: Some(300),
            ..Default::default()
        };
        assert!(resolve_desync_options(&bad_ttl).is_err());

        let bad_buf = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi".to_string(),
            preset: Some("auto".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                max_buffer: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(resolve_desync_options(&bad_buf).is_err());

        let bad_preset = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi".to_string(),
            preset: Some("nonexistent-preset-xyz".to_string()),
            ..Default::default()
        };
        assert!(resolve_desync_options(&bad_preset).is_err());
    }

    #[test]
    fn projects_raw_profile_to_socket_safe() {
        let raw = preset_by_name("zapret-2").unwrap().tcp.unwrap();
        assert!(DesyncProfile::tcp("z2", "", raw.clone()).requires_raw());
        let safe = project_socket_safe_tcp(&raw);
        assert!(!DesyncProfile::tcp("z2-safe", "", safe.clone()).requires_raw());
        assert_eq!(safe.split_markers, raw.split_markers);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn desync_outbound_tcp_loopback_splits_and_relays() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0);
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .unwrap();
        });

        let ob_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-test".to_string(),
            preset: Some("split".to_string()),
            ..Default::default()
        };
        let ob = DesyncOutbound::from_config(&ob_cfg, DialOptions::default()).unwrap();
        let mut stream = ob.dial_tcp(&TargetAddr::Ip(addr)).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 200 OK"));
        srv.await.unwrap();
        assert!(ob.desync_status().is_some());
        ob.clear_desync_cache().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r1_h2_split_pq_client_hello_reassembles_across_flush_and_concurrent_read() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        assert!(!needs_more_tls_record_bytes(&[0x16, 0x99], 8192));
        assert!(needs_more_tls_record_bytes(&[0x16, 0x03, 0x01], 8192));

        let ch = awgm_desync::build_fake_tls_client_hello("pq.example.com", 1500).unwrap();
        assert!(ch.len() >= 1650);
        let split_at = 1360;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_len = ch.len();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // `tlsrec` splits one TLS record into two TLS records (+5 bytes header overhead).
            let mut got = Vec::new();
            let mut tmp = vec![0u8; 4096];
            while got.len() < expected_len + 5 {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&tmp[..n]);
            }
            assert!(
                got.len() == expected_len + 5,
                "expected tlsrec 2-record fragmentation (+5B header), got {} vs {}",
                got.len(),
                expected_len
            );
            // Send a valid minimal TLS 1.2 ServerHello so DesyncTcpDialer verifies the reply.
            let mut sh = vec![0x02, 0x00, 0x00, 0x26, 0x03, 0x03];
            sh.extend_from_slice(&[0xAA; 32]);
            sh.push(0x00);
            sh.extend_from_slice(&[0x13, 0x01, 0x00]);
            let mut rec = vec![0x16, 0x03, 0x03];
            rec.extend_from_slice(&(sh.len() as u16).to_be_bytes());
            rec.extend_from_slice(&sh);
            sock.write_all(&rec).await.unwrap();
        });

        let ob_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-tlsrec".to_string(),
            preset: Some("tlsrec".to_string()),
            ..Default::default()
        };
        let ob = DesyncOutbound::from_config(&ob_cfg, DialOptions::default()).unwrap();
        let mut stream = ob.dial_tcp(&TargetAddr::Ip(addr)).await.unwrap();

        // Reproduce `relay.rs` exact sequence: write_all(part1) -> flush() -> concurrent read + write_all(part2).
        stream.write_all(&ch[..split_at]).await.unwrap();
        stream.flush().await.unwrap();

        let (mut rd, mut wr) = tokio::io::split(stream);
        let read_task = tokio::spawn(async move {
            let mut out = Vec::new();
            rd.read_to_end(&mut out).await.unwrap();
            out
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        wr.write_all(&ch[split_at..]).await.unwrap();
        wr.flush().await.unwrap();
        let server_bytes = read_task.await.unwrap();
        assert!(server_bytes.starts_with(&[0x16, 0x03, 0x03]));
        srv.await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn r1_m1_m2_learner_isolation_fallback_status_and_v4_mapped_norm() {
        // M1: preset=auto without fallback connector must NOT advertise fallback.up == true
        let ob_no_fb = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-nofb".to_string(),
            preset: Some("auto".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                fallback_target: Some("ghost-target".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let d_no_fb = DesyncOutbound::from_config(&ob_no_fb, DialOptions::default()).unwrap();
        let st = d_no_fb.desync_status().unwrap();
        assert_eq!(st["quic_enabled"], true);
        assert_eq!(st["fallback"]["up"], false);
        assert!(st["fallback"]["target"].is_null());

        // M1: preset=auto + quic_desync=false disables quic_enabled & quic_adaptive cleanly
        let ob_no_quic = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-noquic".to_string(),
            preset: Some("auto".to_string()),
            quic_desync: Some(false),
            ..Default::default()
        };
        let r_no_quic = resolve_desync_options(&ob_no_quic).unwrap();
        assert!(!r_no_quic.quic_enabled);
        assert!(!r_no_quic.quic_adaptive);

        // M2: IPv4-mapped IPv6 SocketAddr normalizes to IPv4
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:443".parse().unwrap();
        let norm = normalize_sockaddr(mapped);
        assert_eq!(norm, "127.0.0.1:443".parse::<SocketAddr>().unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r2_m1_udp_send_to_wakes_parked_recv_from_to_arm_blackhole_timeout() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();

        let ob_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-udp-to".to_string(),
            preset: Some("split".to_string()),
            udp_mode: Some("fake".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                timeout: Some("200ms".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut ob = DesyncOutbound::from_config(&ob_cfg, DialOptions::default()).unwrap();
        ob.resolved.dialer_cfg.first_response_timeout = Duration::from_millis(120);

        let stream = Arc::new(ob.dial_udp(&TargetAddr::Ip(silent_addr)).await.unwrap());
        let st_recv = Arc::clone(&stream);
        let recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let _ = st_recv.recv_from(&mut buf).await;
        });
        // Let recv_from park BEFORE send_to (exact inbound startup race)
        tokio::time::sleep(Duration::from_millis(20)).await;

        let quic_init = awgm_desync::build_fake_quic_initial(
            awgm_desync::QuicVersion::V1,
            "quic.example.com",
            1200,
        )
        .unwrap();
        stream
            .send_to(&quic_init, &TargetAddr::Ip(silent_addr))
            .await
            .unwrap();

        // Wait up to 1.2s (first_response_timeout=120ms + slack) and assert Timeout failure recorded
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
        let mut failures = 0u64;
        while tokio::time::Instant::now() < deadline {
            failures = ob.quic_cache.snapshot().metrics.failures;
            if failures >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        recv_task.abort();
        assert!(
            failures >= 1,
            "expected parked recv_from to wake on desync_sent and record QUIC timeout failure"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r2_m2_l2_non_adaptive_fast_fallback_and_tcp_only_fallback_health() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct StubTcpOnlyOutbound {
            tag: String,
            hits: Arc<AtomicU64>,
            target_addr: SocketAddr,
        }

        impl Outbound for StubTcpOnlyOutbound {
            fn tag(&self) -> &str {
                &self.tag
            }
            fn kind(&self) -> &'static str {
                "StubTcp"
            }
            fn supports_udp(&self) -> bool {
                false
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                let addr = self.target_addr;
                let hits = Arc::clone(&self.hits);
                Box::pin(async move {
                    hits.fetch_add(1, Ordering::Relaxed);
                    let s = tokio::net::TcpStream::connect(addr).await?;
                    Ok(Box::new(s) as ProxyStream)
                })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async { bail!("stub outbound is TCP-only") })
            }
        }

        // Fallback echo server vs primary server (which must NOT be contacted when target is in backoff)
        let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_srv = tokio::spawn(async move {
            let (mut s, _) = fb_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            assert!(n > 0);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nFB")
                .await
                .unwrap();
        });

        let primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = primary_listener.local_addr().unwrap();
        let primary_accepted = Arc::new(AtomicBool::new(false));
        let primary_accepted_srv = Arc::clone(&primary_accepted);
        let primary_srv = tokio::spawn(async move {
            if let Ok((_s, _)) = primary_listener.accept().await {
                primary_accepted_srv.store(true, Ordering::Relaxed);
            }
        });

        let fb_hits = Arc::new(AtomicU64::new(0));
        let mut reg_map: std::collections::HashMap<String, Arc<dyn Outbound>> =
            std::collections::HashMap::new();
        reg_map.insert(
            "tcp-only-fb".to_string(),
            Arc::new(StubTcpOnlyOutbound {
                tag: "tcp-only-fb".to_string(),
                hits: Arc::clone(&fb_hits),
                target_addr: fb_addr,
            }),
        );
        let registry = Arc::new(std::sync::RwLock::new(reg_map));

        // Non-adaptive pinned preset with desync_fallback
        let ob_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-pinned-fb".to_string(),
            preset: Some("split".to_string()),
            desync_fallback: Some("tcp-only-fb".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                max_attempts: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ob = DesyncOutbound::from_config_with_fallback(
            &ob_cfg,
            DialOptions::default(),
            Some(DetourTarget {
                tag: "tcp-only-fb".to_string(),
                registry: Arc::clone(&registry),
            }),
        )
        .unwrap();

        // Force primary target into cache backoff so peek_candidates recommends fallback
        let hint = TargetHint::host_and_ip(
            "backoff.example.com",
            primary_addr.ip(),
            primary_addr.port(),
        );
        let picked = ob.tcp_cache.select_candidates(&hint);
        let pid = picked.candidates[0].clone();
        for _ in 0..4 {
            ob.tcp_cache.record_failure(&hint, &pid, FailureKind::Reset);
        }
        assert!(ob.tcp_cache.peek_candidates(&hint).fallback_recommended);

        let target = TargetAddr::Ip(primary_addr);
        let mut stream = ob.dial_tcp(&target).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: backoff.example.com\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        fb_srv.await.unwrap();
        primary_srv.abort();

        assert!(
            resp.ends_with(b"FB"),
            "expected fast fallback response, got {:?}",
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(fb_hits.load(Ordering::Relaxed), 1);
        assert!(
            !primary_accepted.load(Ordering::Relaxed),
            "primary should be bypassed on non-adaptive backoff fast-path"
        );

        // L2: adaptive outbound with TCP-only fallback must NOT mark fallback down on UDP fallback path
        let ad_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-auto-tcponly".to_string(),
            preset: Some("auto".to_string()),
            desync_fallback: Some("tcp-only-fb".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                fallback_while_learning: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ad_ob = DesyncOutbound::from_config_with_fallback(
            &ad_cfg,
            DialOptions::default(),
            Some(DetourTarget {
                tag: "tcp-only-fb".to_string(),
                registry: Arc::clone(&registry),
            }),
        )
        .unwrap();
        let learner = ad_ob.learner.as_ref().unwrap();
        learner.set_fallback_up(true);
        let udp_sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_sink.local_addr().unwrap();
        let udp_stream = ad_ob.dial_udp(&TargetAddr::Ip(udp_addr)).await.unwrap();
        let quic_init = awgm_desync::build_fake_quic_initial(
            awgm_desync::QuicVersion::V1,
            "quic-tcponly.example.com",
            1200,
        )
        .unwrap();
        udp_stream
            .send_to(&quic_init, &TargetAddr::Ip(udp_addr))
            .await
            .unwrap();
        assert!(
            learner.card_snapshot(16).fallback.up,
            "TCP-only fallback outbound must not mark shared fallback health down on UDP traffic"
        );
    }

    #[test]
    fn r3_m1_m2_m4_l1_route_token_strategy_layering_fractional_durations_and_quic_default() {
        // M1: Long adaptive.network_id (>=35 chars) must still change normalized route token on WAN change
        let long_id = "wan-pppoe-isp-subscriber-uuid-1234567890abcdef".to_string();
        let ob_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-long-net".to_string(),
            preset: Some("auto".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                network_id: Some(long_id),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ob = DesyncOutbound::from_config(&ob_cfg, DialOptions::default()).unwrap();
        let tok0 = ob.tcp_cache.snapshot().route_token;
        let epoch0 = ob.learner.as_ref().unwrap().card_snapshot(8).epoch;
        ob.on_network_change();
        let tok1 = ob.tcp_cache.snapshot().route_token;
        let epoch1 = ob.learner.as_ref().unwrap().card_snapshot(8).epoch;
        assert_ne!(
            tok0, tok1,
            "long network_id must not collapse route_token generations"
        );
        assert!(
            epoch1 > epoch0,
            "learner epoch must bump on WAN change even with long network_id"
        );

        // M2: preset -> strategy -> explicit fields layering preserves unset preset parameters
        let layered_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-layered".to_string(),
            preset: Some("tlsrec".to_string()),
            strategy: Some("delay=5ms".to_string()),
            ..Default::default()
        };
        let layered = resolve_desync_options(&layered_cfg).unwrap();
        assert_eq!(layered.tcp_config.mode, TcpDesyncMode::TlsRec);
        assert_eq!(layered.tcp_config.delay_ms, 5);

        // M4: Go fractional durations and sub-millisecond units
        assert_eq!(
            parse_go_duration_strict("1.5s", "t").unwrap(),
            Duration::from_millis(1500)
        );
        assert_eq!(
            parse_go_duration_strict("0.5h", "t").unwrap(),
            Duration::from_secs(1800)
        );
        assert_eq!(
            parse_go_duration_strict(".5s", "t").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(
            parse_go_duration_strict("250us", "t").unwrap(),
            Duration::from_micros(250)
        );
        assert_eq!(
            parse_go_duration_strict("250µs", "t").unwrap(),
            Duration::from_micros(250)
        );
        assert_eq!(
            parse_go_duration_strict("100ns", "t").unwrap(),
            Duration::from_nanos(100)
        );
        assert_eq!(
            parse_go_duration_strict("1m30.5s", "t").unwrap(),
            Duration::from_millis(90_500)
        );
        assert!(parse_go_duration_strict("-1s", "t").is_err());
        assert!(parse_go_duration_strict("1.2.3s", "t").is_err());
        assert!(parse_go_duration_strict(".s", "t").is_err());

        // L1: quic_desync=true without explicit udp_mode activates real QUIC transform, not passthrough
        let pinned_quic = resolve_desync_options(&OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-q1".to_string(),
            preset: Some("split".to_string()),
            quic_desync: Some(true),
            ..Default::default()
        })
        .unwrap();
        assert!(pinned_quic.quic_enabled);
        assert_eq!(pinned_quic.quic_config.fake_kind, QuicFakeKind::Generic);
        assert_eq!(pinned_quic.quic_config.repeats, 2);

        let auto_quic = resolve_desync_options(&OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-q2".to_string(),
            preset: Some("split".to_string()),
            auto_tune: Some(true),
            quic_desync: Some(true),
            ..Default::default()
        })
        .unwrap();
        assert!(auto_quic.quic_enabled);
        assert!(auto_quic.quic_adaptive);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r3_h1_udp_fallback_latched_once_and_does_not_block_recv() {
        struct SlowFailingUdpFallback {
            attempts: Arc<AtomicU64>,
        }

        impl Outbound for SlowFailingUdpFallback {
            fn tag(&self) -> &str {
                "slow-fail-fb"
            }
            fn kind(&self) -> &'static str {
                "SlowFail"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async { bail!("tcp unused") })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                let attempts = Arc::clone(&self.attempts);
                Box::pin(async move {
                    attempts.fetch_add(1, Ordering::AcqRel);
                    tokio::time::sleep(Duration::from_millis(180)).await;
                    bail!("simulated fallback dial failure")
                })
            }
        }

        let attempts = Arc::new(AtomicU64::new(0));
        let mut reg_map: std::collections::HashMap<String, Arc<dyn Outbound>> =
            std::collections::HashMap::new();
        reg_map.insert(
            "slow-fail-fb".to_string(),
            Arc::new(SlowFailingUdpFallback {
                attempts: Arc::clone(&attempts),
            }),
        );
        let registry = Arc::new(std::sync::RwLock::new(reg_map));

        let remote = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let remote_addr = remote.local_addr().unwrap();

        let ob_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-udp-h1".to_string(),
            preset: Some("auto".to_string()),
            desync_fallback: Some("slow-fail-fb".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                fallback_while_learning: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ob = DesyncOutbound::from_config_with_fallback(
            &ob_cfg,
            DialOptions::default(),
            Some(DetourTarget {
                tag: "slow-fail-fb".to_string(),
                registry: Arc::clone(&registry),
            }),
        )
        .unwrap();
        let learner = ob.learner.clone().unwrap();
        learner.set_fallback_up(true);

        // Construct DesyncUdpStream directly so we know its local_addr and can prove `recv_from`
        // is NOT blocked while `send_to` is parked inside `SlowFailingUdpFallback::dial_udp().await`.
        let p_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        p_std.set_nonblocking(true).unwrap();
        let client_addr = p_std.local_addr().unwrap();
        let p_send_std = p_std.try_clone().unwrap();
        let stream = Arc::new(DesyncUdpStream {
            inner: Arc::new(DesyncUdpInner {
                primary_recv: tokio::net::UdpSocket::from_std(p_std).unwrap(),
                primary_send: AsyncMutex::new(tokio::net::UdpSocket::from_std(p_send_std).unwrap()),
                dst: remote_addr,
                target: TargetAddr::Ip(remote_addr),
                tx_order_lock: AsyncMutex::new(()),
                session: AsyncMutex::new(DesyncUdpSession::new(
                    remote_addr,
                    TargetHint::ip(remote_addr.ip(), remote_addr.port()),
                    Arc::clone(&ob.quic_cache),
                    Some(learner),
                )),
                learner: ob.learner.clone(),
                fallback_outbound: ob.fallback_outbound.clone(),
                foreign_pool: None,
                stats: Arc::clone(&ob.stats),
                routing_mark: None,
                quic_reply_timeout: Duration::from_secs(3),
                quic_hold_timeout: QUIC_INITIAL_HOLD_TIMEOUT,
                desync_sent: AtomicBool::new(false),
                replied: AtomicBool::new(false),
                timeout_recorded: AtomicBool::new(false),
                counted_dpi: AtomicBool::new(false),
                counted_foreign: AtomicBool::new(false),
                counted_quic_rejected: AtomicBool::new(false),
                hold_deadline: std::sync::Mutex::new(None),
                fallback_init_lock: AsyncMutex::new(()),
                fallback_stream: std::sync::Mutex::new(FallbackSlot::Uninit),
                fallback_udp_sock: std::sync::Mutex::new(FallbackSlot::Uninit),
                fallback_udp_dev_idx: std::sync::Mutex::new(None),
                fallback_ready: tokio::sync::Notify::new(),
            }),
            flush_task: std::sync::Mutex::new(None),
        });

        let quic_init = awgm_desync::build_fake_quic_initial(
            awgm_desync::QuicVersion::V1,
            "slowfb.example.com",
            1200,
        )
        .unwrap();

        // Start send_to (sleeps 180ms inside fallback dial_udp), then verify recv_from returns
        // IMMEDIATELY (<80ms) while dial_udp is still in flight.
        let st_send = Arc::clone(&stream);
        let first_send = tokio::spawn(async move {
            st_send
                .send_to(&quic_init, &TargetAddr::Ip(remote_addr))
                .await
                .unwrap();
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(attempts.load(Ordering::Acquire), 1);

        let recv_t0 = tokio::time::Instant::now();
        remote.send_to(b"OK-PRIMARY", client_addr).await.unwrap();
        let mut cbuf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_millis(80), stream.recv_from(&mut cbuf))
            .await
            .expect("recv_from must NOT block while send_via_fallback awaits dial_udp")
            .unwrap();
        assert_eq!(&cbuf[..n], b"OK-PRIMARY");
        assert!(recv_t0.elapsed() < Duration::from_millis(80));

        // Wait for fallback dial to fail and packet 1 to fall through to primary_send
        first_send.await.unwrap();

        // Subsequent 3 packets on this same flow MUST NOT retry slow dial_udp (latched Unavailable)
        let t0 = tokio::time::Instant::now();
        for _ in 0..3 {
            stream
                .send_to(b"followup-quic-packet", &TargetAddr::Ip(remote_addr))
                .await
                .unwrap();
        }
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "subsequent packets should bypass latched Unavailable fallback immediately"
        );
        assert_eq!(
            attempts.load(Ordering::Acquire),
            1,
            "failed UDP fallback must be dialed at most once per UDP session"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r3_m3_udp_held_partial_pq_quic_initial_flushes_on_timeout() {
        // Build a synthetic fragmented QUIC Initial carrying only the first 40 bytes of a TLS
        // ClientHello CRYPTO frame so QuicCryptoReassembler holds waiting for packet 2.
        let hs = awgm_desync::build_fake_tls_handshake("pq-hold.example.com", 512).unwrap();
        let mut partial_plain = Vec::new();
        partial_plain.push(0x06); // CRYPTO frame
        awgm_desync::write_varint(&mut partial_plain, 0).unwrap();
        awgm_desync::write_varint(&mut partial_plain, 40).unwrap();
        partial_plain.extend_from_slice(&hs[..40]);
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let pkt1 = awgm_desync::seal_quic_initial(
            awgm_desync::QuicVersion::V1,
            &dcid,
            &[],
            &[],
            0,
            &partial_plain,
            1200,
        )
        .unwrap();

        let remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = remote.local_addr().unwrap();

        let ob_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-hold-flush".to_string(),
            preset: Some("split".to_string()),
            udp_mode: Some("fake".to_string()),
            ..Default::default()
        };
        let ob = DesyncOutbound::from_config(&ob_cfg, DialOptions::default()).unwrap();
        let stream = Arc::new(ob.dial_udp(&TargetAddr::Ip(remote_addr)).await.unwrap());

        let st_recv = Arc::clone(&stream);
        let recv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let _ = st_recv.recv_from(&mut buf).await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;

        // Send ONLY packet 1 (enters UdpIngressAction::Hold); recv_from must flush it after ~75ms
        stream
            .send_to(&pkt1, &TargetAddr::Ip(remote_addr))
            .await
            .unwrap();

        let mut rbuf = [0u8; 2048];
        let received =
            tokio::time::timeout(Duration::from_millis(400), remote.recv_from(&mut rbuf))
                .await
                .expect("held partial PQ QUIC Initial must flush after hold timeout")
                .unwrap();
        recv_task.abort();
        assert!(received.0 >= 1200);
    }

    #[test]
    fn r4_m2_nit2_quic_overrides_under_auto_quic_order_and_whitespace_bind_interface() {
        // M2-a: explicit QUIC fields under preset=auto override quic_adaptive instead of being discarded
        let auto_split = resolve_desync_options(&OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-auto-qsplit".to_string(),
            preset: Some("auto".to_string()),
            quic_split_pos: Some("sni+1".to_string()),
            quic_order: Some("reverse".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert!(auto_split.quic_enabled);
        assert!(!auto_split.quic_adaptive);
        assert_eq!(auto_split.quic_config.order, QuicFrameOrder::Reverse);
        assert!(!auto_split.quic_config.split_markers.is_empty());

        let auto_rep = resolve_desync_options(&OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-auto-qrep".to_string(),
            preset: Some("auto".to_string()),
            quic_repeats: Some(4),
            udp_ttl: Some(3),
            ..Default::default()
        })
        .unwrap();
        assert!(auto_rep.quic_enabled);
        assert!(!auto_rep.quic_adaptive);
        assert_eq!(auto_rep.quic_config.repeats, 4);
        assert_eq!(auto_rep.quic_config.fake_ttl, Some(3));

        // M2-b: quic_order alone enables QUIC without injecting fake packets
        let order_only = resolve_desync_options(&OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-qord".to_string(),
            preset: Some("split".to_string()),
            quic_desync: Some(true),
            quic_order: Some("reverse".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert!(order_only.quic_enabled);
        assert!(!order_only.quic_adaptive);
        assert_eq!(order_only.quic_config.order, QuicFrameOrder::Reverse);
        assert_eq!(order_only.quic_config.fake_kind, QuicFakeKind::None);
        assert_eq!(order_only.quic_config.repeats, 0);

        // Nit 2: whitespace-only dial_opts.bind_interface normalizes cleanly to None
        let ob_ws = DesyncOutbound::from_config(
            &OutboundConfig {
                outbound_type: "desync".to_string(),
                tag: "dpi-ws".to_string(),
                preset: Some("split".to_string()),
                ..Default::default()
            },
            DialOptions {
                bind_interface: Some("   ".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(ob_ws.dial_opts.bind_interface.is_none());
        assert!(ob_ws.resolved.dialer_cfg.bind_dev.is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r4_l4_tcp_prefers_desync_fallback_ahead_of_foreign_interface() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct RecordingFallbackOutbound {
            hits: Arc<AtomicU64>,
            addr: SocketAddr,
        }

        impl Outbound for RecordingFallbackOutbound {
            fn tag(&self) -> &str {
                "named-fb"
            }
            fn kind(&self) -> &'static str {
                "Stub"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                let hits = Arc::clone(&self.hits);
                let addr = self.addr;
                Box::pin(async move {
                    hits.fetch_add(1, Ordering::AcqRel);
                    let s = tokio::net::TcpStream::connect(addr).await?;
                    Ok(Box::new(s) as ProxyStream)
                })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async { bail!("udp unused") })
            }
        }

        let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_srv = tokio::spawn(async move {
            let (mut s, _) = fb_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nNAMED")
                .await
                .unwrap();
        });

        let hits = Arc::new(AtomicU64::new(0));
        let mut reg_map: std::collections::HashMap<String, Arc<dyn Outbound>> =
            std::collections::HashMap::new();
        reg_map.insert(
            "named-fb".to_string(),
            Arc::new(RecordingFallbackOutbound {
                hits: Arc::clone(&hits),
                addr: fb_addr,
            }),
        );
        let registry = Arc::new(std::sync::RwLock::new(reg_map));

        // Configure BOTH desync_fallback AND foreign_interface (a nonexistent iface so any
        // precedence inversion toward foreign_interface would fail or poison fallback health).
        let ob_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-both-fb".to_string(),
            preset: Some("auto".to_string()),
            desync_fallback: Some("named-fb".to_string()),
            foreign_interface: Some("no-such-if0".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                fallback_while_learning: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ob = DesyncOutbound::from_config_with_fallback(
            &ob_cfg,
            DialOptions::default(),
            Some(DetourTarget {
                tag: "named-fb".to_string(),
                registry,
            }),
        )
        .unwrap();

        let dummy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dummy_addr = dummy_listener.local_addr().unwrap();
        let mut stream = ob.dial_tcp(&TargetAddr::Ip(dummy_addr)).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: bothfb.example.com\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        fb_srv.await.unwrap();

        assert!(resp.ends_with(b"NAMED"));
        assert_eq!(hits.load(Ordering::Acquire), 1);
        assert!(
            ob.learner.as_ref().unwrap().fallback_status().up,
            "named desync_fallback must be tried before foreign_interface on TCP too"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r5_m1_m2_l1_rescue_cooldown_epoch_guard_and_udp_mode_off() {
        use tokio::io::AsyncWriteExt;

        // L1: explicit udp_mode="off" / "none" stays disabled even when udp_repeats/quic_order are populated
        let off_cfg = resolve_desync_options(&OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-udpoff".to_string(),
            preset: Some("auto".to_string()),
            udp_mode: Some("off".to_string()),
            udp_repeats: Some(3),
            quic_split_pos: Some("sni+1".to_string()),
            quic_order: Some("reverse".to_string()),
            ..Default::default()
        })
        .unwrap();
        assert!(!off_cfg.quic_enabled);
        assert!(!off_cfg.quic_adaptive);
        assert_eq!(off_cfg.quic_config.fake_kind, QuicFakeKind::None);
        assert_eq!(off_cfg.quic_config.repeats, 0);

        // M1: when fallback is marked down (in cooldown), failed direct TCP desync must NOT re-dial
        // the known-dead desync_fallback on rescue!
        struct CountingFailOutbound {
            dials: Arc<AtomicU64>,
        }
        impl Outbound for CountingFailOutbound {
            fn tag(&self) -> &str {
                "dead-fb"
            }
            fn kind(&self) -> &'static str {
                "Stub"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                let dials = Arc::clone(&self.dials);
                Box::pin(async move {
                    dials.fetch_add(1, Ordering::AcqRel);
                    bail!("dead fallback")
                })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async { bail!("dead udp fallback") })
            }
        }

        let dials = Arc::new(AtomicU64::new(0));
        let mut reg_map: std::collections::HashMap<String, Arc<dyn Outbound>> =
            std::collections::HashMap::new();
        reg_map.insert(
            "dead-fb".to_string(),
            Arc::new(CountingFailOutbound {
                dials: Arc::clone(&dials),
            }),
        );
        let registry = Arc::new(std::sync::RwLock::new(reg_map));

        // Closed TCP port that immediately rejects connections so direct desync fails quickly
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let ob = DesyncOutbound::from_config_with_fallback(
            &OutboundConfig {
                outbound_type: "desync".to_string(),
                tag: "dpi-r5-m1".to_string(),
                preset: Some("auto".to_string()),
                desync_fallback: Some("dead-fb".to_string()),
                adaptive: Some(DesyncAdaptiveConfig {
                    max_attempts: Some(1),
                    timeout: Some("200ms".to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            DialOptions::default(),
            Some(DetourTarget {
                tag: "dead-fb".to_string(),
                registry,
            }),
        )
        .unwrap();
        let learner = ob.learner.as_ref().unwrap();
        learner.mark_fallback_down();
        assert!(!learner.fallback_status().up);

        let mut s = ob.dial_tcp(&TargetAddr::Ip(closed_addr)).await.unwrap();
        let _ = s
            .write_all(b"GET / HTTP/1.1\r\nHost: cooldown.example.com\r\n\r\n")
            .await;
        let _ = s.flush().await;
        assert_eq!(
            dials.load(Ordering::Acquire),
            0,
            "TCP rescue must skip known-down fallback during cooldown"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn udp_fallback_first_send_failure_falls_through_to_primary_without_latching_broken_slot()
    {
        struct SendFailPacketStream {
            send_attempts: Arc<AtomicU64>,
        }
        impl PacketStream for SendFailPacketStream {
            fn send_to<'a>(
                &'a self,
                _data: &'a [u8],
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<usize>> {
                Box::pin(async move {
                    self.send_attempts.fetch_add(1, Ordering::AcqRel);
                    Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        "simulated ENETUNREACH on bound fallback interface",
                    ))
                })
            }

            fn recv_from<'a>(
                &'a self,
                _buf: &'a mut [u8],
            ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
                Box::pin(async move { std::future::pending().await })
            }
        }

        struct DialOkSendFailUdpOutbound {
            dials: Arc<AtomicU64>,
            send_attempts: Arc<AtomicU64>,
        }
        impl Outbound for DialOkSendFailUdpOutbound {
            fn tag(&self) -> &str {
                "send-fail-fb"
            }
            fn kind(&self) -> &'static str {
                "Mock"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async { Err(anyhow!("unused")) })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async move {
                    self.dials.fetch_add(1, Ordering::AcqRel);
                    Ok(Box::new(SendFailPacketStream {
                        send_attempts: Arc::clone(&self.send_attempts),
                    }) as Box<dyn PacketStream>)
                })
            }
        }

        let dials = Arc::new(AtomicU64::new(0));
        let send_attempts = Arc::new(AtomicU64::new(0));
        let mut reg_map: std::collections::HashMap<String, Arc<dyn Outbound>> =
            std::collections::HashMap::new();
        reg_map.insert(
            "send-fail-fb".to_string(),
            Arc::new(DialOkSendFailUdpOutbound {
                dials: Arc::clone(&dials),
                send_attempts: Arc::clone(&send_attempts),
            }),
        );
        let registry = Arc::new(std::sync::RwLock::new(reg_map));

        let quic_init = awgm_desync::build_fake_quic_initial(
            awgm_desync::QuicVersion::V1,
            "udp-fallthrough.example.com",
            1200,
        )
        .unwrap();

        // Real local UDP echo server to verify primary_send delivery (both initial and follow-up)
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let expected_init = quic_init.clone();
        let srv_task = tokio::spawn(async move {
            let mut rbuf = vec![0u8; 2048];
            // Match exact `quic_init` bytes so a concurrent BackgroundLearner QUIC probe cannot
            // steal `peer` ahead of the fallback-to-primary fallthrough packet.
            let peer = loop {
                let (n, p) = server.recv_from(&mut rbuf).await.unwrap();
                if &rbuf[..n] == expected_init.as_slice() {
                    break p;
                }
            };
            server.send_to(b"quic-server-reply-ok", peer).await.unwrap();
            // Ignore any concurrent BackgroundLearner QUIC probe from another ephemeral port.
            loop {
                let (n2, peer2) = server.recv_from(&mut rbuf).await.unwrap();
                if peer2 == peer {
                    assert_eq!(&rbuf[..n2], b"followup-udp");
                    break;
                }
            }
        });

        let ob = DesyncOutbound::from_config_with_fallback(
            &OutboundConfig {
                outbound_type: "desync".to_string(),
                tag: "dpi-udp-fb-fallthrough".to_string(),
                preset: Some("auto".to_string()),
                quic_desync: Some(true),
                desync_fallback: Some("send-fail-fb".to_string()),
                adaptive: Some(DesyncAdaptiveConfig {
                    fallback_while_learning: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            },
            DialOptions::default(),
            Some(DetourTarget {
                tag: "send-fail-fb".to_string(),
                registry,
            }),
        )
        .unwrap();
        let learner = ob.learner.as_ref().unwrap();
        learner.set_fallback_up(true);

        let stream = ob.dial_udp(&TargetAddr::Ip(server_addr)).await.unwrap();

        // First send_to hits SendFailPacketStream -> must fall through to primary_send cleanly!
        stream
            .send_to(&quic_init, &TargetAddr::Ip(server_addr))
            .await
            .expect("first send_to error on fallback must fall through to primary_send");
        assert_eq!(dials.load(Ordering::Acquire), 1);
        assert_eq!(send_attempts.load(Ordering::Acquire), 1);
        assert!(
            !learner.fallback_status().up,
            "failed UDP fallback send_to must mark fallback down"
        );

        // recv_from must NOT be parked on the broken fallback stream; it receives from primary_recv!
        let mut rbuf = [0u8; 256];
        let (rn, from) = tokio::time::timeout(Duration::from_secs(2), stream.recv_from(&mut rbuf))
            .await
            .expect("recv_from must not stall on dead fallback slot")
            .unwrap();
        assert_eq!(&rbuf[..rn], b"quic-server-reply-ok");
        assert_eq!(from, TargetAddr::Ip(server_addr));

        // Second packet on the same flow must NOT re-dial or re-hit the latched-Unavailable fallback
        stream
            .send_to(b"followup-udp", &TargetAddr::Ip(server_addr))
            .await
            .unwrap();
        assert_eq!(dials.load(Ordering::Acquire), 1);
        assert_eq!(send_attempts.load(Ordering::Acquire), 1);

        srv_task.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn udp_fallback_partial_multi_datagram_failure_latches_ready_and_delivers_reply_without_duplicating_on_primary()
     {
        struct SecondSendFailStream {
            sent: Arc<AtomicU64>,
            reply_rx: AsyncMutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
            reply_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
            remote_addr: SocketAddr,
        }
        impl PacketStream for SecondSendFailStream {
            fn send_to<'a>(
                &'a self,
                _data: &'a [u8],
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<usize>> {
                Box::pin(async move {
                    let prev = self.sent.fetch_add(1, Ordering::AcqRel);
                    if prev == 0 {
                        let _ = self.reply_tx.send(b"reply-to-dg0".to_vec()).await;
                        Ok(4)
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "simulated second-datagram failure",
                        ))
                    }
                })
            }

            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
                Box::pin(async move {
                    let mut rx = self.reply_rx.lock().await;
                    let pkt = rx
                        .recv()
                        .await
                        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))?;
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok((n, TargetAddr::Ip(self.remote_addr)))
                })
            }
        }

        struct PartialFailOutbound {
            sent: Arc<AtomicU64>,
            remote_addr: SocketAddr,
        }
        impl Outbound for PartialFailOutbound {
            fn tag(&self) -> &str {
                "partial-fb"
            }
            fn kind(&self) -> &'static str {
                "Mock"
            }
            fn supports_udp(&self) -> bool {
                true
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async { Err(anyhow!("unused")) })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async move {
                    let (tx, rx) = tokio::sync::mpsc::channel(4);
                    Ok(Box::new(SecondSendFailStream {
                        sent: Arc::clone(&self.sent),
                        reply_rx: AsyncMutex::new(rx),
                        reply_tx: tx,
                        remote_addr: self.remote_addr,
                    }) as Box<dyn PacketStream>)
                })
            }
        }

        let primary_sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = primary_sink.local_addr().unwrap();
        let sent = Arc::new(AtomicU64::new(0));

        let mut reg_map: std::collections::HashMap<String, Arc<dyn Outbound>> =
            std::collections::HashMap::new();
        reg_map.insert(
            "partial-fb".to_string(),
            Arc::new(PartialFailOutbound {
                sent: Arc::clone(&sent),
                remote_addr,
            }),
        );
        let registry = Arc::new(std::sync::RwLock::new(reg_map));

        let ob = DesyncOutbound::from_config_with_fallback(
            &OutboundConfig {
                outbound_type: "desync".to_string(),
                tag: "dpi-udp-partial".to_string(),
                preset: Some("auto".to_string()),
                quic_desync: Some(true),
                desync_fallback: Some("partial-fb".to_string()),
                ..Default::default()
            },
            DialOptions::default(),
            Some(DetourTarget {
                tag: "partial-fb".to_string(),
                registry: Arc::clone(&registry),
            }),
        )
        .unwrap();
        let learner = ob.learner.clone().unwrap();
        learner.set_fallback_up(true);

        let p_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        p_std.set_nonblocking(true).unwrap();
        let p_send_std = p_std.try_clone().unwrap();
        let stream = Arc::new(DesyncUdpStream {
            inner: Arc::new(DesyncUdpInner {
                primary_recv: tokio::net::UdpSocket::from_std(p_std).unwrap(),
                primary_send: AsyncMutex::new(tokio::net::UdpSocket::from_std(p_send_std).unwrap()),
                dst: remote_addr,
                target: TargetAddr::Ip(remote_addr),
                tx_order_lock: AsyncMutex::new(()),
                session: AsyncMutex::new(DesyncUdpSession::new(
                    remote_addr,
                    TargetHint::ip(remote_addr.ip(), remote_addr.port()),
                    Arc::clone(&ob.quic_cache),
                    Some(Arc::clone(&learner)),
                )),
                learner: Some(Arc::clone(&learner)),
                fallback_outbound: Some(DetourTarget {
                    tag: "partial-fb".to_string(),
                    registry,
                }),
                foreign_pool: None,
                stats: Arc::clone(&ob.stats),
                routing_mark: None,
                quic_reply_timeout: Duration::from_secs(2),
                quic_hold_timeout: Duration::from_millis(50),
                desync_sent: AtomicBool::new(false),
                replied: AtomicBool::new(false),
                timeout_recorded: AtomicBool::new(false),
                counted_dpi: AtomicBool::new(false),
                counted_foreign: AtomicBool::new(false),
                counted_quic_rejected: AtomicBool::new(false),
                hold_deadline: std::sync::Mutex::new(None),
                fallback_init_lock: AsyncMutex::new(()),
                fallback_stream: std::sync::Mutex::new(FallbackSlot::Uninit),
                fallback_udp_sock: std::sync::Mutex::new(FallbackSlot::Uninit),
                fallback_udp_dev_idx: std::sync::Mutex::new(None),
                fallback_ready: tokio::sync::Notify::new(),
            }),
            flush_task: std::sync::Mutex::new(None),
        });

        // Empty datagrams guard must be a no-op without latching fallback or altering health
        stream.inner.send_via_fallback(&[]).await.unwrap();
        assert_eq!(sent.load(Ordering::Acquire), 0);
        assert!(stream.inner.ready_fallback_stream().is_none());

        // Start recv_from concurrently before partial multi-datagram fallback send
        let recv_stream = Arc::clone(&stream);
        let recv_task = tokio::spawn(async move {
            let mut rbuf = [0u8; 128];
            let (n, from) = recv_stream.recv_from(&mut rbuf).await.unwrap();
            (rbuf[..n].to_vec(), from)
        });
        tokio::task::yield_now().await;

        let err = stream
            .inner
            .send_via_fallback(&[b"dg0!".to_vec(), b"dg1!".to_vec()])
            .await
            .expect_err("dg1 failure must propagate Err");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(sent.load(Ordering::Acquire), 2);
        assert!(
            !learner.fallback_status().up,
            "partial fallback failure must mark fallback down"
        );
        assert!(
            stream.inner.ready_fallback_stream().is_some(),
            "dg0 was already sent; fallback slot must stay Ready for replies"
        );

        // recv_from must collect the reply to dg0 from the latched fallback PacketStream
        let (reply_bytes, from) = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .expect("recv_from must wake and return dg0 reply")
            .unwrap();
        assert_eq!(reply_bytes, b"reply-to-dg0");
        assert_eq!(from, TargetAddr::Ip(remote_addr));

        // Primary socket must NOT have received a duplicate dg0
        let mut pbuf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(80), primary_sink.recv_from(&mut pbuf),)
                .await
                .is_err(),
            "primary_send must not duplicate dg0 after partial fallback send"
        );
    }

    #[test]
    fn raw_capable_outbound_initializes_pinned_raw_presets_and_adaptive_catalog() {
        // Pinned raw presets (`zapret-2`, `hostfakesplit`, `zapret-63` autottl) must initialize
        // cleanly when `raw_capable = true`, keep `require_non_raw == false`, and retain raw profiles.
        for preset in [
            "zapret-2",
            "zapret-22",
            "zapret-63",
            "hostfakesplit",
            "disorder",
        ] {
            let ob = OutboundConfig {
                outbound_type: "desync".to_string(),
                tag: format!("ds-{preset}"),
                preset: Some(preset.to_string()),
                ..Default::default()
            };
            let raw_ob = DesyncOutbound::from_config_with_fallback_and_raw_cap(
                &ob,
                DialOptions::default(),
                None,
                true,
            )
            .unwrap_or_else(|e| panic!("raw_capable=true failed for pinned {preset}: {e:#}"));
            assert!(
                !raw_ob.tcp_cache.config().require_non_raw,
                "raw_capable=true must clear cache require_non_raw for {preset}"
            );
            let prof = raw_ob
                .tcp_cache
                .catalog()
                .get(preset)
                .expect("pinned preset in catalog");
            assert!(
                prof.requires_raw(),
                "pinned {preset} must remain raw when raw_capable=true"
            );

            // When raw_capable = false, the same pinned preset safely projects to socket-safe split.
            let safe_ob = DesyncOutbound::from_config_with_fallback_and_raw_cap(
                &ob,
                DialOptions::default(),
                None,
                false,
            )
            .unwrap_or_else(|e| panic!("raw_capable=false failed for pinned {preset}: {e:#}"));
            assert!(safe_ob.tcp_cache.config().require_non_raw);
            let safe_prof = safe_ob
                .tcp_cache
                .catalog()
                .get(preset)
                .expect("projected preset");
            assert!(!safe_prof.requires_raw());
        }

        // Adaptive (`preset: "auto"`) with `raw_capable = true` must expose raw Zapret2 profiles
        // in candidate selection; with `raw_capable = false` it must expose only socket-safe profiles.
        let auto_ob = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "ds-auto".to_string(),
            preset: Some("auto".to_string()),
            ..Default::default()
        };
        let raw_auto = DesyncOutbound::from_config_with_fallback_and_raw_cap(
            &auto_ob,
            DialOptions::default(),
            None,
            true,
        )
        .expect("raw_capable=true auto");
        assert!(!raw_auto.tcp_cache.config().require_non_raw);
        let raw_plan = raw_auto
            .tcp_cache
            .select_candidates(&TargetHint::host("discord.com", 443));
        assert!(
            raw_plan.candidates.iter().any(|c| c == "zapret-2"),
            "raw_capable=true adaptive candidates must include zapret-2, got: {:?}",
            raw_plan.candidates
        );

        let safe_auto = DesyncOutbound::from_config_with_fallback_and_raw_cap(
            &auto_ob,
            DialOptions::default(),
            None,
            false,
        )
        .expect("raw_capable=false auto");
        assert!(safe_auto.tcp_cache.config().require_non_raw);
        let safe_plan = safe_auto
            .tcp_cache
            .select_candidates(&TargetHint::host("discord.com", 443));
        assert!(
            safe_plan.candidates.iter().all(|c| !safe_auto
                .tcp_cache
                .catalog()
                .get(c)
                .unwrap()
                .requires_raw()),
            "raw_capable=false adaptive candidates must all be socket-safe"
        );
    }

    #[test]
    fn multi_foreign_interface_validation_and_pool_failover_order() {
        let ob = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-multi".to_string(),
            preset: Some("auto".to_string()),
            foreign_interface: Some("nwg3, nwg2, nwg3, nwg1".to_string()),
            ..Default::default()
        };
        let resolved = resolve_desync_options(&ob).unwrap();
        assert_eq!(resolved.foreign_interfaces, vec!["nwg3", "nwg2", "nwg1"]);
        assert_eq!(
            resolved.foreign_interface.as_deref(),
            Some("nwg3,nwg2,nwg1")
        );

        let too_many = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-too-many".to_string(),
            preset: Some("auto".to_string()),
            foreign_interface: Some("nwg1,nwg2,nwg3,nwg4,nwg5".to_string()),
            ..Default::default()
        };
        assert!(resolve_desync_options(&too_many).is_err());

        let empty_tok = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-empty-tok".to_string(),
            preset: Some("auto".to_string()),
            foreign_interface: Some("nwg1,".to_string()),
            ..Default::default()
        };
        assert!(resolve_desync_options(&empty_tok).is_err());

        let pool = ForeignIfacePool::new(
            &["nwg3".to_string(), "nwg2".to_string(), "nwg1".to_string()],
            None,
            Duration::from_secs(2),
        );
        assert_eq!(pool.ordered_indices(), vec![0, 1, 2]);
        // Soft fail on nwg3 puts it into cooldown behind healthy nwg2 & nwg1
        pool.record_fail(0, false);
        assert_eq!(pool.ordered_indices(), vec![1, 2, 0]);
        // Hard down on nwg2 places it behind cooled-down nwg3
        pool.record_fail(1, true);
        assert_eq!(pool.ordered_indices(), vec![2, 0, 1]);
        // Success on nwg1 sets active_foreign = nwg1 and increments ok counter
        pool.record_ok(2);
        let (active, devs) = pool.snapshot_devs();
        assert_eq!(active, "nwg1");
        assert_eq!(devs.len(), 3);
        assert_eq!(devs[0]["dev"], "nwg3");
        assert_eq!(devs[0]["fail"], 1);
        assert!(devs[0]["cooldown_ms"].as_u64().unwrap() > 0);
        assert_eq!(devs[1]["up"], false);
        assert_eq!(devs[2]["ok"], 1);
    }

    #[test]
    fn persistence_roundtrip_and_rich_diagnostics_schema() {
        let dir = std::env::temp_dir().join(format!(
            "awgm-desync-persist-test-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let cache_path = dir.join("dpi-persist.json");
        let _ = std::fs::remove_file(&cache_path);

        let ob_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-persist".to_string(),
            preset: Some("auto".to_string()),
            foreign_interface: Some("nwg3,nwg2".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                cache_file: Some(cache_path.display().to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let ob1 = DesyncOutbound::from_config_with_fallback_and_raw_cap(
            &ob_cfg,
            DialOptions::default(),
            None,
            false,
        )
        .unwrap();
        let winner_id = ob1.tcp_cache.catalog().profiles()[0].id.clone();
        ob1.tcp_cache.record_success(
            &TargetHint::host("discord.com", 443),
            &winner_id,
            Duration::from_millis(42),
        );
        ob1.stats.ru_dpi.fetch_add(3, Ordering::Relaxed);
        ob1.stats.foreign_tcp.fetch_add(2, Ordering::Relaxed);
        ob1.stats.foreign_udp.fetch_add(1, Ordering::Relaxed);
        ob1.stats.quic_rejected.fetch_add(4, Ordering::Relaxed);
        ob1.flush_desync_cache();
        assert!(
            cache_path.is_file(),
            "persistence file must be written on flush"
        );

        let diag1 = ob1.desync_status().unwrap();
        assert_eq!(diag1["partition"], "dpi-persist");
        assert!(diag1["entry_count"].as_u64().unwrap() >= 1);
        assert_eq!(diag1["current"], winner_id);
        assert_eq!(diag1["via_desync"], 3);
        assert_eq!(diag1["via_fallback"], 3);
        assert_eq!(diag1["quic_rejected"], 4);
        assert_eq!(diag1["hybrid"]["ru_dpi"], 3);
        assert_eq!(diag1["hybrid"]["foreign_tcp"], 2);
        assert_eq!(diag1["hybrid"]["foreign_udp"], 1);
        assert_eq!(diag1["hybrid"]["foreign_devs"].as_array().unwrap().len(), 2);
        assert!(diag1["persistence"]["saved_at"].is_string());
        let entries = diag1["entries"].as_object().unwrap();
        assert!(
            entries
                .keys()
                .any(|k| k.starts_with("discord.com:443|route:")),
            "expected discord.com:443 entry, got: {:?}",
            entries.keys().collect::<Vec<_>>()
        );

        // Reload into a fresh DesyncOutbound: learned TCP entry must survive restart
        let ob2 = DesyncOutbound::from_config_with_fallback_and_raw_cap(
            &ob_cfg,
            DialOptions::default(),
            None,
            false,
        )
        .unwrap();
        let diag2 = ob2.desync_status().unwrap();
        assert!(
            diag2["persistence"]["loaded_tcp"].as_u64().unwrap() >= 1,
            "fresh DesyncOutbound must restore persisted TCP entries: {diag2}"
        );
        assert!(diag2["entry_count"].as_u64().unwrap() >= 1);

        // Clear must wipe memory AND persisted snapshot so subsequent reload starts empty
        ob2.clear_desync_cache().unwrap();
        let ob3 = DesyncOutbound::from_config_with_fallback_and_raw_cap(
            &ob_cfg,
            DialOptions::default(),
            None,
            false,
        )
        .unwrap();
        let diag3 = ob3.desync_status().unwrap();
        assert_eq!(diag3["persistence"]["loaded_tcp"], 0);
        assert_eq!(diag3["entry_count"], 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistence_survives_wan_flap_route_gen_and_rejects_expired_and_traversal() {
        // M2: setting adaptive.cache_file = "off" alone must NOT silently flip non-adaptive into adaptive.
        let non_adaptive_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-pinned".to_string(),
            split_pos: Some("midsld".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                cache_file: Some("off".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let resolved_pinned = resolve_desync_options(&non_adaptive_cfg).unwrap();
        assert!(
            !resolved_pinned.adaptive,
            "cache_file=off must not activate adaptive mode"
        );

        // H2 + L2: relative, traversal, and '.'/'/.' cache_file paths must be rejected.
        for bad_path in [
            "/tmp/../etc/desync.json",
            "/tmp/.",
            "/tmp/./desync.json",
            "relative/desync.json",
        ] {
            let bad_cfg = OutboundConfig {
                outbound_type: "desync".to_string(),
                tag: "dpi-bad".to_string(),
                preset: Some("auto".to_string()),
                adaptive: Some(DesyncAdaptiveConfig {
                    cache_file: Some(bad_path.to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            assert!(
                resolve_desync_options(&bad_cfg).is_err(),
                "expected bad path '{bad_path}' to be rejected"
            );
        }

        // H4 + M3: entries learned AFTER >=10 WAN flaps on a long 36-char UUID network_id must
        // export ONLY active-generation entries, remap cleanly on restart, reject expired TTL,
        // and refuse to import entries belonging to a different network_id.
        let dir = std::env::temp_dir().join(format!(
            "awgm-desync-flap-test-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let cache_path = dir.join("dpi-flap.json");
        let _ = std::fs::remove_file(&cache_path);
        let long_net = "12345678-1234-5678-9abc-def012345678";

        let ob_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-flap".to_string(),
            preset: Some("auto".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                network_id: Some(long_net.to_string()),
                cache_file: Some(cache_path.display().to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ob1 = DesyncOutbound::from_config_with_fallback_and_raw_cap(
            &ob_cfg,
            DialOptions::default(),
            None,
            false,
        )
        .unwrap();
        let winner0 = ob1.tcp_cache.catalog().profiles()[0].id.clone();
        let winner1 = ob1.tcp_cache.catalog().profiles()[1].id.clone();
        // Record entry on gen 0, then trigger 12 WAN flaps (gen 12) and record new winner on gen 12.
        ob1.tcp_cache.record_success(
            &TargetHint::host("stale.example", 443),
            &winner0,
            Duration::from_millis(20),
        );
        for _ in 0..12 {
            ob1.on_network_change();
        }
        ob1.tcp_cache.record_success(
            &TargetHint::host("fresh.example", 443),
            &winner1,
            Duration::from_millis(25),
        );
        // M3: export_json_bounded must filter out pre-flap gen 0 entries before writing to disk.
        let exported = ob1.tcp_cache.export_json_bounded(64).unwrap();
        assert!(
            exported.contains("fresh.example:443") && !exported.contains("stale.example:443"),
            "export_json_bounded must drop stale pre-flap entries: {exported}"
        );
        // L3: detailed_snapshot(0) must return 0 entries with entries_truncated == true.
        let zero_snap = ob1.tcp_cache.detailed_snapshot(0);
        assert_eq!(zero_snap.entries.len(), 0);
        assert!(zero_snap.entries_truncated);
        assert!(zero_snap.entry_count >= 1);

        ob1.flush_desync_cache();

        // Reload into fresh outbound (starts at g0-<net>): fresh.example must match & stale skipped!
        let ob2 = DesyncOutbound::from_config_with_fallback_and_raw_cap(
            &ob_cfg,
            DialOptions::default(),
            None,
            false,
        )
        .unwrap();
        let plan = ob2
            .tcp_cache
            .select_candidates(&TargetHint::host("fresh.example", 443));
        assert_eq!(
            plan.candidates.first().map(String::as_str),
            Some(winner1.as_str())
        );
        let detail = ob2.tcp_cache.detailed_snapshot(64);
        assert!(
            detail
                .entries
                .iter()
                .any(|e| e.key.contains("fresh.example:443")),
            "expected remapped fresh.example entry: {:?}",
            detail.entries
        );
        assert!(
            !detail
                .entries
                .iter()
                .any(|e| e.key.contains("stale.example:443")),
            "stale pre-flap entry must be skipped on restore"
        );

        // M3: different network_id sharing the same cache_file must import 0 entries (not pollute LRU).
        let other_net_cfg = OutboundConfig {
            outbound_type: "desync".to_string(),
            tag: "dpi-other".to_string(),
            preset: Some("auto".to_string()),
            adaptive: Some(DesyncAdaptiveConfig {
                network_id: Some("other-isp-network".to_string()),
                cache_file: Some(cache_path.display().to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ob_other = DesyncOutbound::from_config_with_fallback_and_raw_cap(
            &other_net_cfg,
            DialOptions::default(),
            None,
            false,
        )
        .unwrap();
        assert_eq!(
            ob_other.tcp_cache.detailed_snapshot(64).entry_count,
            0,
            "mismatched network_id must not import foreign route entries"
        );

        // L3: expired `updated_unix_secs` must be rejected on reload.
        let mut env: PersistedDesyncEnvelope =
            serde_json::from_str(&std::fs::read_to_string(&cache_path).unwrap()).unwrap();
        let mut tcp_val: serde_json::Value =
            serde_json::from_str(env.tcp.as_deref().unwrap()).unwrap();
        let mut mutated = 0usize;
        for entry in tcp_val["entries"].as_array_mut().unwrap() {
            entry["updated_unix_secs"] = serde_json::json!(1_000_000_000u64);
            mutated += 1;
        }
        assert!(mutated >= 1, "expected at least one TCP entry to expire");
        env.tcp = Some(serde_json::to_string(&tcp_val).unwrap());
        std::fs::write(&cache_path, serde_json::to_string(&env).unwrap()).unwrap();
        let ob_expired = DesyncOutbound::from_config_with_fallback_and_raw_cap(
            &ob_cfg,
            DialOptions::default(),
            None,
            false,
        )
        .unwrap();
        assert_eq!(
            ob_expired.tcp_cache.detailed_snapshot(64).entry_count,
            0,
            "expired updated_unix_secs entries must be rejected on reload"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn foreign_iface_pool_fair_budget_and_route_token_invariance() {
        // M3: format_route_token stays <= 40 chars and invariant across g0..g999 for 36-char UUIDs.
        let uuid = "12345678-1234-5678-9abc-def012345678";
        let t0 = format_route_token(uuid, 0);
        let t12 = format_route_token(uuid, 12);
        let t999 = format_route_token(uuid, 999);
        assert!(t0.len() <= 40 && t12.len() <= 40 && t999.len() <= 40);
        assert_eq!(
            t0.split_once('-').unwrap().1,
            t12.split_once('-').unwrap().1
        );
        assert_eq!(
            t0.split_once('-').unwrap().1,
            t999.split_once('-').unwrap().1
        );

        // M1 + M2: connect_fallback_tracked tries every slot and returns payload_sent=false on connect error.
        let pool = ForeignIfacePool::new(
            &["awgm_no_dev_0".to_string(), "awgm_no_dev_1".to_string()],
            None,
            Duration::from_secs(1),
        );
        let dst: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let res = pool
            .connect_fallback_tracked(
                dst,
                b"POST /api HTTP/1.1\r\n\r\n",
                Duration::from_millis(400),
            )
            .await;
        let Err((_, payload_sent)) = res else {
            panic!("non-existent devices must fail");
        };
        assert!(
            !payload_sent,
            "connect failure before write must report payload_sent=false"
        );
        let (_, devs) = pool.snapshot_devs();
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0]["fail"].as_u64(), Some(1));
        assert_eq!(devs[1]["fail"].as_u64(), Some(1));
    }

    #[test]
    fn resolve_desync_options_propagates_fake_sni_to_quic_decoy_and_pool_readiness() {
        let mut ob: OutboundConfig = serde_json::from_str(
            r#"{
                "type": "desync",
                "tag": "d-sni",
                "mode": "split",
                "udp_mode": "sni_decoy",
                "fake_sni": "cdn.example.org"
            }"#,
        )
        .unwrap();
        let resolved = resolve_desync_options(&ob).unwrap();
        assert_eq!(resolved.tcp_config.fake_sni, "cdn.example.org");
        assert_eq!(resolved.quic_config.decoy_sni, "cdn.example.org");

        ob.fake_sni = None;
        ob.fake_sni_pool = vec![
            "pool1.example.net".to_string(),
            "pool2.example.net".to_string(),
        ];
        let resolved_pool = resolve_desync_options(&ob).unwrap();
        assert_eq!(resolved_pool.tcp_config.fake_sni, "pool1.example.net");
        assert_eq!(resolved_pool.quic_config.decoy_sni, "pool1.example.net");

        // ForeignIfacePool::has_ready_slot stays true while a backup interface is healthy.
        let pool = ForeignIfacePool::new(
            &["nwg3".to_string(), "nwg2".to_string()],
            None,
            Duration::from_secs(1),
        );
        assert!(pool.has_ready_slot());
        pool.record_fail(0, true);
        assert!(
            pool.has_ready_slot(),
            "backup interface nwg2 is still healthy after nwg3 fails"
        );
        pool.record_fail(1, false);
        assert!(
            !pool.has_ready_slot(),
            "no slot is ready once all interfaces are down or in cooldown"
        );
        pool.record_ok(1);
        assert!(pool.has_ready_slot());
    }
}
