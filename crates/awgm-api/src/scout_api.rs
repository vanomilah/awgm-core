use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use awgm_outbound::OutboundRegistry;
use awgm_proto::{EndpointSwapResult, EndpointSwapSpec, SecretString};
use awgm_scout::config::{ScoutMode, parse_config_bytes};
use awgm_scout::events::ScoutEventWriter;
use awgm_scout::run_scout;

const MAX_RECENT_EVENTS: usize = 256;
const MAX_STORED_HITS: usize = 256;
const BROADCAST_CAP: usize = 128;

#[derive(Debug, Clone)]
pub struct ScoutStreamEvent {
    pub id: u64,
    pub scan_id: u32,
    pub event_type: String,
    pub data: String,
}

pub struct ScoutSubscription {
    pub scan_id: u32,
    pub active: bool,
    /// Normalized cursor (`since_id.min(next_event_id)`) so stale `Last-Event-ID` values from
    /// prior daemon runs never suppress future live events or hang non-follow streams.
    pub effective_since_id: u64,
    pub backlog: Vec<ScoutStreamEvent>,
    pub rx: broadcast::Receiver<ScoutStreamEvent>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScoutStartResponse {
    pub scan_id: u32,
    pub status: &'static str,
    pub mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_swap_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScoutStopResponse {
    pub stopped: bool,
    pub scan_id: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScoutStatusSnapshot {
    pub scan_id: u32,
    pub running: bool,
    pub finished: bool,
    pub mode: String,
    pub total: u64,
    pub scanned: u64,
    pub hits_count: u64,
    pub aborted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_swap_tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swapped: Option<EndpointSwapResult>,
    pub hits: Vec<serde_json::Value>,
}

#[derive(Default, Deserialize)]
struct ScoutStartExtra {
    #[serde(default)]
    auto_swap_tag: Option<String>,
    #[serde(default)]
    cancel_existing: Option<bool>,
    #[serde(default)]
    peer_public_key: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    preshared_key: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    reserved: Option<serde::de::IgnoredAny>,
}

/// Effective target metadata for WireGuard/AWG/ProtonVPN `auto_swap_tag` failover.
/// Any `preshared_key` is stored inside `SecretString` so it is zeroized on drop.
#[derive(Clone)]
struct TargetMeta {
    peer_public_key: Option<String>,
    preshared_key: Option<SecretString>,
    reserved: Option<[u8; 3]>,
}

type TargetMetaMap = HashMap<(String, Option<String>), TargetMeta>;

struct ScoutInner {
    scan_id: u32,
    next_event_id: u64,
    running: bool,
    finished: bool,
    terminal_emitted: bool,
    mode: String,
    total: u64,
    scanned: u64,
    hits_count: u64,
    aborted: bool,
    exit_code: Option<i32>,
    last_error: Option<String>,
    auto_swap_tag: Option<String>,
    swapped: Option<EndpointSwapResult>,
    hits: Vec<serde_json::Value>,
    recent_events: VecDeque<ScoutStreamEvent>,
    active_cancel: Option<CancellationToken>,
    active_task: Option<JoinHandle<()>>,
    tx: broadcast::Sender<ScoutStreamEvent>,
}

impl ScoutInner {
    fn new() -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAP);
        Self {
            scan_id: 0,
            next_event_id: 0,
            running: false,
            finished: false,
            terminal_emitted: false,
            mode: String::new(),
            total: 0,
            scanned: 0,
            hits_count: 0,
            aborted: false,
            exit_code: None,
            last_error: None,
            auto_swap_tag: None,
            swapped: None,
            hits: Vec::new(),
            recent_events: VecDeque::with_capacity(64),
            active_cancel: None,
            active_task: None,
            tx,
        }
    }

    fn is_stream_active(&self) -> bool {
        self.running && !self.terminal_emitted
    }

    fn push_event(&mut self, scan_id: u32, event_type: String, data: String) {
        self.next_event_id = self.next_event_id.saturating_add(1);
        let ev = ScoutStreamEvent {
            id: self.next_event_id,
            scan_id,
            event_type,
            data,
        };
        if self.recent_events.len() >= MAX_RECENT_EVENTS {
            self.recent_events.pop_front();
        }
        self.recent_events.push_back(ev.clone());
        let _ = self.tx.send(ev);
    }
}

struct ScanTaskCleanupGuard {
    inner: Arc<Mutex<ScoutInner>>,
    scan_id: u32,
    armed: bool,
}

impl Drop for ScanTaskCleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let cancel_to_fire = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.scan_id == self.scan_id && g.running {
                g.running = false;
                g.finished = true;
                g.aborted = true;
                g.exit_code = Some(2);
                let c = g.active_cancel.take();
                g.active_task = None;
                if g.last_error.is_none() {
                    g.last_error = Some("scout task terminated unexpectedly".to_string());
                }
                if !g.terminal_emitted {
                    g.terminal_emitted = true;
                    let synthetic = serde_json::json!({
                        "type": "done",
                        "scanned": g.scanned,
                        "hits": g.hits_count,
                        "elapsed_ms": 0,
                        "aborted": true,
                        "error": "scout task terminated unexpectedly"
                    })
                    .to_string();
                    g.push_event(self.scan_id, "done".to_string(), synthetic);
                }
                c
            } else {
                None
            }
        };
        if let Some(c) = cancel_to_fire {
            c.cancel();
        }
    }
}

/// Manages single-active-session background `awgm-scout` execution, SSE fan-out, and
/// optional live endpoint auto-failover onto `OutboundRegistry`.
///
/// Lock ordering invariant: whenever both mutexes are acquired, `swap_lock` MUST be
/// acquired BEFORE `inner`, and `inner` is NEVER held across `OutboundRegistry::swap_endpoint`.
pub struct ScoutController {
    swap_lock: Arc<Mutex<()>>,
    inner: Arc<Mutex<ScoutInner>>,
}

impl Default for ScoutController {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ScoutController {
    fn drop(&mut self) {
        let (prev_cancel, prev_task) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.active_cancel.take(), g.active_task.take())
        };
        if let Some(c) = prev_cancel {
            c.cancel();
        }
        if let Some(t) = prev_task {
            t.abort();
        }
    }
}

fn encode_psk_opt(psk: [u8; 32]) -> SecretString {
    if psk == [0u8; 32] {
        SecretString::new(String::new())
    } else {
        SecretString::new(base64::engine::general_purpose::STANDARD.encode(psk))
    }
}

fn build_wg_target_meta(
    cfg: &awgm_scout::config::ScoutConfig,
    extra: &ScoutStartExtra,
) -> (TargetMetaMap, Option<TargetMeta>) {
    let mut target_meta: TargetMetaMap = HashMap::new();
    if cfg.mode != ScoutMode::Wg {
        return (target_meta, None);
    }
    if !cfg.targets.is_empty() {
        let mut included = 0usize;
        for t in cfg.targets.iter() {
            if cfg.is_excluded(t.endpoint) {
                continue;
            }
            if included >= cfg.max_candidates {
                break;
            }
            included += 1;
            let eff_pub = t.peer_public_key.unwrap_or(cfg.peer_public_key);
            let eff_psk = t.preshared_key.unwrap_or(cfg.preshared_key);
            let eff_res = t.reserved.unwrap_or(cfg.reserved);
            target_meta
                .entry((t.endpoint.to_string(), t.label.clone()))
                .or_insert_with(|| TargetMeta {
                    peer_public_key: Some(
                        base64::engine::general_purpose::STANDARD.encode(eff_pub),
                    ),
                    preshared_key: Some(encode_psk_opt(eff_psk)),
                    reserved: Some(eff_res),
                });
        }
        (target_meta, None)
    } else {
        let default_meta = TargetMeta {
            peer_public_key: extra
                .peer_public_key
                .as_ref()
                .map(|_| base64::engine::general_purpose::STANDARD.encode(cfg.peer_public_key)),
            preshared_key: extra
                .preshared_key
                .as_ref()
                .map(|_| encode_psk_opt(cfg.preshared_key)),
            reserved: extra.reserved.as_ref().map(|_| cfg.reserved),
        };
        (target_meta, Some(default_meta))
    }
}

impl ScoutController {
    pub fn new() -> Self {
        Self {
            swap_lock: Arc::new(Mutex::new(())),
            inner: Arc::new(Mutex::new(ScoutInner::new())),
        }
    }

    pub fn start(
        &self,
        raw_body: &[u8],
        replace_query: bool,
        outbounds: Arc<OutboundRegistry>,
    ) -> Result<ScoutStartResponse, (u16, String)> {
        let cfg = parse_config_bytes(raw_body).map_err(|e| (400, e.to_string()))?;
        let slice = raw_body
            .strip_prefix(&[0xEF, 0xBB, 0xBF])
            .unwrap_or(raw_body);
        let extra: ScoutStartExtra = serde_json::from_slice(slice)
            .map_err(|e| (400, format!("invalid scout control options: {e}")))?;
        let replace = replace_query || extra.cancel_existing.unwrap_or(false);

        let mode_str = match cfg.mode {
            ScoutMode::Wg => "wg",
            ScoutMode::Masque => "masque",
        };

        let auto_swap_tag = extra
            .auto_swap_tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref tag) = auto_swap_tag {
            let Some(ob) = outbounds.get(tag) else {
                return Err((404, format!("auto_swap_tag outbound '{tag}' not found")));
            };
            if !ob.supports_endpoint_swap() {
                return Err((
                    400,
                    format!(
                        "outbound '{tag}' ({}) does not support live endpoint swap",
                        ob.kind()
                    ),
                ));
            }
            let mode_matches = match cfg.mode {
                ScoutMode::Wg => matches!(ob.kind(), "WireGuard" | "AmneziaWG"),
                ScoutMode::Masque => matches!(ob.kind(), "MASQUE-H3" | "MASQUE-H2"),
            };
            if !mode_matches {
                return Err((
                    400,
                    format!(
                        "scout mode '{mode_str}' is incompatible with auto_swap_tag outbound '{tag}' ({})",
                        ob.kind()
                    ),
                ));
            }
        }

        let (target_meta, default_wg_meta) = if auto_swap_tag.is_some() {
            build_wg_target_meta(&cfg, &extra)
        } else {
            (HashMap::new(), None)
        };

        let (scan_id, cancel, prev_cancel, prev_task) = {
            let _swap_guard = self.swap_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut prev_cancel = None;
            let mut prev_task = None;
            if g.running {
                if !replace {
                    return Err((
                        409,
                        format!(
                            "scan {} is already running (pass cancel_existing: true or ?replace=1 to replace)",
                            g.scan_id
                        ),
                    ));
                }
                prev_cancel = g.active_cancel.take();
                prev_task = g.active_task.take();
                if !g.terminal_emitted && g.scan_id != 0 {
                    let old_scan_id = g.scan_id;
                    g.aborted = true;
                    g.terminal_emitted = true;
                    let synthetic = serde_json::json!({
                        "type": "done",
                        "scanned": g.scanned,
                        "hits": g.hits_count,
                        "elapsed_ms": 0,
                        "aborted": true,
                        "replaced": true
                    })
                    .to_string();
                    g.push_event(old_scan_id, "done".to_string(), synthetic);
                }
            }
            g.scan_id = g.scan_id.wrapping_add(1).max(1);
            g.running = true;
            g.finished = false;
            g.terminal_emitted = false;
            g.mode = mode_str.to_string();
            g.total = 0;
            g.scanned = 0;
            g.hits_count = 0;
            g.aborted = false;
            g.exit_code = None;
            g.last_error = None;
            g.auto_swap_tag = auto_swap_tag.clone();
            g.swapped = None;
            g.hits.clear();
            g.recent_events.clear();

            let cancel = CancellationToken::new();
            g.active_cancel = Some(cancel.clone());
            (g.scan_id, cancel, prev_cancel, prev_task)
        };
        // Cancel and abort any replaced scan OUTSIDE `inner`/`swap_lock` so synchronous
        // Tokio task drop during runtime shutdown cannot re-enter `self.inner.lock()`.
        if let Some(c) = prev_cancel {
            c.cancel();
        }
        if let Some(t) = prev_task {
            t.abort();
        }

        let inner_bg = Arc::clone(&self.inner);
        let swap_lock_bg = Arc::clone(&self.swap_lock);
        let swap_tag_bg = auto_swap_tag.clone();
        let cancel_sink = cancel.clone();
        let mode_bg = cfg.mode;
        let task = tokio::spawn(async move {
            let mut cleanup_guard = ScanTaskCleanupGuard {
                inner: Arc::clone(&inner_bg),
                scan_id,
                armed: true,
            };
            let sink = ControllerEventSink {
                swap_lock: swap_lock_bg,
                inner: Arc::clone(&inner_bg),
                scan_id,
                mode: mode_bg,
                cancel: cancel_sink,
                outbounds,
                auto_swap_tag: swap_tag_bg,
                target_meta,
                default_wg_meta,
                line_buf: Vec::with_capacity(512),
                swap_succeeded: false,
            };
            let writer = ScoutEventWriter::new(Box::new(sink));
            let code = run_scout(&cfg, &writer, cancel).await;
            drop(writer);

            let mut g = inner_bg.lock().unwrap_or_else(|e| e.into_inner());
            cleanup_guard.armed = false;
            if g.scan_id == scan_id {
                g.running = false;
                g.finished = true;
                g.exit_code = Some(code.as_i32());
                g.active_cancel = None;
                g.active_task = None;
                if !g.terminal_emitted {
                    g.aborted = true;
                    g.terminal_emitted = true;
                    let synthetic = serde_json::json!({
                        "type": "done",
                        "scanned": g.scanned,
                        "hits": g.hits_count,
                        "elapsed_ms": 0,
                        "aborted": true
                    })
                    .to_string();
                    g.push_event(scan_id, "done".to_string(), synthetic);
                }
            }
        });

        let abort_task = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.scan_id == scan_id && g.running {
                g.active_task = Some(task);
                None
            } else {
                Some(task)
            }
        };
        if let Some(t) = abort_task {
            t.abort();
        }

        Ok(ScoutStartResponse {
            scan_id,
            status: "running",
            mode: mode_str,
            auto_swap_tag,
        })
    }

    pub fn stop(&self) -> ScoutStopResponse {
        let _swap_guard = self.swap_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (stopped, scan_id, cancel) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.running {
                (true, g.scan_id, g.active_cancel.clone())
            } else {
                (false, g.scan_id, None)
            }
        };
        if let Some(c) = cancel {
            c.cancel();
        }
        ScoutStopResponse { stopped, scan_id }
    }

    pub fn status(&self) -> ScoutStatusSnapshot {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        ScoutStatusSnapshot {
            scan_id: g.scan_id,
            running: g.running,
            finished: g.finished,
            mode: g.mode.clone(),
            total: g.total,
            scanned: g.scanned,
            hits_count: g.hits_count,
            aborted: g.aborted,
            exit_code: g.exit_code,
            error: g.last_error.clone(),
            auto_swap_tag: g.auto_swap_tag.clone(),
            swapped: g.swapped.clone(),
            hits: g.hits.clone(),
        }
    }

    /// Atomically subscribe to live scout events and snapshot buffered events with `id > since_id`.
    pub fn subscribe(&self, since_id: u64) -> ScoutSubscription {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rx = g.tx.subscribe();
        let effective_since_id = since_id.min(g.next_event_id);
        let backlog = g
            .recent_events
            .iter()
            .filter(|ev| ev.id > since_id)
            .cloned()
            .collect();
        ScoutSubscription {
            scan_id: g.scan_id,
            active: g.is_stream_active(),
            effective_since_id,
            backlog,
            rx,
        }
    }

    /// Replays retained events after `since_id` (optionally restricted to `scan_filter`),
    /// returning `(events, active, current_scan_id)` for `RecvError::Lagged` recovery.
    pub fn replay_since(
        &self,
        since_id: u64,
        scan_filter: Option<u32>,
    ) -> (Vec<ScoutStreamEvent>, bool, u32) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let events = g
            .recent_events
            .iter()
            .filter(|ev| ev.id > since_id && scan_filter.is_none_or(|sid| ev.scan_id == sid))
            .cloned()
            .collect();
        (events, g.is_stream_active(), g.scan_id)
    }
}

struct ControllerEventSink {
    swap_lock: Arc<Mutex<()>>,
    inner: Arc<Mutex<ScoutInner>>,
    scan_id: u32,
    mode: ScoutMode,
    cancel: CancellationToken,
    outbounds: Arc<OutboundRegistry>,
    auto_swap_tag: Option<String>,
    target_meta: TargetMetaMap,
    default_wg_meta: Option<TargetMeta>,
    line_buf: Vec<u8>,
    swap_succeeded: bool,
}

impl ControllerEventSink {
    fn handle_line(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            return;
        };
        let ev_type = val
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("message")
            .to_string();

        let mut pending_swap: Option<(String, EndpointSwapSpec)> = None;

        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.scan_id != self.scan_id {
                return;
            }
            match ev_type.as_str() {
                "start" => {
                    if let Some(t) = val.get("total").and_then(|v| v.as_u64()) {
                        g.total = t;
                    }
                }
                "progress" => {
                    if let Some(d) = val.get("done").and_then(|v| v.as_u64()) {
                        g.scanned = d;
                    }
                    if let Some(t) = val.get("total").and_then(|v| v.as_u64()) {
                        g.total = t;
                    }
                    if let Some(h) = val.get("hits").and_then(|v| v.as_u64()) {
                        g.hits_count = h;
                    }
                }
                "hit" => {
                    g.hits_count = g.hits_count.saturating_add(1);
                    if g.hits.len() < MAX_STORED_HITS {
                        g.hits.push(val.clone());
                    }
                    if !self.swap_succeeded
                        && !self.cancel.is_cancelled()
                        && let Some(tag) = self.auto_swap_tag.as_ref()
                        && let Some(ep) = val.get("endpoint").and_then(|v| v.as_str())
                    {
                        let label = val
                            .get("label")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        let meta = if self.mode == ScoutMode::Wg {
                            self.target_meta
                                .get(&(ep.to_string(), label))
                                .or(self.default_wg_meta.as_ref())
                        } else {
                            None
                        };
                        let spec = EndpointSwapSpec {
                            endpoint: ep.to_string(),
                            peer_public_key: meta.and_then(|m| m.peer_public_key.clone()),
                            preshared_key: meta.and_then(|m| m.preshared_key.clone()),
                            reserved: meta.and_then(|m| m.reserved),
                            sni: val.get("sni").and_then(|v| v.as_str()).map(str::to_string),
                            transport: val
                                .get("transport")
                                .and_then(|v| v.as_str())
                                .map(str::to_string),
                        };
                        pending_swap = Some((tag.clone(), spec));
                    }
                }
                "done" => {
                    if let Some(s) = val.get("scanned").and_then(|v| v.as_u64()) {
                        g.scanned = s;
                    }
                    if let Some(h) = val.get("hits").and_then(|v| v.as_u64()) {
                        g.hits_count = h;
                    }
                    if let Some(a) = val.get("aborted").and_then(|v| v.as_bool()) {
                        g.aborted = a;
                    }
                    g.terminal_emitted = true;
                }
                "error" => {
                    g.last_error = val
                        .get("message")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    g.terminal_emitted = true;
                }
                _ => {}
            }
            g.push_event(self.scan_id, ev_type, trimmed.to_string());
        }

        // Perform live endpoint swap strictly OUTSIDE `self.inner` mutex, serialized via `swap_lock`
        // so `stop()` or `start(?replace=1)` cannot race with an in-flight swap.
        if let Some((tag, spec)) = pending_swap {
            let _swap_guard = self.swap_lock.lock().unwrap_or_else(|e| e.into_inner());
            let still_current = {
                let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                !self.cancel.is_cancelled() && g.scan_id == self.scan_id && g.running
            };
            if !still_current {
                return;
            }
            let swap_res = self.outbounds.swap_endpoint(&tag, &spec);
            drop(spec);
            match swap_res {
                Ok(res) => {
                    self.swap_succeeded = true;
                    let payload = serde_json::json!({
                        "type": "swapped",
                        "tag": res.tag,
                        "kind": res.kind,
                        "endpoint": res.endpoint,
                        "sni": res.sni,
                        "transport": res.transport,
                    })
                    .to_string();
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if g.scan_id == self.scan_id {
                        g.swapped = Some(res);
                        g.push_event(self.scan_id, "swapped".to_string(), payload);
                    }
                }
                Err(e) => {
                    let payload = serde_json::json!({
                        "type": "swap_error",
                        "tag": tag,
                        "message": e.to_string(),
                    })
                    .to_string();
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if g.scan_id == self.scan_id {
                        g.push_event(self.scan_id, "swap_error".to_string(), payload);
                    }
                }
            }
        }
    }
}

impl Write for ControllerEventSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.line_buf.extend_from_slice(buf);
        while let Some(pos) = self.line_buf.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&self.line_buf[..pos]).into_owned();
            self.line_buf.drain(..=pos);
            self.handle_line(&line);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_proto::Config;

    fn test_wg_keypair(seed: u8) -> (String, String) {
        let mut priv_k = [seed; 32];
        priv_k[0] &= 248;
        priv_k[31] = (priv_k[31] & 127) | 64;
        let pub_k = awgm_scout::crypto::x25519_public(&priv_k);
        (
            base64::engine::general_purpose::STANDARD.encode(priv_k),
            base64::engine::general_purpose::STANDARD.encode(pub_k),
        )
    }

    fn test_registry() -> Arc<OutboundRegistry> {
        let (priv_k, _) = test_wg_keypair(0x11);
        let (_, peer_pub) = test_wg_keypair(0x22);
        let cfg_json = serde_json::json!({
            "endpoints": [
                {
                    "type": "awg",
                    "tag": "warp-awg",
                    "address": ["172.16.0.2/32"],
                    "private_key": priv_k,
                    "peers": [{
                        "address": "162.159.192.1",
                        "port": 2408,
                        "public_key": peer_pub,
                        "allowed_ips": ["0.0.0.0/0"]
                    }]
                },
                {
                    "type": "masque",
                    "tag": "warp-m",
                    "endpoint_v4": "162.159.198.1",
                    "ipv4": "172.16.0.2",
                    "transport": "h3"
                },
                {
                    "type": "masque",
                    "tag": "warp-m-detour",
                    "endpoint_v4": "162.159.198.1",
                    "ipv4": "172.16.0.2",
                    "transport": "h2",
                    "detour": "direct"
                }
            ],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "selector", "tag": "sel-warp", "outbounds": ["warp-awg", "warp-m"]}
            ]
        })
        .to_string();
        let cfg = Config::from_json_str(&cfg_json).unwrap();
        OutboundRegistry::from_config(&cfg).unwrap()
    }

    #[tokio::test]
    async fn start_rejects_selector_cross_protocol_and_malformed_control_options() {
        let reg = test_registry();
        let ctrl = ScoutController::new();
        let (priv_k, _) = test_wg_keypair(0x33);

        // 1. Selector outbound (even with L3 member selected) must be rejected with 400
        let body_sel = r#"{"mode":"masque","auto_swap_tag":"sel-warp","masque":{"candidates":[]}}"#;
        let err = ctrl
            .start(body_sel.as_bytes(), false, Arc::clone(&reg))
            .unwrap_err();
        assert_eq!(err.0, 400);

        // 2. Cross-protocol mismatch: masque scan -> WG outbound must be rejected with 400
        let body_mismatch_m =
            r#"{"mode":"masque","auto_swap_tag":"warp-awg","masque":{"candidates":[]}}"#;
        let err = ctrl
            .start(body_mismatch_m.as_bytes(), false, Arc::clone(&reg))
            .unwrap_err();
        assert_eq!(err.0, 400);

        // 3. Cross-protocol mismatch: WG scan -> MASQUE outbound must be rejected with 400
        let body_mismatch_w = serde_json::json!({
            "mode": "wg",
            "private_key": priv_k,
            "auto_swap_tag": "warp-m",
            "endpoints": []
        })
        .to_string();
        let err = ctrl
            .start(body_mismatch_w.as_bytes(), false, Arc::clone(&reg))
            .unwrap_err();
        assert_eq!(err.0, 400);

        // 4. Malformed cancel_existing JSON type must return 400 (never silently swallowed)
        let body_bad_opt = r#"{"mode":"masque","cancel_existing":"true","auto_swap_tag":"warp-m","masque":{"candidates":[]}}"#;
        let err = ctrl
            .start(body_bad_opt.as_bytes(), false, Arc::clone(&reg))
            .unwrap_err();
        assert_eq!(err.0, 400);
    }

    #[tokio::test]
    async fn sink_retries_auto_swap_after_rejected_hit_and_skips_when_cancelled() {
        let reg = test_registry();
        let ctrl = ScoutController::new();
        let cancel = CancellationToken::new();

        {
            let mut g = ctrl.inner.lock().unwrap();
            g.scan_id = 1;
            g.running = true;
            g.active_cancel = Some(cancel.clone());
        }

        let mut sink = ControllerEventSink {
            swap_lock: Arc::clone(&ctrl.swap_lock),
            inner: Arc::clone(&ctrl.inner),
            scan_id: 1,
            mode: ScoutMode::Masque,
            cancel: cancel.clone(),
            outbounds: Arc::clone(&reg),
            auto_swap_tag: Some("warp-m-detour".to_string()),
            target_meta: HashMap::new(),
            default_wg_meta: None,
            line_buf: Vec::new(),
            swap_succeeded: false,
        };

        // First hit is H3 against detour-backed MASQUE-H2 -> rejected with swap_error,
        // MUST NOT permanently latch swap_succeeded.
        sink.handle_line(
            r#"{"type":"hit","transport":"h3","endpoint":"162.159.198.2:443","sni":"yandex.ru"}"#,
        );
        assert!(!sink.swap_succeeded);
        assert!(ctrl.status().swapped.is_none());

        // Second hit is compatible H2 -> MUST succeed and emit swapped!
        sink.handle_line(
            r#"{"type":"hit","transport":"h2","endpoint":"162.159.198.3:8443","sni":"yandex.ru"}"#,
        );
        assert!(sink.swap_succeeded);
        let sw = ctrl
            .status()
            .swapped
            .expect("second compatible hit should swap");
        assert_eq!(sw.endpoint, "162.159.198.3:8443");
        assert_eq!(sw.transport.as_deref(), Some("h2"));

        // Cancelled sink must never invoke swap_endpoint on stale hit
        cancel.cancel();
        let mut stale_sink = ControllerEventSink {
            swap_lock: Arc::clone(&ctrl.swap_lock),
            inner: Arc::clone(&ctrl.inner),
            scan_id: 1,
            mode: ScoutMode::Masque,
            cancel,
            outbounds: Arc::clone(&reg),
            auto_swap_tag: Some("warp-m".to_string()),
            target_meta: HashMap::new(),
            default_wg_meta: None,
            line_buf: Vec::new(),
            swap_succeeded: false,
        };
        stale_sink.handle_line(
            r#"{"type":"hit","transport":"h2","endpoint":"162.159.198.9:443","sni":"vk.com"}"#,
        );
        assert!(!stale_sink.swap_succeeded);
        assert_eq!(reg.get("warp-m").unwrap().kind(), "MASQUE-H3");
    }

    #[tokio::test]
    async fn replace_emits_terminal_done_for_old_scan_and_subscribe_respects_terminal_emitted() {
        let reg = test_registry();
        let ctrl = ScoutController::new();

        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let slow_cfg = format!(
            r#"{{"mode":"masque","timeout_ms":5000,"masque":{{"candidates":[{{"transport":"h3","endpoint":"127.0.0.1","port":{port}}}]}}}}"#
        );

        let s1 = ctrl
            .start(slow_cfg.as_bytes(), false, Arc::clone(&reg))
            .unwrap();
        assert_eq!(s1.scan_id, 1);

        let mut sub1 = ctrl.subscribe(0);
        assert_eq!(sub1.scan_id, 1);
        assert!(sub1.active);

        // Replace Scan 1 with Scan 2: Scan 1's subscriber MUST receive synthetic done for scan_id=1
        let s2 = ctrl
            .start(slow_cfg.as_bytes(), true, Arc::clone(&reg))
            .unwrap();
        assert_eq!(s2.scan_id, 2);

        let mut saw_scan1_done = false;
        for _ in 0..8 {
            if let Ok(ev) =
                tokio::time::timeout(std::time::Duration::from_millis(200), sub1.rx.recv()).await
            {
                let ev = ev.unwrap();
                if ev.scan_id == 1 && ev.event_type == "done" {
                    assert!(ev.data.contains("\"replaced\":true"));
                    saw_scan1_done = true;
                    break;
                }
            }
        }
        assert!(
            saw_scan1_done,
            "replaced scan must emit done for old scan_id"
        );

        // If terminal_emitted is true while running is still true, subscribe().active MUST be false
        {
            let mut g = ctrl.inner.lock().unwrap();
            g.terminal_emitted = true;
        }
        let sub_after = ctrl.subscribe(u64::MAX);
        assert!(!sub_after.active);

        let _ = ctrl.stop();
        drop(silent);
    }

    #[test]
    fn wg_target_meta_inherits_keys_psk_and_reserved() {
        let (priv_k, _) = test_wg_keypair(0x44);
        let (_, top_pub) = test_wg_keypair(0x55);
        let (_, peer_b_pub) = test_wg_keypair(0x66);
        let top_psk = base64::engine::general_purpose::STANDARD.encode([0x33u8; 32]);
        let peer_b_psk = base64::engine::general_purpose::STANDARD.encode([0x77u8; 32]);

        let raw = serde_json::json!({
            "mode": "wg",
            "private_key": priv_k,
            "peer_public_key": top_pub,
            "preshared_key": top_psk,
            "reserved": [1, 2, 3],
            "targets": [
                {
                    "endpoint": "198.51.100.10:51820",
                    "label": "proton-nl"
                },
                {
                    "endpoint": "198.51.100.20:51820",
                    "peer_public_key": peer_b_pub,
                    "preshared_key": peer_b_psk,
                    "reserved": [9, 8, 7],
                    "label": "proton-de"
                }
            ]
        })
        .to_string();
        let cfg = parse_config_bytes(raw.as_bytes()).unwrap();
        let extra: ScoutStartExtra = serde_json::from_slice(raw.as_bytes()).unwrap();
        let (map, default_meta) = build_wg_target_meta(&cfg, &extra);
        assert!(default_meta.is_none());

        let m_nl = map
            .get(&(
                "198.51.100.10:51820".to_string(),
                Some("proton-nl".to_string()),
            ))
            .unwrap();
        assert_eq!(m_nl.peer_public_key.as_deref(), Some(top_pub.as_str()));
        assert_eq!(
            m_nl.preshared_key.as_ref().map(|z| z.as_str()),
            Some(top_psk.as_str())
        );
        assert_eq!(m_nl.reserved, Some([1, 2, 3]));

        let m_de = map
            .get(&(
                "198.51.100.20:51820".to_string(),
                Some("proton-de".to_string()),
            ))
            .unwrap();
        assert_eq!(m_de.peer_public_key.as_deref(), Some(peer_b_pub.as_str()));
        assert_eq!(
            m_de.preshared_key.as_ref().map(|z| z.as_str()),
            Some(peer_b_psk.as_str())
        );
        assert_eq!(m_de.reserved, Some([9, 8, 7]));

        // Target without PSK on a zero-top-level-PSK scan encodes "" to explicitly clear stale PSK
        let raw_clear = serde_json::json!({
            "mode": "wg",
            "private_key": priv_k,
            "targets": [
                {
                    "endpoint": "198.51.100.30:51820",
                    "peer_public_key": peer_b_pub
                }
            ]
        })
        .to_string();
        let cfg_clear = parse_config_bytes(raw_clear.as_bytes()).unwrap();
        let extra_clear: ScoutStartExtra = serde_json::from_slice(raw_clear.as_bytes()).unwrap();
        let (map_clear, _) = build_wg_target_meta(&cfg_clear, &extra_clear);
        let m_clear = map_clear
            .get(&("198.51.100.30:51820".to_string(), None))
            .unwrap();
        assert_eq!(m_clear.preshared_key.as_ref().map(|z| z.as_str()), Some(""));
    }

    #[test]
    fn cleanup_guard_recovers_controller_state_on_abnormal_drop() {
        let ctrl = ScoutController::new();
        let cancel = CancellationToken::new();
        {
            let mut g = ctrl.inner.lock().unwrap();
            g.scan_id = 7;
            g.running = true;
            g.finished = false;
            g.aborted = false;
            g.terminal_emitted = false;
            g.active_cancel = Some(cancel.clone());
        }

        let mut sub = ctrl.subscribe(0);
        {
            let _guard = ScanTaskCleanupGuard {
                inner: Arc::clone(&ctrl.inner),
                scan_id: 7,
                armed: true,
            };
            // Drop without disarm() to simulate a panic/unwind inside the scan task.
        }

        let st = ctrl.status();
        assert!(cancel.is_cancelled());
        assert!(!st.running);
        assert!(st.finished);
        assert!(st.aborted);
        assert_eq!(st.exit_code, Some(2));
        assert!(st.error.as_deref().unwrap_or("").contains("unexpectedly"));

        let ev = sub.rx.try_recv().expect("synthetic terminal done event");
        assert_eq!(ev.scan_id, 7);
        assert_eq!(ev.event_type, "done");
        assert!(ev.data.contains("\"aborted\":true"));
    }

    #[test]
    fn subscribe_clamps_stale_since_id_to_next_event_id() {
        let ctrl = ScoutController::new();
        let sub = ctrl.subscribe(999_999);
        assert_eq!(sub.effective_since_id, 0);

        {
            let mut g = ctrl.inner.lock().unwrap();
            g.scan_id = 1;
            g.push_event(1, "start".to_string(), r#"{"type":"start"}"#.to_string());
        }
        let sub2 = ctrl.subscribe(999_999);
        assert_eq!(sub2.effective_since_id, 1);
        let sub3 = ctrl.subscribe(0);
        assert_eq!(sub3.effective_since_id, 0);
    }

    #[test]
    fn wg_target_meta_respects_exclusions_max_candidates_and_first_entry_wins() {
        let (priv_k, _) = test_wg_keypair(0x11);
        let (_, pub1) = test_wg_keypair(0x22);
        let (_, pub2) = test_wg_keypair(0x33);
        let (_, pub3) = test_wg_keypair(0x44);

        let raw = serde_json::json!({
            "mode": "wg",
            "private_key": priv_k,
            "max_candidates": 2,
            "exclude_endpoints": ["198.51.100.1:51820"],
            "targets": [
                {"endpoint": "198.51.100.1:51820", "peer_public_key": pub1, "label": "excluded"},
                {"endpoint": "198.51.100.2:51820", "peer_public_key": pub1, "label": "dup"},
                {"endpoint": "198.51.100.2:51820", "peer_public_key": pub2, "label": "dup"},
                {"endpoint": "198.51.100.3:51820", "peer_public_key": pub3, "label": "over-cap"}
            ]
        })
        .to_string();
        let cfg = parse_config_bytes(raw.as_bytes()).unwrap();
        let extra: ScoutStartExtra = serde_json::from_slice(raw.as_bytes()).unwrap();
        let (map, _) = build_wg_target_meta(&cfg, &extra);

        assert!(!map.contains_key(&(
            "198.51.100.1:51820".to_string(),
            Some("excluded".to_string())
        )));
        let dup = map
            .get(&("198.51.100.2:51820".to_string(), Some("dup".to_string())))
            .expect("kept target");
        assert_eq!(
            dup.peer_public_key.as_deref(),
            Some(pub1.as_str()),
            "first target entry must win on duplicate (endpoint, label)"
        );
        assert!(
            !map.contains_key(&(
                "198.51.100.3:51820".to_string(),
                Some("over-cap".to_string())
            )),
            "targets beyond max_candidates must not be inserted"
        );
    }
}
