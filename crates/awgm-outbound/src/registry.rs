use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

use awgm_proto::TargetAddr;
use awgm_proto::config::{Config, EndpointConfig, OutboundConfig};
use awgm_proto::traits::{
    DomainResolver, EndpointSwapResult, EndpointSwapSpec, OutboundLookup, OutboundRef,
};

use crate::anytls::AnytlsOutbound;
use crate::block::BlockOutbound;
#[cfg(feature = "desync")]
use crate::desync::DesyncOutbound;
use crate::direct::{
    DetourTarget, DialOptions, DirectOutbound, DomainResolverSlot, parse_duration_opt,
};
use crate::finiteproto::FiniteProtoOutbound;
use crate::group::{
    AutoGroupMode, AutoGroupOutbound, DEFAULT_PROBE_INTERVAL, DEFAULT_PROBE_TIMEOUT_MS,
    DEFAULT_TOLERANCE_MS, SelectorOutbound,
};
use crate::hysteria2::Hysteria2Outbound;
use crate::masque::MasqueOutbound;
use crate::mieru::MieruOutbound;
use crate::naive::NaiveOutbound;
use crate::shadowsocks::ShadowsocksOutbound;
use crate::socks_out::{HttpOutbound, SocksOutbound};
use crate::trojan::TrojanOutbound;
use crate::trusttunnel::TrustTunnelOutbound;
use crate::tuic::TuicOutbound;
use crate::vless::VlessOutbound;
use crate::vmess::VmessOutbound;
use crate::wireguard::WireGuardOutbound;

#[derive(Debug, Clone, Serialize)]
pub struct DelayHistoryEntry {
    pub time: String,
    pub delay: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxySnapshot {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub udp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all: Option<Vec<String>>,
    pub history: Vec<DelayHistoryEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyDelayResult {
    pub delay: u32,
}

pub struct OutboundRegistry {
    map: Arc<RwLock<HashMap<String, OutboundRef>>>,
    order: Vec<String>,
    history: Arc<RwLock<HashMap<String, Vec<DelayHistoryEntry>>>>,
    auto_groups: Vec<Arc<AutoGroupOutbound>>,
    #[cfg(feature = "desync")]
    desync_outbounds: Vec<Arc<DesyncOutbound>>,
    domain_resolver: DomainResolverSlot,
    cache_state_path: Option<std::path::PathBuf>,
    cache_save_lock: std::sync::Mutex<()>,
}

impl OutboundLookup for OutboundRegistry {
    fn get_outbound(&self, tag: &str) -> Option<OutboundRef> {
        self.get(tag)
    }
}

impl OutboundRegistry {
    /// Builds a lightweight registry directly from pre-instantiated `(tag, outbound)` entries
    /// (used by `firc-worker` / `tunvless --control` mode).
    pub fn from_entries(entries: Vec<(String, OutboundRef)>) -> Arc<Self> {
        let mut map = HashMap::with_capacity(entries.len());
        let mut order = Vec::with_capacity(entries.len());
        for (tag, ob) in entries {
            order.push(tag.clone());
            map.insert(tag, ob);
        }
        Arc::new(Self {
            map: Arc::new(RwLock::new(map)),
            order,
            history: Arc::new(RwLock::new(HashMap::new())),
            auto_groups: Vec::new(),
            #[cfg(feature = "desync")]
            desync_outbounds: Vec::new(),
            domain_resolver: Arc::new(RwLock::new(None)),
            cache_state_path: None,
            cache_save_lock: std::sync::Mutex::new(()),
        })
    }

    pub fn from_config(cfg: &Config) -> Result<Arc<Self>> {
        let default_mark = cfg.route.as_ref().and_then(|r| r.default_mark);
        let default_interface = cfg
            .route
            .as_ref()
            .and_then(|r| r.default_interface.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let default_resolver_ref = cfg
            .route
            .as_ref()
            .and_then(|r| r.default_domain_resolver.as_ref());
        let dns_default_strategy = cfg
            .dns
            .as_ref()
            .and_then(|d| d.strategy.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let map: Arc<RwLock<HashMap<String, OutboundRef>>> = Arc::new(RwLock::new(HashMap::new()));
        let history: Arc<RwLock<HashMap<String, Vec<DelayHistoryEntry>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let domain_resolver: DomainResolverSlot = Arc::new(RwLock::new(None));
        let mut order = Vec::with_capacity(cfg.outbounds.len() + cfg.endpoints.len());
        let mut auto_groups = Vec::new();
        #[cfg(feature = "desync")]
        let mut desync_outbounds = Vec::new();

        // Pass 1a: instantiate top-level sing-box 1.11+ endpoints (`wireguard`, `awg`, `masque`)
        for ep in &cfg.endpoints {
            order.push(ep.tag.clone());
            let detour = ep
                .detour
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|tag| DetourTarget {
                    tag: tag.to_string(),
                    registry: Arc::clone(&map),
                });
            let domain_resolver_tag = ep
                .domain_resolver
                .as_ref()
                .and_then(|r| r.server())
                .or_else(|| default_resolver_ref.and_then(|r| r.server()))
                .map(str::to_string);
            let domain_strategy = ep
                .domain_resolver
                .as_ref()
                .and_then(|r| r.strategy())
                .or_else(|| default_resolver_ref.and_then(|r| r.strategy()))
                .map(str::to_string)
                .or_else(|| dns_default_strategy.clone());
            let dial_opts = DialOptions {
                routing_mark: ep.routing_mark.or(default_mark),
                bind_interface: ep
                    .bind_interface
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| default_interface.clone()),
                connect_timeout: parse_duration_opt(
                    ep.connect_timeout.as_deref(),
                    Duration::from_secs(10),
                ),
                tcp_user_timeout: None,
                tcp_fast_open: ep.tcp_fast_open,
                detour,
                domain_resolver: Some(Arc::clone(&domain_resolver)),
                domain_resolver_tag,
                domain_strategy,
            };
            let built = build_endpoint_outbound(ep, dial_opts)?;
            map.write().unwrap().insert(ep.tag.clone(), built);
        }

        // Pass 1b: instantiate leaf outbounds
        for ob in &cfg.outbounds {
            order.push(ob.tag.clone());
            let detour = ob
                .detour
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|tag| DetourTarget {
                    tag: tag.to_string(),
                    registry: Arc::clone(&map),
                });
            let domain_resolver_tag = ob
                .domain_resolver
                .as_ref()
                .and_then(|r| r.server())
                .or_else(|| default_resolver_ref.and_then(|r| r.server()))
                .map(str::to_string);
            let domain_strategy = ob
                .domain_resolver
                .as_ref()
                .and_then(|r| r.strategy())
                .or_else(|| default_resolver_ref.and_then(|r| r.strategy()))
                .map(str::to_string)
                .or_else(|| dns_default_strategy.clone());
            let dial_opts = DialOptions {
                routing_mark: ob.routing_mark.or(default_mark),
                bind_interface: ob
                    .bind_interface
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| default_interface.clone()),
                connect_timeout: parse_duration_opt(
                    ob.connect_timeout.as_deref(),
                    Duration::from_secs(10),
                ),
                tcp_user_timeout: None,
                tcp_fast_open: ob.tcp_fast_open,
                detour,
                domain_resolver: Some(Arc::clone(&domain_resolver)),
                domain_resolver_tag,
                domain_strategy,
            };
            #[cfg(feature = "desync")]
            if ob.outbound_type == "desync" {
                let fb_target = ob
                    .desync_fallback
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|tag| DetourTarget {
                        tag: tag.to_string(),
                        registry: Arc::clone(&map),
                    });
                let dob = Arc::new(DesyncOutbound::from_config_with_fallback(
                    ob, dial_opts, fb_target,
                )?);
                desync_outbounds.push(Arc::clone(&dob));
                map.write()
                    .unwrap()
                    .insert(ob.tag.clone(), dob as OutboundRef);
                continue;
            }
            let built = build_leaf_outbound(ob, dial_opts)?;
            if let Some(b) = built {
                map.write().unwrap().insert(ob.tag.clone(), b);
            }
        }

        // Pass 2: instantiate selector, urltest, and fallback groups
        for ob in &cfg.outbounds {
            match ob.outbound_type.as_str() {
                "selector" => {
                    let grp: OutboundRef = Arc::new(SelectorOutbound::new(
                        ob.tag.clone(),
                        "Selector",
                        ob.outbounds.clone(),
                        ob.default.clone(),
                        Arc::clone(&map),
                    )?);
                    map.write().unwrap().insert(ob.tag.clone(), grp);
                }
                "urltest" | "fallback" => {
                    let mode = if ob.outbound_type == "fallback" {
                        AutoGroupMode::Fallback
                    } else {
                        AutoGroupMode::UrlTest {
                            tolerance_ms: ob
                                .tolerance
                                .map(u32::from)
                                .unwrap_or(DEFAULT_TOLERANCE_MS),
                        }
                    };
                    let interval =
                        parse_duration_opt(ob.interval.as_deref(), DEFAULT_PROBE_INTERVAL);
                    let grp = Arc::new(AutoGroupOutbound::new(
                        ob.tag.clone(),
                        mode,
                        ob.outbounds.clone(),
                        ob.url.clone(),
                        interval,
                        DEFAULT_PROBE_TIMEOUT_MS,
                        Arc::clone(&map),
                        Arc::clone(&history),
                    )?);
                    auto_groups.push(Arc::clone(&grp));
                    map.write()
                        .unwrap()
                        .insert(ob.tag.clone(), grp as OutboundRef);
                }
                _ => {}
            }
        }

        let cache_state_path = cfg
            .experimental
            .as_ref()
            .and_then(|e| e.cache_file.as_ref())
            .filter(|c| c.enabled)
            .map(|c| {
                let base = c
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("cache.db");
                std::path::PathBuf::from(format!("{base}.awgm-state.json"))
            });

        // Restore persisted selector group choices from sidecar JSON without touching sing-box cache.db.
        if let Some(ref state_path) = cache_state_path
            && let Ok(raw) = std::fs::read_to_string(state_path)
            && let Ok(saved) =
                serde_json::from_str::<std::collections::BTreeMap<String, String>>(&raw)
        {
            let guard = map.read().unwrap_or_else(|e| e.into_inner());
            for (group_tag, member) in saved {
                if let Some(ob) = guard.get(&group_tag)
                    && ob.kind().eq_ignore_ascii_case("Selector")
                {
                    let _ = ob.select(&member);
                }
            }
        }

        Ok(Arc::new(Self {
            map,
            order,
            history,
            auto_groups,
            #[cfg(feature = "desync")]
            desync_outbounds,
            domain_resolver,
            cache_state_path,
            cache_save_lock: std::sync::Mutex::new(()),
        }))
    }

    /// Attaches the built-in pure-Rust `DomainResolver` (`DnsServer`) so all outbounds
    /// honor `domain_resolver` / `default_domain_resolver` / `dns.strategy`.
    pub fn set_domain_resolver(&self, resolver: Arc<dyn DomainResolver>) {
        *self
            .domain_resolver
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(resolver);
    }

    /// Starts periodic health-check tasks for all `urltest` and `fallback` groups
    /// and boots any adaptive `desync` `BackgroundLearner` worker pools.
    pub fn start_background_tasks(&self) -> Vec<JoinHandle<()>> {
        #[cfg(feature = "desync")]
        for d in &self.desync_outbounds {
            d.ensure_learner_started();
        }
        self.auto_groups
            .iter()
            .map(|g| g.spawn_background())
            .collect()
    }

    /// Broadcasts a host network change event (WAN/PPPoE/LTE reconnect or address change)
    /// to every registered outbound and endpoint so persistent tunnels and pools recover immediately.
    pub fn notify_network_change(&self) {
        let obs: Vec<OutboundRef> = self
            .map
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for ob in obs {
            ob.on_network_change();
        }
    }

    pub fn get(&self, tag: &str) -> Option<OutboundRef> {
        self.map
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tag)
            .cloned()
    }

    pub fn resolve_chain(&self, tag: &str) -> Vec<String> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = tag.to_string();
        for _ in 0..8 {
            if !seen.insert(cur.clone()) {
                break;
            }
            chain.push(cur.clone());
            let Some(ob) = self.get(&cur) else {
                break;
            };
            if let Some(next) = ob.selected() {
                cur = next;
            } else if let Some(detour) = ob.detour_tag() {
                cur = detour.to_string();
            } else {
                break;
            }
        }
        chain
    }

    pub fn select(&self, group_tag: &str, member: &str) -> Result<()> {
        let ob = self
            .get(group_tag)
            .ok_or_else(|| anyhow::anyhow!("proxy '{group_tag}' not found"))?;
        ob.select(member)?;
        self.persist_selector_state();
        Ok(())
    }

    fn persist_selector_state(&self) {
        let Some(ref path) = self.cache_state_path else {
            return;
        };
        let _save_guard = self
            .cache_save_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut selections = std::collections::BTreeMap::new();
        {
            let guard = self.map.read().unwrap_or_else(|e| e.into_inner());
            for tag in &self.order {
                if let Some(ob) = guard.get(tag)
                    && ob.kind().eq_ignore_ascii_case("Selector")
                    && let Some(sel) = ob.selected()
                {
                    selections.insert(tag.clone(), sel);
                }
            }
        }
        let Ok(json) = serde_json::to_string_pretty(&selections) else {
            return;
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp_path = std::path::PathBuf::from(format!("{}.tmp", path.display()));
        if std::fs::write(&tmp_path, json).is_ok() {
            let _ = std::fs::rename(&tmp_path, path);
        }
    }

    /// Hot-swaps the upstream endpoint on a running tunnel outbound (`wireguard`, `awg`, `masque`)
    /// without restarting the process or dropping attached TUN / L3 streams.
    pub fn swap_endpoint(&self, tag: &str, spec: &EndpointSwapSpec) -> Result<EndpointSwapResult> {
        let ob = self
            .get(tag)
            .ok_or_else(|| anyhow::anyhow!("outbound '{tag}' not found"))?;
        ob.swap_endpoint(spec)
    }

    pub fn snapshot_one(&self, tag: &str) -> Option<ProxySnapshot> {
        let ob = self.get(tag)?;
        let hist = self
            .history
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tag)
            .cloned()
            .unwrap_or_default();
        Some(ProxySnapshot {
            name: ob.tag().to_string(),
            proxy_type: ob.kind().to_string(),
            udp: ob.supports_udp(),
            now: ob.selected(),
            all: ob.all_members(),
            history: hist,
        })
    }

    pub fn snapshot_all(&self) -> HashMap<String, ProxySnapshot> {
        let mut out = HashMap::with_capacity(self.order.len());
        for tag in &self.order {
            if let Some(snap) = self.snapshot_one(tag) {
                out.insert(tag.clone(), snap);
            }
        }
        out
    }

    /// Returns live diagnostics snapshots for all registered `type: "desync"` outbounds.
    pub fn desync_status_all(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        for tag in &self.order {
            if let Some(ob) = self.get(tag)
                && let Some(st) = ob.desync_status()
            {
                out.push(st);
            }
        }
        out
    }

    /// Returns a map `tag -> diagnostics` for all registered `type: "desync"` outbounds
    /// (matching Clash API `GET/DELETE /desync` contract).
    pub fn desync_status_map(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut out = serde_json::Map::new();
        for tag in &self.order {
            if let Some(ob) = self.get(tag)
                && let Some(st) = ob.desync_status()
            {
                out.insert(tag.clone(), st);
            }
        }
        out
    }

    /// Best-effort flush of all `type: "desync"` persistence snapshots to disk (called on shutdown).
    pub fn flush_desync_caches(&self) {
        for tag in &self.order {
            if let Some(ob) = self.get(tag) {
                ob.flush_desync_cache();
            }
        }
    }

    /// Returns a live diagnostics snapshot for a specific `type: "desync"` outbound.
    pub fn desync_status(&self, tag: &str) -> Option<serde_json::Value> {
        self.get(tag).and_then(|ob| ob.desync_status())
    }

    /// Clears adaptive desync strategy caches & learner backoff for one outbound (or all when `tag` is `None`).
    pub fn clear_desync_cache(&self, tag: Option<&str>) -> Result<usize> {
        if let Some(t) = tag {
            let ob = self
                .get(t)
                .ok_or_else(|| anyhow::anyhow!("outbound '{t}' not found"))?;
            ob.clear_desync_cache()?;
            return Ok(1);
        }
        let mut cleared = 0usize;
        for name in &self.order {
            if let Some(ob) = self.get(name)
                && ob.desync_status().is_some()
                && ob.clear_desync_cache().is_ok()
            {
                cleared += 1;
            }
        }
        Ok(cleared)
    }

    /// Performs an HTTP GET latency probe through outbound `tag` (for Clash API `/proxies/:name/delay`).
    pub async fn test_delay(&self, tag: &str, url: &str, timeout_ms: u64) -> Result<u32> {
        let ob = self
            .get(tag)
            .ok_or_else(|| anyhow::anyhow!("proxy '{tag}' not found"))?;
        let ms = probe_outbound_delay(ob, url, timeout_ms).await?;
        record_delay_history(&self.history, tag, ms);
        Ok(ms)
    }
}

pub(crate) fn record_delay_history(
    history: &RwLock<HashMap<String, Vec<DelayHistoryEntry>>>,
    tag: &str,
    ms: u32,
) {
    if let Ok(mut h) = history.write() {
        let entry = h.entry(tag.to_string()).or_default();
        entry.push(DelayHistoryEntry {
            time: format_rfc3339_utc_now(),
            delay: ms,
        });
        if entry.len() > 10 {
            entry.remove(0);
        }
    }
}

/// Builds any single leaf outbound (returns `None` for group types `selector`/`urltest`/`fallback`).
pub fn build_leaf_outbound(
    ob: &OutboundConfig,
    dial_opts: DialOptions,
) -> Result<Option<OutboundRef>> {
    match ob.outbound_type.as_str() {
        "direct" | "dns" => Ok(Some(Arc::new(DirectOutbound::new(
            ob.tag.clone(),
            dial_opts,
        )))),
        "block" => Ok(Some(Arc::new(BlockOutbound::new(ob.tag.clone())))),
        "shadowsocks" => Ok(Some(Arc::new(ShadowsocksOutbound::from_config(
            ob, dial_opts,
        )?))),
        "vless" => Ok(Some(Arc::new(VlessOutbound::from_config(ob, dial_opts)?))),
        "vmess" => Ok(Some(Arc::new(VmessOutbound::from_config(ob, dial_opts)?))),
        "trojan" => Ok(Some(Arc::new(TrojanOutbound::from_config(ob, dial_opts)?))),
        "anytls" => Ok(Some(Arc::new(AnytlsOutbound::from_config(ob, dial_opts)?))),
        "socks" | "socks5" => Ok(Some(Arc::new(SocksOutbound::from_config(ob, dial_opts)?))),
        "http" => Ok(Some(Arc::new(HttpOutbound::from_config(ob, dial_opts)?))),
        "hysteria2" => Ok(Some(Arc::new(Hysteria2Outbound::from_config(
            ob, dial_opts,
        )?))),
        "tuic" => Ok(Some(Arc::new(TuicOutbound::from_config(ob, dial_opts)?))),
        "naive" => Ok(Some(Arc::new(NaiveOutbound::from_config(ob, dial_opts)?))),
        "mieru" => Ok(Some(Arc::new(MieruOutbound::from_config(ob, dial_opts)?))),
        "trusttunnel" => Ok(Some(Arc::new(TrustTunnelOutbound::from_config(
            ob, dial_opts,
        )?))),
        "finiteproto" => Ok(Some(Arc::new(FiniteProtoOutbound::from_config(
            ob, dial_opts,
        )?))),
        "wireguard" | "awg" | "masque" => Ok(Some(build_endpoint_outbound(
            &ob.to_endpoint_config(),
            dial_opts,
        )?)),
        #[cfg(feature = "desync")]
        "desync" => Ok(Some(Arc::new(DesyncOutbound::from_config(ob, dial_opts)?))),
        #[cfg(not(feature = "desync"))]
        "desync" => bail!(
            "desync outbound '{}' is disabled in this 'lite' build of awgm-core",
            ob.tag
        ),
        "selector" | "urltest" | "fallback" => Ok(None),
        other => bail!("unsupported outbound type '{}' (tag '{}')", other, ob.tag),
    }
}

/// Builds a sing-box `endpoints` entry (`wireguard`, `awg`, or `masque`) as an `OutboundRef`.
pub fn build_endpoint_outbound(ep: &EndpointConfig, dial_opts: DialOptions) -> Result<OutboundRef> {
    match ep.endpoint_type.as_str() {
        "wireguard" | "awg" => Ok(Arc::new(WireGuardOutbound::from_endpoint(ep, dial_opts)?)),
        "masque" => Ok(Arc::new(MasqueOutbound::from_endpoint(ep, dial_opts)?)),
        other => bail!("unsupported endpoint type '{}' (tag '{}')", other, ep.tag),
    }
}

/// Performs an HTTP/HTTPS GET probe through `ob` and returns `(handshake_ms, first_byte_ms)`.
pub async fn probe_outbound_delay_timed(
    ob: OutboundRef,
    url: &str,
    timeout_ms: u64,
) -> Result<(u32, u32)> {
    let (is_https, host, port, path) = parse_probe_url(url)?;
    let default_port = if is_https { 443 } else { 80 };
    let target = TargetAddr::from_host_port(&host, port);
    let timeout = Duration::from_millis(timeout_ms.clamp(100, 60_000));
    let start = Instant::now();

    let probe_fut = async {
        let mut stream = ob.dial_tcp(&target).await?;
        let hs_ms = start.elapsed().as_millis().max(1) as u32;
        let base_host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_hdr = if port == default_port {
            base_host
        } else {
            format!("{base_host}:{port}")
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: awgm-core\r\nConnection: close\r\n\r\n"
        );
        if is_https {
            let tls_cfg =
                awgm_crypto::tls::build_tls_client_config(&["http/1.1".to_string()], false)?;
            let connector = tokio_rustls::TlsConnector::from(tls_cfg);
            let sni_clean = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let sni = rustls::pki_types::ServerName::try_from(sni_clean)
                .map_err(|_| anyhow::anyhow!("invalid SNI '{host}'"))?;
            let mut tls = connector.connect(sni, stream).await?;
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await?;
            let mut resp = [0u8; 5];
            tls.read_exact(&mut resp)
                .await
                .context("short or empty HTTPS delay probe response")?;
            if &resp != b"HTTP/" {
                bail!("invalid HTTPS delay probe response");
            }
        } else {
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;
            let mut resp = [0u8; 5];
            stream
                .read_exact(&mut resp)
                .await
                .context("short or empty HTTP delay probe response")?;
            if &resp != b"HTTP/" {
                bail!("invalid HTTP delay probe response");
            }
        }
        let ttfb_ms = start.elapsed().as_millis().max(u128::from(hs_ms)) as u32;
        Ok::<(u32, u32), anyhow::Error>((hs_ms, ttfb_ms))
    };

    tokio::time::timeout(timeout, probe_fut)
        .await
        .context("delay test timed out")?
}

/// Validates an HTTP/HTTPS probe URL using the exact parser used by runtime health probes.
pub fn validate_probe_url(url: &str) -> Result<()> {
    parse_probe_url(url)?;
    Ok(())
}

pub async fn probe_outbound_delay(ob: OutboundRef, url: &str, timeout_ms: u64) -> Result<u32> {
    probe_outbound_delay_timed(ob, url, timeout_ms)
        .await
        .map(|(_, ttfb_ms)| ttfb_ms)
}

/// Parses legacy POSIX `inet_aton` / WHATWG IPv4 shorthand literals (`127.1`, `2130706433`,
/// `0x7f000001`, `0177.0.0.1`, `192.168.1`, `0`) that OS `getaddrinfo` resolves directly
/// without DNS.
fn parse_legacy_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = [0u64; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() {
            return None;
        }
        let val = if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else if p.len() > 1 && p.starts_with('0') {
            if !p.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return None;
            }
            u64::from_str_radix(&p[1..], 8).ok()?
        } else {
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.parse::<u64>().ok()?
        };
        vals[i] = val;
    }
    let raw: u32 = match parts.len() {
        1 => u32::try_from(vals[0]).ok()?,
        2 => {
            if vals[0] > 0xFF || vals[1] > 0x00FF_FFFF {
                return None;
            }
            ((vals[0] as u32) << 24) | (vals[1] as u32)
        }
        3 => {
            if vals[0] > 0xFF || vals[1] > 0xFF || vals[2] > 0xFFFF {
                return None;
            }
            ((vals[0] as u32) << 24) | ((vals[1] as u32) << 16) | (vals[2] as u32)
        }
        4 => {
            if vals[0] > 0xFF || vals[1] > 0xFF || vals[2] > 0xFF || vals[3] > 0xFF {
                return None;
            }
            ((vals[0] as u32) << 24)
                | ((vals[1] as u32) << 16)
                | ((vals[2] as u32) << 8)
                | (vals[3] as u32)
        }
        _ => unreachable!(),
    };
    Some(std::net::Ipv4Addr::from(raw))
}

fn is_local_or_private_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.to_ascii_lowercase().ends_with(".localhost")
    {
        return true;
    }
    let ip = match trimmed.parse::<std::net::IpAddr>() {
        Ok(ip) => ip,
        Err(_) => match parse_legacy_ipv4(trimmed) {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => return false,
        },
    };
    let ip = match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        other => other,
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0
                || o[0] >= 224
                || v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xFE00) == 0xFC00
                || (s[0] & 0xFFC0) == 0xFE80
        }
    }
}

fn validate_redirect_hop(
    redirect_hop: usize,
    is_https: bool,
    host: &str,
    current_url: &str,
    seen_https: &mut bool,
    initial_is_local: &mut bool,
) -> Result<()> {
    if redirect_hop == 0 {
        *seen_https = is_https;
        *initial_is_local = is_local_or_private_host(host);
    } else {
        if *seen_https && !is_https {
            bail!("refusing HTTPS-to-HTTP redirect downgrade to {current_url}");
        }
        if !*initial_is_local && is_local_or_private_host(host) {
            bail!("refusing redirect from public URL to local/private host '{host}'");
        }
        *seen_https |= is_https;
    }
    Ok(())
}

fn resolve_redirect_location(
    is_https: bool,
    host_hdr: &str,
    current_url: &str,
    loc: &str,
) -> Result<String> {
    let scheme = if is_https { "https" } else { "http" };
    let loc_lower = loc.to_ascii_lowercase();
    if loc_lower.starts_with("http://") || loc_lower.starts_with("https://") {
        Ok(loc.to_string())
    } else if loc.starts_with("//") {
        Ok(format!("{scheme}:{loc}"))
    } else if loc.starts_with('/') {
        Ok(format!("{scheme}://{host_hdr}{loc}"))
    } else {
        bail!("unsupported relative redirect '{loc}' from {current_url}");
    }
}

/// Downloads an HTTP/HTTPS URL through `ob` (supporting up to 3 redirects, `Content-Length`,
/// chunked transfer-encoding, and a strict `max_bytes` cap) for remote `rule_set` updates.
pub async fn fetch_http_bytes_via_outbound(
    ob: OutboundRef,
    url: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let deadline = tokio::time::Instant::now() + timeout;
    let mut current_url = url.to_string();
    let mut seen_https = false;
    let mut initial_is_local = false;
    for redirect_hop in 0..=3 {
        let (is_https, host, port, path) = parse_probe_url(&current_url)?;
        validate_redirect_hop(
            redirect_hop,
            is_https,
            &host,
            &current_url,
            &mut seen_https,
            &mut initial_is_local,
        )?;
        let default_port = if is_https { 443 } else { 80 };
        let target = TargetAddr::from_host_port(&host, port);
        let base_host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_hdr = if port == default_port {
            base_host
        } else {
            format!("{base_host}:{port}")
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: awgm-core\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );

        let rem = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or_else(|| anyhow::anyhow!("remote fetch timeout for {current_url}"))?;
        let mut raw_stream: awgm_proto::ProxyStream = tokio::time::timeout(rem, async {
            let tcp = ob.dial_tcp(&target).await?;
            if is_https {
                let tls_cfg =
                    awgm_crypto::tls::build_tls_client_config(&["http/1.1".to_string()], false)?;
                let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                let sni = rustls::pki_types::ServerName::try_from(host.clone())
                    .map_err(|_| anyhow::anyhow!("invalid TLS SNI '{host}'"))?;
                let tls = connector.connect(sni, tcp).await?;
                Ok::<awgm_proto::ProxyStream, anyhow::Error>(Box::new(tls))
            } else {
                Ok(tcp)
            }
        })
        .await
        .with_context(|| format!("remote fetch connect timeout for {current_url}"))??;

        let rem = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .ok_or_else(|| anyhow::anyhow!("remote fetch timeout for {current_url}"))?;
        let raw_resp = tokio::time::timeout(rem, async {
            raw_stream.write_all(req.as_bytes()).await?;
            raw_stream.flush().await?;
            let mut out = Vec::with_capacity(8192);
            let mut buf = vec![0u8; 8192];
            let hard_cap = max_bytes.saturating_add(16_384);
            loop {
                let n = raw_stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > hard_cap {
                    bail!("remote response exceeds {max_bytes} byte limit");
                }
                out.extend_from_slice(&buf[..n]);
            }
            Ok::<Vec<u8>, anyhow::Error>(out)
        })
        .await
        .with_context(|| format!("remote fetch read timeout for {current_url}"))??;

        let head_end = raw_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from {current_url}"))?;
        let head_str = std::str::from_utf8(&raw_resp[..head_end])
            .context("non-UTF-8 HTTP response headers")?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut location: Option<String> = None;
        let mut is_chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("location") {
                    location = Some(v.trim().to_string());
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
        }
        if matches!(status_code, 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = location
        {
            current_url = resolve_redirect_location(is_https, &host_hdr, &current_url, &loc)?;
            continue;
        }
        if !(200..300).contains(&status_code) {
            bail!("HTTP {status_code} fetching {current_url}");
        }
        let body_slice = &raw_resp[head_end + 4..];
        let body = if is_chunked {
            decode_http_chunked_body(body_slice, max_bytes)?
        } else {
            if body_slice.len() > max_bytes {
                bail!("remote body exceeds {max_bytes} byte limit");
            }
            body_slice.to_vec()
        };
        return Ok(body);
    }
    bail!("too many HTTP redirects fetching {url}")
}

fn decode_http_chunked_body(mut data: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            bail!("truncated chunked HTTP body");
        };
        let size_str = std::str::from_utf8(&data[..crlf])
            .context("invalid UTF-8 chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let sz = usize::from_str_radix(size_str, 16)
            .with_context(|| format!("invalid hex chunk size '{size_str}'"))?;
        data = &data[crlf + 2..];
        if sz == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(sz) > max_bytes {
            bail!("chunked remote body exceeds {max_bytes} byte limit");
        }
        if data.len() < sz + 2 {
            bail!("truncated chunk payload in HTTP body");
        }
        out.extend_from_slice(&data[..sz]);
        data = &data[sz + 2..];
    }
}

pub(crate) fn format_rfc3339_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_rfc3339_utc(secs)
}

pub(crate) fn format_rfc3339_utc(secs_since_epoch: u64) -> String {
    let days = (secs_since_epoch / 86_400) as i64;
    let rem = secs_since_epoch % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil_from_days algorithm (exact Gregorian calendar conversion)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn parse_probe_url(url: &str) -> Result<(bool, String, u16, String)> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("invalid control or whitespace character in probe URL");
    }
    let (is_https, rest) = if let Some((scheme, after)) = url.split_once("://")
        && !scheme.contains(['/', '?', '#'])
    {
        if scheme.eq_ignore_ascii_case("https") {
            (true, after)
        } else if scheme.eq_ignore_ascii_case("http") {
            (false, after)
        } else {
            bail!("unsupported probe URL scheme '{scheme}': {url}");
        }
    } else {
        (false, url)
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') {
        bail!("userinfo is not allowed in probe URL: {url}");
    }
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            bail!("unterminated IPv6 bracket in probe URL: {url}");
        };
        ipv6.parse::<std::net::Ipv6Addr>()
            .with_context(|| format!("invalid IPv6 address in probe URL: {url}"))?;
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .with_context(|| format!("invalid port in probe URL: {url}"))?
        } else if tail.is_empty() {
            default_port
        } else {
            bail!("invalid authority in probe URL: {url}");
        };
        (ipv6.to_string(), port)
    } else if authority.parse::<std::net::Ipv6Addr>().is_ok() {
        (authority.to_string(), default_port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            bail!("invalid unbracketed host with ':' in probe URL: {url}");
        }
        let port_num = p
            .parse::<u16>()
            .with_context(|| format!("invalid port in probe URL: {url}"))?;
        (h.to_string(), port_num)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() || port == 0 || host.contains(['[', ']']) {
        bail!("invalid probe URL: {url}");
    }
    Ok((is_https, host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rfc3339_utc_correctly() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_735_689_599), "2024-12-31T23:59:59Z");
    }

    #[test]
    fn parses_probe_url_schemes_queries_and_rejects_invalid() {
        assert_eq!(
            parse_probe_url("HTTPS://www.gstatic.com?q=1#frag").unwrap(),
            (
                true,
                "www.gstatic.com".to_string(),
                443,
                "/?q=1".to_string()
            )
        );
        assert_eq!(
            parse_probe_url("http://[::1]:8080/generate_204#top").unwrap(),
            (false, "::1".to_string(), 8080, "/generate_204".to_string())
        );
        assert_eq!(
            parse_probe_url("example.com/check?next=https://other.com#https://frag").unwrap(),
            (
                false,
                "example.com".to_string(),
                80,
                "/check?next=https://other.com".to_string()
            )
        );
        assert!(parse_probe_url("ftp://example.com/a").is_err());
        assert!(parse_probe_url("https://example.com:0/").is_err());
        assert!(parse_probe_url("http://example.com:99999/").is_err());
        assert!(parse_probe_url("https://example.com:abc/").is_err());
        assert!(parse_probe_url("http://example.com:/").is_err());
        assert!(parse_probe_url("http://a:b:80/").is_err());
        assert!(parse_probe_url("http://[not-ipv6]/").is_err());
    }

    #[tokio::test]
    async fn detour_chains_http_outbound_through_socks5_outbound() {
        use tokio::net::TcpListener;

        // Mock HTTP CONNECT hop (target reached via SOCKS5 entry)
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let http_task = tokio::spawn(async move {
            let (mut s, _) = http_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with("CONNECT final.test:443 HTTP/1.1\r\n"));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut msg = [0u8; 6];
            s.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"DETOUR");
            s.write_all(b"CHAIN!").await.unwrap();
        });

        // Mock SOCKS5 entry hop forwarding to `http_addr`
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let socks_task = tokio::spawn(async move {
            let (mut cli, _) = socks_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            cli.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00]);
            cli.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 3];
            cli.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x05, 0x01, 0x00]);
            let dst = TargetAddr::decode_socks5_async(&mut cli).await.unwrap();
            assert_eq!(dst, TargetAddr::Ip(http_addr));
            cli.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            let mut upstream = tokio::net::TcpStream::connect(http_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut cli, &mut upstream).await;
        });

        let raw_cfg = format!(
            r#"{{
                "outbounds": [
                    {{"type": "socks", "tag": "entry-socks", "server": "{}", "server_port": {}}},
                    {{"type": "http", "tag": "exit-http", "server": "{}", "server_port": {}, "detour": "entry-socks"}}
                ]
            }}"#,
            socks_addr.ip(),
            socks_addr.port(),
            http_addr.ip(),
            http_addr.port(),
        );
        let cfg = Config::from_json_str(&raw_cfg).unwrap();
        let reg = OutboundRegistry::from_config(&cfg).unwrap();
        assert_eq!(
            reg.resolve_chain("exit-http"),
            vec!["exit-http".to_string(), "entry-socks".to_string()]
        );

        let ob = reg.get("exit-http").unwrap();
        let mut stream = ob
            .dial_tcp(&TargetAddr::from_host_port("final.test", 443))
            .await
            .unwrap();
        stream.write_all(b"DETOUR").await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = [0u8; 6];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"CHAIN!");

        drop(stream);
        http_task.await.unwrap();
        socks_task.await.unwrap();
    }

    #[test]
    fn registry_notify_network_change_broadcasts_to_all_entries() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingOutbound {
            tag: String,
            hits: Arc<AtomicUsize>,
        }
        impl awgm_proto::Outbound for CountingOutbound {
            fn tag(&self) -> &str {
                &self.tag
            }
            fn kind(&self) -> &'static str {
                "Counting"
            }
            fn dial_tcp<'a>(
                &'a self,
                _t: &'a TargetAddr,
            ) -> awgm_proto::BoxFuture<'a, Result<awgm_proto::ProxyStream>> {
                Box::pin(async { bail!("unused") })
            }
            fn on_network_change(&self) {
                self.hits.fetch_add(1, Ordering::AcqRel);
            }
        }

        let hits = Arc::new(AtomicUsize::new(0));
        let reg = OutboundRegistry::from_entries(vec![
            (
                "ob1".to_string(),
                Arc::new(CountingOutbound {
                    tag: "ob1".to_string(),
                    hits: Arc::clone(&hits),
                }),
            ),
            (
                "ob2".to_string(),
                Arc::new(CountingOutbound {
                    tag: "ob2".to_string(),
                    hits: Arc::clone(&hits),
                }),
            ),
        ]);
        reg.notify_network_change();
        assert_eq!(hits.load(Ordering::Acquire), 2);
    }

    #[test]
    fn cache_file_persists_and_restores_selector_choices() {
        let dir = std::env::temp_dir().join(format!("awgm-cache-file-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let base_db = dir.join("cache.db");
        let sidecar = dir.join("cache.db.awgm-state.json");
        let _ = std::fs::remove_file(&sidecar);

        let cfg_json = serde_json::json!({
            "outbounds": [
                {"type": "direct", "tag": "node-a"},
                {"type": "block", "tag": "node-b"},
                {"type": "selector", "tag": "proxy", "outbounds": ["node-a", "node-b"], "default": "node-a"}
            ],
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": base_db.to_string_lossy()
                }
            }
        });
        let cfg: Config = serde_json::from_value(cfg_json).unwrap();

        let reg1 = OutboundRegistry::from_config(&cfg).unwrap();
        assert_eq!(
            reg1.snapshot_one("proxy").unwrap().now.as_deref(),
            Some("node-a")
        );
        reg1.select("proxy", "node-b").unwrap();
        assert!(sidecar.exists());

        // Fresh registry restores "node-b" automatically!
        let reg2 = OutboundRegistry::from_config(&cfg).unwrap();
        assert_eq!(
            reg2.snapshot_one("proxy").unwrap().now.as_deref(),
            Some("node-b")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fetch_http_bytes_rejects_redirect_to_local_and_https_downgrade() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct MockHttpOutbound {
            response: Vec<u8>,
        }
        impl awgm_proto::Outbound for MockHttpOutbound {
            fn tag(&self) -> &str {
                "mock"
            }
            fn kind(&self) -> &'static str {
                "Mock"
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> awgm_proto::BoxFuture<'a, Result<awgm_proto::ProxyStream>> {
                let resp = self.response.clone();
                Box::pin(async move {
                    let (client, mut server) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        let mut req_buf = [0u8; 512];
                        let _ = server.read(&mut req_buf).await;
                        let _ = server.write_all(&resp).await;
                        let _ = server.shutdown().await;
                    });
                    Ok(Box::new(client) as awgm_proto::ProxyStream)
                })
            }
        }

        // Redirect from public HTTP URL to loopback/private/localhost/legacy-inet_aton IPv4 must be rejected.
        for target_loc in [
            "http://127.0.0.1:8080/secret",
            "http://127.1:8080/secret",
            "http://2130706433/secret",
            "http://0x7f000001/secret",
            "http://0177.0.0.1/secret",
            "http://192.168.1/admin",
            "http://3232258561/admin",
            "http://0/secret",
            "http://192.168.1.1/admin",
            "http://localhost/internal",
            "http://[::ffff:127.0.0.1]/secret",
            "//10.0.0.1/private",
        ] {
            let ob: OutboundRef = Arc::new(MockHttpOutbound {
                response: format!(
                    "HTTP/1.1 302 Found\r\nLocation: {target_loc}\r\nContent-Length: 0\r\n\r\n"
                )
                .into_bytes(),
            });
            let err = fetch_http_bytes_via_outbound(
                ob,
                "http://93.184.216.34/rules.json",
                1024,
                Duration::from_secs(2),
            )
            .await
            .expect_err("redirect to local/private host must fail");
            assert!(
                err.to_string().contains("local/private"),
                "unexpected error for {target_loc}: {err}"
            );
        }

        // HTTPS-to-HTTP downgrade (both lowercase and uppercase `HTTP://`) and mid-chain
        // `http -> https -> http` downgrade must be rejected.
        let mut seen_https = false;
        let mut init_local = false;
        let (h0_https, h0_host, _, _) = parse_probe_url("https://example.com/rules.srs").unwrap();
        validate_redirect_hop(
            0,
            h0_https,
            &h0_host,
            "https://example.com/rules.srs",
            &mut seen_https,
            &mut init_local,
        )
        .unwrap();
        for downgrade_loc in [
            "http://example.com/rules.srs",
            "HTTP://example.com/rules.srs",
        ] {
            let next_url = resolve_redirect_location(
                true,
                "example.com",
                "https://example.com/rules.srs",
                downgrade_loc,
            )
            .unwrap();
            let (h1_https, h1_host, _, _) = parse_probe_url(&next_url).unwrap();
            let err = validate_redirect_hop(
                1,
                h1_https,
                &h1_host,
                &next_url,
                &mut seen_https,
                &mut init_local,
            )
            .expect_err("https -> http downgrade must be rejected");
            assert!(err.to_string().contains("downgrade"), "unexpected: {err}");
        }

        // Mid-chain `http -> https -> http` downgrade must also be rejected.
        let mut chain_https = false;
        let mut chain_local = false;
        validate_redirect_hop(
            0,
            false,
            "example.com",
            "http://example.com/a",
            &mut chain_https,
            &mut chain_local,
        )
        .unwrap();
        validate_redirect_hop(
            1,
            true,
            "example.com",
            "https://example.com/b",
            &mut chain_https,
            &mut chain_local,
        )
        .unwrap();
        assert!(
            validate_redirect_hop(
                2,
                false,
                "example.com",
                "http://example.com/c",
                &mut chain_https,
                &mut chain_local,
            )
            .is_err()
        );

        // Userinfo `@` and stray brackets `[` / `]` in URL authority must be rejected.
        assert!(parse_probe_url("http://public.example@127.0.0.1/").is_err());
        assert!(parse_probe_url("http://127.0.0.1]:8080/secret").is_err());
        assert!(parse_probe_url("http://192.168.1.1]/admin").is_err());
        assert!(parse_probe_url("http://localhost]/internal").is_err());
        assert!(parse_probe_url("http://127.0.0.1[/secret").is_err());

        // Redirects carrying stray brackets must also fail before dialing.
        for bracket_loc in [
            "http://127.0.0.1]:8080/secret",
            "http://192.168.1.1]/admin",
            "http://localhost]/internal",
        ] {
            let ob: OutboundRef = Arc::new(MockHttpOutbound {
                response: format!(
                    "HTTP/1.1 302 Found\r\nLocation: {bracket_loc}\r\nContent-Length: 0\r\n\r\n"
                )
                .into_bytes(),
            });
            assert!(
                fetch_http_bytes_via_outbound(
                    ob,
                    "http://93.184.216.34/rules.json",
                    1024,
                    Duration::from_secs(2),
                )
                .await
                .is_err(),
                "redirect with stray bracket {bracket_loc} must fail"
            );
        }

        // `is_local_or_private_host` recognizes loopback, RFC 1918, CGNAT, ULA, IPv4-mapped,
        // localhost, stray brackets, and legacy POSIX `inet_aton` IPv4 shorthand forms.
        assert!(is_local_or_private_host("localhost"));
        assert!(is_local_or_private_host("localhost]"));
        assert!(is_local_or_private_host("sub.localhost."));
        assert!(is_local_or_private_host("127.0.0.1"));
        assert!(is_local_or_private_host("127.0.0.1]"));
        assert!(is_local_or_private_host("127.1"));
        assert!(is_local_or_private_host("2130706433"));
        assert!(is_local_or_private_host("0x7f000001"));
        assert!(is_local_or_private_host("0177.0.0.1"));
        assert!(is_local_or_private_host("192.168.1"));
        assert!(is_local_or_private_host("10.1"));
        assert!(is_local_or_private_host("0"));
        assert!(is_local_or_private_host("::ffff:192.168.1.1"));
        assert!(is_local_or_private_host("fc00::1"));
        assert!(!is_local_or_private_host("93.184.216.34"));
        assert!(!is_local_or_private_host("example.com"));
    }
}
