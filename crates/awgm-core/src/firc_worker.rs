use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::Ipv4Net;
use portable_atomic::AtomicU64;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

use awgm_api::FircEmitter;
use awgm_inbound::http_proxy::serve_http_or_mixed_listener;
use awgm_inbound::redirect::get_original_dst;
use awgm_inbound::relay::{InboundRuntime, normalize_sockaddr, relay_tcp_forced};
use awgm_inbound::run_tun_channel_with_ready;
use awgm_outbound::block::BlockOutbound;
use awgm_outbound::direct::DialOptions;
use awgm_outbound::{OutboundRegistry, build_leaf_outbound, probe_outbound_delay_timed};
use awgm_proto::config::{
    Config, InboundConfig, InboundUser, OutboundConfig, RouteConfig, StringOrVec, TunChannelConfig,
};
use awgm_proto::link::{ParsedLink, is_supported_link_scheme, parse_proxy_link, percent_decode};
use awgm_proto::{
    BoxFuture, FircEvent, Outbound, OutboundRef, PacketStream, ProxyStream, StatsRegistry,
    TargetAddr,
};
use awgm_router::Router;

const CTL_STDIN_MAX: usize = 1024 * 1024;
const CMD_MAX_LINES: usize = 4096;
const CTL_ACTIVE_MAX: usize = 8;
const STANDALONE_ACTIVE_MAX: usize = 64;
const CTL_MAP_MAX: usize = 65_536;
const CTL_ASK_MAX: usize = 256;
const FIRC_LINE_MAX_BYTES: usize = 1023; // `fircd` `FIRC_TUN_LINE_MAX = 1024` including '\n'
const PROBE_URL: &str = "http://www.gstatic.com/generate_204";
const MAX_PROBE_URLS: usize = 8;
const MISS_WAIT_TIMEOUT: Duration = Duration::from_millis(1500);
const NO_NODE_RETRY_SECS: u32 = 5;
const DESYNC_STATS_MAX_BYTES: usize = 512 * 1024;
static DESYNC_STATS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProbeMatchMode {
    #[default]
    Any,
    All,
}

impl ProbeMatchMode {
    fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "any" | "or" => Ok(Self::Any),
            "all" | "and" => Ok(Self::All),
            other => bail!("invalid --probe-match '{other}' (expected any|all)"),
        }
    }
}

fn validate_and_push_probe_url(
    dst: &mut Vec<String>,
    raw: &str,
    require_non_empty: bool,
) -> Result<()> {
    let mut added_any = false;
    for part in raw.split([',', '\n']) {
        let u = part.trim();
        if u.is_empty() {
            continue;
        }
        awgm_outbound::registry::validate_probe_url(u)
            .with_context(|| format!("invalid --probe-url '{u}'"))?;
        added_any = true;
        if !dst.iter().any(|existing| existing == u) {
            if dst.len() >= MAX_PROBE_URLS {
                bail!("too many --probe-url entries (max {MAX_PROBE_URLS})");
            }
            dst.push(u.to_string());
        }
    }
    if require_non_empty && !added_any {
        bail!("--probe-url requires at least one non-empty http:// or https:// URL");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpreadMode {
    Connection,
    Site,
    SiteClient,
}

impl SpreadMode {
    fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "connection" => Ok(Self::Connection),
            "site" => Ok(Self::Site),
            "site-client" => Ok(Self::SiteClient),
            other => bail!("invalid --by mode '{other}' (expected connection|site|site-client)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FircArgs {
    pub control: bool,
    pub dev: String,
    pub addr: String,
    pub routes: Vec<String>,
    pub table: Option<u32>,
    pub active: usize,
    pub by: SpreadMode,
    pub interval_s: u64,
    pub silence_s: u64,
    pub failback: bool,
    pub timeout_s: u64,
    pub mark: Option<u32>,
    pub bind_dev: Option<String>,
    pub tcp_port: Option<u16>,
    pub tcp_pool: Option<Ipv4Net>,
    pub insecure: bool,
    pub ca_path: Option<String>,
    pub fp: Option<String>,
    pub no_probe: bool,
    pub no_retry: bool,
    pub list: bool,
    pub probe: bool,
    pub probe_urls: Vec<String>,
    pub probe_match: ProbeMatchMode,
    pub jobs: usize,
    pub want_nodes: Vec<usize>,
    pub show_version: bool,
    pub show_help: bool,
    pub sources: Vec<String>,
}

impl Default for FircArgs {
    fn default() -> Self {
        Self {
            control: false,
            dev: "tunvless0".to_string(),
            addr: "203.0.113.1/32".to_string(),
            routes: Vec::new(),
            table: None,
            active: 1,
            by: SpreadMode::Connection,
            interval_s: 60,
            silence_s: 20,
            failback: false,
            timeout_s: 8,
            mark: None,
            bind_dev: None,
            tcp_port: None,
            tcp_pool: None,
            insecure: false,
            ca_path: None,
            fp: None,
            no_probe: false,
            no_retry: false,
            list: false,
            probe: false,
            probe_urls: Vec::new(),
            probe_match: ProbeMatchMode::Any,
            jobs: 1,
            want_nodes: Vec::new(),
            show_version: false,
            show_help: false,
            sources: Vec::new(),
        }
    }
}

fn parse_u32_radix(s: &str) -> Result<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).with_context(|| format!("invalid hex uint '{s}'"))
    } else {
        t.parse::<u32>()
            .with_context(|| format!("invalid uint '{s}'"))
    }
}

impl FircArgs {
    /// Returns the effective probe URLs (explicit `--probe-url` / `AWGM_PROBE_URLS`, or default `PROBE_URL`).
    pub fn effective_probe_urls(&self) -> Vec<String> {
        if self.probe_urls.is_empty() {
            vec![PROBE_URL.to_string()]
        } else {
            self.probe_urls.clone()
        }
    }

    pub fn parse(args: &[String]) -> Result<Self> {
        let env_urls = std::env::var("AWGM_PROBE_URLS").ok();
        let env_match = std::env::var("AWGM_PROBE_MATCH").ok();
        Self::parse_with_env(args, env_urls.as_deref(), env_match.as_deref())
    }

    fn parse_with_env(
        args: &[String],
        env_probe_urls: Option<&str>,
        env_probe_match: Option<&str>,
    ) -> Result<Self> {
        let mut cfg = Self::default();
        let mut probe_match_explicit = false;
        let mut i = 0usize;
        let next_val = |idx: &mut usize, flag: &str| -> Result<String> {
            let val = args
                .get(*idx + 1)
                .ok_or_else(|| anyhow::anyhow!("flag '{flag}' requires a value"))?;
            *idx += 2;
            Ok(val.clone())
        };

        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--" {
                cfg.sources.extend(args[i + 1..].iter().cloned());
                break;
            }
            match arg {
                "--control" => {
                    cfg.control = true;
                    i += 1;
                }
                "-d" | "--dev" => {
                    let v = next_val(&mut i, arg)?;
                    if v.is_empty() || v.len() >= 16 {
                        bail!("device name must be 1..15 characters");
                    }
                    cfg.dev = v;
                }
                "-a" | "--addr" => {
                    let v = next_val(&mut i, arg)?;
                    v.parse::<Ipv4Net>()
                        .with_context(|| format!("invalid --addr CIDR '{v}'"))?;
                    cfg.addr = v;
                }
                "-r" | "--route" => {
                    let v = next_val(&mut i, arg)?;
                    let mut pushed = 0usize;
                    for tok in v.split(',') {
                        let t = tok.trim();
                        if t.is_empty() {
                            continue;
                        }
                        // Validate syntax immediately so invalid CIDRs fail fast at CLI parse time.
                        crate::netlink::parse_route_spec(t, crate::netlink::RT_TABLE_MAIN)
                            .with_context(|| format!("invalid {arg} specification '{t}'"))?;
                        cfg.routes.push(t.to_string());
                        pushed += 1;
                    }
                    if pushed == 0 {
                        bail!("flag '{arg}' requires at least one route (e.g. default or CIDR)");
                    }
                }
                "-T" | "--table" => {
                    let v = next_val(&mut i, arg)?;
                    cfg.table = Some(
                        crate::netlink::parse_table_id(&v)
                            .with_context(|| format!("invalid {arg} value '{v}'"))?,
                    );
                }
                "-m" | "--mark" => {
                    let v = next_val(&mut i, arg)?;
                    cfg.mark = Some(parse_u32_radix(&v)?);
                }
                "-b" | "--bind-dev" => {
                    let v = next_val(&mut i, arg)?;
                    if v.is_empty() || v.len() >= 16 {
                        bail!("--bind-dev must be 1..15 characters");
                    }
                    cfg.bind_dev = Some(v);
                }
                "-A" | "--active" => {
                    let v = next_val(&mut i, arg)?;
                    let n = parse_u32_radix(&v)? as usize;
                    if n == 0 || n > STANDALONE_ACTIVE_MAX {
                        bail!("--active must be in 1..={STANDALONE_ACTIVE_MAX}");
                    }
                    cfg.active = n;
                }
                "--by" => {
                    let v = next_val(&mut i, arg)?;
                    cfg.by = SpreadMode::parse(&v)?;
                }
                "--interval" => {
                    let v = next_val(&mut i, arg)?;
                    let n = parse_u32_radix(&v)? as u64;
                    if !(5..=86_400).contains(&n) {
                        bail!("--interval must be in 5..=86400");
                    }
                    cfg.interval_s = n;
                }
                "--silence" => {
                    let v = next_val(&mut i, arg)?;
                    let n = parse_u32_radix(&v)? as u64;
                    if n > 3600 {
                        bail!("--silence must be in 0..=3600");
                    }
                    cfg.silence_s = n;
                }
                "--failback" => {
                    cfg.failback = true;
                    i += 1;
                }
                "-t" | "--timeout" => {
                    let v = next_val(&mut i, arg)?;
                    let n = parse_u32_radix(&v)? as u64;
                    if !(1..=600).contains(&n) {
                        bail!("--timeout must be in 1..=600");
                    }
                    cfg.timeout_s = n;
                }
                "--tcp-port" => {
                    let v = next_val(&mut i, arg)?;
                    let p = parse_u32_radix(&v)?;
                    if p == 0 || p > 65535 {
                        bail!("--tcp-port must be in 1..=65535");
                    }
                    cfg.tcp_port = Some(p as u16);
                }
                "--tcp-pool" => {
                    let v = next_val(&mut i, arg)?;
                    let net: Ipv4Net = v
                        .parse()
                        .with_context(|| format!("invalid --tcp-pool CIDR '{v}'"))?;
                    if net.prefix_len() == 0 {
                        bail!("--tcp-pool prefix length must be >= 1");
                    }
                    cfg.tcp_pool = Some(net);
                }
                "--insecure" => {
                    cfg.insecure = true;
                    i += 1;
                }
                "--ca" => {
                    cfg.ca_path = Some(next_val(&mut i, arg)?);
                }
                "--fp" => {
                    let v = next_val(&mut i, arg)?;
                    let low = v.to_ascii_lowercase();
                    if low != "chrome" && low != "firefox" {
                        bail!("--fp must be 'chrome' or 'firefox'");
                    }
                    cfg.fp = Some(low);
                }
                "--no-probe" => {
                    cfg.no_probe = true;
                    i += 1;
                }
                "--no-retry" => {
                    cfg.no_retry = true;
                    i += 1;
                }
                "-l" | "--list" => {
                    cfg.list = true;
                    i += 1;
                }
                "-p" | "--probe" => {
                    cfg.probe = true;
                    i += 1;
                }
                "--probe-url" => {
                    let v = next_val(&mut i, arg)?;
                    validate_and_push_probe_url(&mut cfg.probe_urls, &v, true)?;
                }
                "--probe-match" => {
                    let v = next_val(&mut i, arg)?;
                    cfg.probe_match = ProbeMatchMode::parse(&v)?;
                    probe_match_explicit = true;
                }
                "-j" | "--jobs" => {
                    let v = next_val(&mut i, arg)?;
                    let n = parse_u32_radix(&v)? as usize;
                    if n == 0 || n > 64 {
                        bail!("--jobs must be in 1..=64");
                    }
                    cfg.jobs = n;
                }
                "-n" | "--node" => {
                    let v = next_val(&mut i, arg)?;
                    for tok in v.split(',') {
                        let idx: usize = tok
                            .trim()
                            .parse()
                            .with_context(|| format!("invalid --node index '{tok}'"))?;
                        if !cfg.want_nodes.contains(&idx) {
                            cfg.want_nodes.push(idx);
                        }
                    }
                }
                "-V" | "--version" => {
                    cfg.show_version = true;
                    i += 1;
                }
                "-h" | "--help" => {
                    cfg.show_help = true;
                    i += 1;
                }
                other if other.starts_with('-') && other != "-" => {
                    bail!("unknown firc-worker option '{other}'");
                }
                _ => {
                    cfg.sources.push(args[i].clone());
                    i += 1;
                }
            }
        }

        if cfg.show_version || cfg.show_help {
            return Ok(cfg);
        }
        if cfg.probe_urls.is_empty()
            && let Some(env_urls) = env_probe_urls
            && !env_urls.trim().is_empty()
        {
            validate_and_push_probe_url(&mut cfg.probe_urls, env_urls, false)?;
        }
        if !probe_match_explicit
            && let Some(env_match) = env_probe_match
            && !env_match.trim().is_empty()
        {
            cfg.probe_match = ProbeMatchMode::parse(env_match)?;
        }
        if cfg.control {
            if !cfg.sources.is_empty() {
                bail!("--control reads nodes from stdin, not positional arguments");
            }
            if cfg.list || cfg.probe {
                bail!("--control cannot be combined with --list or --probe");
            }
            if cfg.active > CTL_ACTIVE_MAX {
                bail!("--control allows at most {CTL_ACTIVE_MAX} active nodes");
            }
        } else if cfg.sources.is_empty() {
            bail!("missing proxy node links or file sources (or pass --control)");
        }
        Ok(cfg)
    }
}

pub fn print_firc_usage(version: &str) {
    println!(
        "awgm-core {version} (firc-worker / tunvless-compatible mode)\n\n\
         USAGE:\n\
         \tawgm-core firc-worker --control [options]\n\
         \tawgm-core firc-worker [options] <link | file | ->...\n\n\
         Supported links: vless://, fp://, finiteproto://, vmess://, hy2://, hysteria2://, tt://, https://...?d=, trojan://, ss://, anytls://, tuic://, naive://, naive+https://, naive+quic://, mierus://, socks5://, http://, desync://\n\
         Options: -d/--dev, -a/--addr, -r/--route, -T/--table, -A/--active, --by, --interval, --silence, --failback,\n\
                  -t/--timeout, -m/--mark, -b/--bind-dev, --tcp-port, --tcp-pool, --insecure, --ca, --fp,\n\
                  --no-probe, --no-retry, -l/--list, -p/--probe, --probe-url, --probe-match, -j/--jobs, -n/--node"
    );
}

#[derive(Clone)]
struct PoolNode {
    index: i32,
    key: String,
    name: String,
    kind: &'static str,
    server: String,
    outbound: OutboundRef,
    v6: bool,
}

struct PoolState {
    candidates: Vec<PoolNode>,
    active: Vec<usize>,
}

/// Dynamic failover/load-balanced outbound pool driven by `fircd` stdin `nodes` commands.
pub struct FircPoolOutbound {
    state: RwLock<PoolState>,
    spread: SpreadMode,
    rr: AtomicUsize,
}

impl FircPoolOutbound {
    fn new(spread: SpreadMode) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(PoolState {
                candidates: Vec::new(),
                active: Vec::new(),
            }),
            spread,
            rr: AtomicUsize::new(0),
        })
    }

    fn set_candidates_and_active(
        &self,
        candidates: Vec<PoolNode>,
        active: Vec<usize>,
    ) -> Vec<PoolNode> {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        let old = std::mem::replace(&mut g.candidates, candidates);
        g.active = active;
        drop(g);
        old
    }

    fn set_active(&self, active: Vec<usize>) {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        g.active = active;
    }

    fn snapshot_candidates(&self) -> (Vec<PoolNode>, Vec<usize>) {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        (g.candidates.clone(), g.active.clone())
    }

    fn counts(&self) -> (usize, usize) {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        (g.candidates.len(), g.active.len())
    }

    /// Replaces the candidate list while keeping exact previously active `(key, server)` endpoints
    /// active (capped to `max_active`) until the asynchronous selection probe finishes, avoiding
    /// both transient blackholes and activating untested sibling endpoints of multi-address links.
    fn replace_candidates_preserving_active(
        &self,
        candidates: Vec<PoolNode>,
        max_active: usize,
    ) -> Vec<PoolNode> {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        let prev_endpoints: HashSet<(String, String)> = g
            .active
            .iter()
            .filter_map(|&idx| g.candidates.get(idx))
            .map(|n| (n.key.clone(), n.server.clone()))
            .collect();
        let mut preserved: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter_map(|(i, n)| {
                prev_endpoints
                    .contains(&(n.key.clone(), n.server.clone()))
                    .then_some(i)
            })
            .collect();
        preserved.truncate(max_active);
        let old = std::mem::replace(&mut g.candidates, candidates);
        g.active = preserved;
        drop(g);
        old
    }

    fn pick_node(&self, target: &TargetAddr, client_ip: Option<IpAddr>) -> Option<OutboundRef> {
        self.pick_node_filtered(target, client_ip, false)
    }

    /// Picks an active node; with `udp_only` only nodes that support UDP are eligible so
    /// mixed pools never route DNS/QUIC flows to TCP-only nodes.
    fn pick_node_filtered(
        &self,
        target: &TargetAddr,
        client_ip: Option<IpAddr>,
        udp_only: bool,
    ) -> Option<OutboundRef> {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        let eligible: Vec<usize> = if udp_only {
            g.active
                .iter()
                .copied()
                .filter(|&i| {
                    g.candidates
                        .get(i)
                        .is_some_and(|n| n.outbound.supports_udp())
                })
                .collect()
        } else {
            g.active.clone()
        };
        if eligible.is_empty() {
            return None;
        }
        let slot = if eligible.len() == 1 {
            0
        } else {
            match self.spread {
                SpreadMode::Connection => self.rr.fetch_add(1, Ordering::Relaxed) % eligible.len(),
                SpreadMode::Site => {
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    match target {
                        TargetAddr::Ip(sa) => sa.ip().hash(&mut h),
                        TargetAddr::Domain(d, _) => d.to_ascii_lowercase().hash(&mut h),
                    }
                    (h.finish() as usize) % eligible.len()
                }
                SpreadMode::SiteClient => {
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    client_ip.hash(&mut h);
                    match target {
                        TargetAddr::Ip(sa) => sa.ip().hash(&mut h),
                        TargetAddr::Domain(d, _) => d.to_ascii_lowercase().hash(&mut h),
                    }
                    (h.finish() as usize) % eligible.len()
                }
            }
        };
        let idx = eligible[slot];
        g.candidates.get(idx).map(|n| Arc::clone(&n.outbound))
    }
}

impl Outbound for FircPoolOutbound {
    fn tag(&self) -> &str {
        "firc-pool"
    }

    fn kind(&self) -> &'static str {
        "FircPool"
    }

    fn supports_udp(&self) -> bool {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        g.active
            .iter()
            .filter_map(|&idx| g.candidates.get(idx))
            .any(|n| n.outbound.supports_udp())
    }

    fn udp_multiplexes_targets(&self) -> bool {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        if g.active.len() != 1 {
            return false;
        }
        g.candidates
            .get(g.active[0])
            .is_some_and(|n| n.outbound.udp_multiplexes_targets())
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let client_ip = awgm_proto::current_client_ip();
            let ob = self
                .pick_node(target, client_ip)
                .ok_or_else(|| anyhow::anyhow!("firc-pool has no active healthy node"))?;
            ob.dial_tcp(target).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let client_ip = awgm_proto::current_client_ip();
            let ob = self
                .pick_node_filtered(target, client_ip, true)
                .ok_or_else(|| anyhow::anyhow!("firc-pool has no active UDP-capable node"))?;
            ob.dial_udp(target).await
        })
    }

    fn on_network_change(&self) {
        let obs: Vec<OutboundRef> = {
            let g = self.state.read().unwrap_or_else(|e| e.into_inner());
            g.candidates
                .iter()
                .map(|n| Arc::clone(&n.outbound))
                .collect()
        };
        for ob in obs {
            ob.on_network_change();
        }
    }
}

/// Fake-IP -> real IPv4/IPv6 mapping table driven by `fircd` `map` / `mapall` commands (`ctlmap.c`).
/// Enforces bounded entries (`<= 65536`), coalesced in-flight misses (`<= 256`), and non-sticky
/// `<fake> -` eviction so recycled FakeIPs can resolve cleanly on future connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AskStatus {
    Pending,
    Resolved(IpAddr),
    Denied,
}

struct AskEntry {
    ip: Ipv4Addr,
    waiters: usize,
    status: AskStatus,
}

struct CtlMapState {
    pool: Option<Ipv4Net>,
    next_ask_id: u64,
    entries: HashMap<Ipv4Addr, IpAddr>,
    pending_by_ip: HashMap<Ipv4Addr, u64>,
    asks: HashMap<u64, AskEntry>,
}

pub struct CtlMap {
    state: RwLock<CtlMapState>,
    notify: Notify,
}

struct AskGuard<'a> {
    map: &'a CtlMap,
    ask_id: u64,
}

impl Drop for AskGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.map.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = g.asks.get_mut(&self.ask_id) {
            entry.waiters = entry.waiters.saturating_sub(1);
            if entry.waiters == 0 {
                let ip = entry.ip;
                g.asks.remove(&self.ask_id);
                if g.pending_by_ip.get(&ip) == Some(&self.ask_id) {
                    g.pending_by_ip.remove(&ip);
                }
            }
        }
    }
}

impl CtlMap {
    fn new(pool: Option<Ipv4Net>) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(CtlMapState {
                pool,
                next_ask_id: 1,
                entries: HashMap::new(),
                pending_by_ip: HashMap::new(),
                asks: HashMap::new(),
            }),
            notify: Notify::new(),
        })
    }

    fn in_pool(&self, ip: Ipv4Addr) -> bool {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .pool
            .is_some_and(|net| net.contains(&ip))
    }

    fn apply_lines(&self, lines: &[String], replace_all: bool) -> usize {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        if replace_all {
            g.entries.clear();
        }
        let pool = g.pool;
        let mut applied = 0usize;
        for line in lines {
            let Some((fake_s, real_s)) = line.split_once(' ') else {
                continue;
            };
            let Ok(fake_v4) = fake_s.trim().parse::<Ipv4Addr>() else {
                continue;
            };
            if fake_v4.is_unspecified() || pool.is_none_or(|p| !p.contains(&fake_v4)) {
                continue;
            }
            let rhs = real_s.trim();
            if rhs == "-" {
                g.entries.remove(&fake_v4);
                if let Some(ask_id) = g.pending_by_ip.remove(&fake_v4)
                    && let Some(entry) = g.asks.get_mut(&ask_id)
                {
                    entry.status = AskStatus::Denied;
                }
                applied += 1;
            } else if let Ok(real_ip) = rhs.parse::<IpAddr>() {
                if !g.entries.contains_key(&fake_v4)
                    && g.entries.len() >= CTL_MAP_MAX
                    && let Some(&victim) = g.entries.keys().next()
                {
                    g.entries.remove(&victim);
                }
                g.entries.insert(fake_v4, real_ip);
                if let Some(ask_id) = g.pending_by_ip.remove(&fake_v4)
                    && let Some(entry) = g.asks.get_mut(&ask_id)
                {
                    entry.status = AskStatus::Resolved(real_ip);
                }
                applied += 1;
            }
        }
        if replace_all {
            // Any in-flight ask not satisfied by the full snapshot must wake and fail closed.
            let stale_ids: Vec<u64> = g.pending_by_ip.drain().map(|(_, id)| id).collect();
            for ask_id in stale_ids {
                if let Some(entry) = g.asks.get_mut(&ask_id) {
                    entry.status = AskStatus::Denied;
                }
            }
        }
        drop(g);
        self.notify.notify_waiters();
        applied
    }

    fn cancel_cidrs(&self, nets: &[Ipv4Net]) {
        if nets.is_empty() {
            return;
        }
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        let matched: Vec<Ipv4Addr> = g
            .pending_by_ip
            .keys()
            .copied()
            .filter(|ip| nets.iter().any(|net| net.contains(ip)))
            .collect();
        if matched.is_empty() {
            return;
        }
        for ip in matched {
            if let Some(ask_id) = g.pending_by_ip.remove(&ip)
                && let Some(entry) = g.asks.get_mut(&ask_id)
            {
                entry.status = AskStatus::Denied;
            }
        }
        drop(g);
        self.notify.notify_waiters();
    }

    async fn resolve(&self, ip: IpAddr, emitter: &FircEmitter) -> Option<IpAddr> {
        let IpAddr::V4(v4) = ip else {
            return Some(ip);
        };
        if !self.in_pool(v4) {
            return Some(ip);
        }
        let (ask_id, emit_miss) = {
            let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
            if let Some(&real) = g.entries.get(&v4) {
                return Some(real);
            }
            if let Some(&existing_id) = g.pending_by_ip.get(&v4) {
                if let Some(entry) = g.asks.get_mut(&existing_id) {
                    entry.waiters += 1;
                }
                (existing_id, false)
            } else {
                if g.pending_by_ip.len() >= CTL_ASK_MAX {
                    return None;
                }
                let id = g.next_ask_id;
                g.next_ask_id = g.next_ask_id.wrapping_add(1).max(1);
                g.pending_by_ip.insert(v4, id);
                g.asks.insert(
                    id,
                    AskEntry {
                        ip: v4,
                        waiters: 1,
                        status: AskStatus::Pending,
                    },
                );
                (id, true)
            }
        };
        let _guard = AskGuard { map: self, ask_id };
        if emit_miss {
            emitter.emit(&FircEvent::Miss {
                fake: v4.to_string(),
            });
        }

        let deadline = tokio::time::Instant::now() + MISS_WAIT_TIMEOUT;
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let g = self.state.read().unwrap_or_else(|e| e.into_inner());
                match g.asks.get(&ask_id).map(|e| e.status) {
                    Some(AskStatus::Resolved(real)) => return Some(real),
                    Some(AskStatus::Denied) | None => return None,
                    Some(AskStatus::Pending) => {
                        if let Some(&real) = g.entries.get(&v4) {
                            return Some(real);
                        }
                    }
                }
            }
            let rem = deadline.checked_duration_since(tokio::time::Instant::now())?;
            if tokio::time::timeout(rem, notified).await.is_err() {
                return None;
            }
        }
    }
}

/// Tracks redirected `--tcp-port` flows by both their **pre-map** original destination IP and
/// post-map resolved real destination IP so `close <cidr>` cancels both parked `CtlMap::resolve`
/// waiters and active FakeIP relays accurately regardless of which CIDR is closed.
struct TcpFlowHandle {
    orig_ip: IpAddr,
    real_ip: StdMutex<Option<IpAddr>>,
    cancelled: AtomicBool,
    notify: Notify,
}

impl TcpFlowHandle {
    fn set_real_ip(&self, ip: IpAddr) {
        *self.real_ip.lock().unwrap_or_else(|e| e.into_inner()) = Some(ip);
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    async fn wait_cancelled(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.cancelled.load(Ordering::Acquire) {
            return;
        }
        notified.await;
    }
}

struct TcpFlowRegistry {
    next_id: AtomicU64,
    flows: StdMutex<HashMap<u64, Arc<TcpFlowHandle>>>,
}

struct TcpFlowGuard {
    reg: Arc<TcpFlowRegistry>,
    id: u64,
}

impl Drop for TcpFlowGuard {
    fn drop(&mut self) {
        self.reg
            .flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

impl TcpFlowRegistry {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            flows: StdMutex::new(HashMap::new()),
        })
    }

    fn register(self: &Arc<Self>, orig_ip: IpAddr) -> (Arc<TcpFlowHandle>, TcpFlowGuard) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let handle = Arc::new(TcpFlowHandle {
            orig_ip,
            real_ip: StdMutex::new(None),
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
        });
        self.flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::clone(&handle));
        (
            handle,
            TcpFlowGuard {
                reg: Arc::clone(self),
                id,
            },
        )
    }

    fn close_matching(&self, nets: &[Ipv4Net]) -> usize {
        if nets.is_empty() {
            return 0;
        }
        let handles: Vec<Arc<TcpFlowHandle>> = self
            .flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let matches_nets = |ip: IpAddr| -> bool {
            let v4 = match ip {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => v4,
                    None => return false,
                },
            };
            nets.iter().any(|net| net.contains(&v4))
        };
        let mut closed = 0usize;
        for h in handles {
            let real_ip = *h.real_ip.lock().unwrap_or_else(|e| e.into_inner());
            if matches_nets(h.orig_ip) || real_ip.is_some_and(matches_nets) {
                h.cancel();
                closed += 1;
            }
        }
        closed
    }

    fn close_all(&self) {
        let handles: Vec<Arc<TcpFlowHandle>> = self
            .flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for h in handles {
            h.cancel();
        }
    }
}

/// Append-only persistent link -> index table matching `fircd`'s `tunsup.c` node index map.
#[derive(Default)]
struct NodeIndexTable {
    link_to_idx: HashMap<String, i32>,
    next_idx: i32,
}

impl NodeIndexTable {
    fn index_for(&mut self, link: &str) -> i32 {
        if let Some(&idx) = self.link_to_idx.get(link) {
            return idx;
        }
        let idx = self.next_idx;
        self.next_idx = self.next_idx.saturating_add(1);
        self.link_to_idx.insert(link.to_string(), idx);
        idx
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedInboundSpec {
    bind_addr: SocketAddr,
    user: Option<String>,
    pass: Option<String>,
    target: InboundTargetSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InboundTargetSpec {
    /// Target `"-"` means the pinned node was removed; port stays bound and fails closed (`no-node`).
    NoNode,
    Pool,
    Link(String),
}

fn parse_inbound_line(line: &str) -> Result<ParsedInboundSpec> {
    let mut parts = line.splitn(4, ' ');
    let ep = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing endpoint"))?;
    let user_raw = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing user field"))?;
    let pass_raw = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing pass field"))?;
    let target_raw = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing node field"))?;

    let (ip_s, port_s) = ep
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("invalid endpoint '{ep}'"))?;
    let ip: Ipv4Addr = ip_s
        .parse()
        .with_context(|| format!("invalid inbound IP '{ip_s}'"))?;
    if ip.is_unspecified() {
        bail!("inbound IP cannot be 0.0.0.0");
    }
    let port: u16 = port_s
        .parse()
        .with_context(|| format!("invalid inbound port '{port_s}'"))?;
    if port == 0 {
        bail!("inbound port cannot be 0");
    }

    let user = if user_raw == "-" {
        None
    } else {
        Some(percent_decode(user_raw))
    };
    let pass = if pass_raw == "-" {
        None
    } else {
        Some(percent_decode(pass_raw))
    };

    let target = match target_raw {
        "-" => InboundTargetSpec::NoNode,
        "*" => InboundTargetSpec::Pool,
        link => InboundTargetSpec::Link(link.to_string()),
    };

    Ok(ParsedInboundSpec {
        bind_addr: SocketAddr::new(IpAddr::V4(ip), port),
        user,
        pass,
        target,
    })
}

struct RunningInbound {
    spec: ParsedInboundSpec,
    state: &'static str,
    why: Option<String>,
    stats: Arc<StatsRegistry>,
    last_tx: u64,
    last_rx: u64,
    handle: JoinHandle<()>,
}

#[derive(Debug)]
enum CtlCmd {
    Nodes(Vec<String>),
    Map { lines: Vec<String>, all: bool },
    Close(Vec<String>),
    Inbounds(Vec<String>),
    Wake(Vec<String>),
    DesyncStats { seq: u64, path: String, clear: bool },
    Eof,
}

fn is_valid_desync_ctl_path(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > 512
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || raw.ends_with('/')
        || raw.ends_with('\\')
        || raw.split(['/', '\\']).any(|seg| seg == "." || seg == "..")
    {
        return false;
    }
    let p = std::path::Path::new(raw);
    if !p.is_absolute() {
        return false;
    }
    let mut has_normal_name = false;
    for comp in p.components() {
        match comp {
            std::path::Component::ParentDir | std::path::Component::CurDir => return false,
            std::path::Component::Normal(_) => has_normal_name = true,
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
        }
    }
    has_normal_name
        && matches!(
            p.components().next_back(),
            Some(std::path::Component::Normal(_))
        )
}

fn parse_desync_ctl_line(line: &str) -> Option<(u64, String, bool)> {
    let mut parts = line.split(' ');
    let verb = parts.next()?;
    let clear = match verb {
        "desync_stats" => false,
        "desync_clear" => true,
        _ => return None,
    };
    let seq_str = parts.next()?;
    let path = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let seq: u64 = seq_str.parse().ok()?;
    if !is_valid_desync_ctl_path(path) {
        return None;
    }
    Some((seq, path.to_string(), clear))
}

fn validate_desync_stats_dest(dst: &std::path::Path) -> bool {
    let Some(raw) = dst.to_str() else {
        return false;
    };
    if !is_valid_desync_ctl_path(raw) {
        return false;
    }
    let Some(parent) = dst.parent() else {
        return false;
    };
    // Reject a symlinked ancestor unless it is a root-owned system link (e.g. Entware's
    // `/var -> /tmp`). An unprivileged user can plant `/tmp/evil -> /etc` but cannot create a
    // root-owned symlink, so this blocks redirection without breaking standard router layouts.
    for anc in parent.ancestors() {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(anc) else {
            log::warn!(
                "desync_stats: rejecting {}: missing ancestor {}",
                dst.display(),
                anc.display()
            );
            return false;
        };
        if meta.file_type().is_symlink() {
            #[cfg(unix)]
            let trusted = {
                use std::os::unix::fs::MetadataExt;
                meta.uid() == 0 && std::fs::metadata(anc).is_ok_and(|m| m.is_dir())
            };
            #[cfg(not(unix))]
            let trusted = false;
            if !trusted {
                log::warn!(
                    "desync_stats: rejecting {}: untrusted symlinked ancestor {}",
                    dst.display(),
                    anc.display()
                );
                return false;
            }
        } else if !meta.file_type().is_dir() {
            log::warn!(
                "desync_stats: rejecting {}: ancestor {} is not a directory",
                dst.display(),
                anc.display()
            );
            return false;
        }
    }
    // The immediate parent itself must be a real directory (never a symlink).
    match std::fs::symlink_metadata(parent) {
        Ok(m) if m.file_type().is_dir() => {}
        _ => return false,
    }
    if let Ok(dst_meta) = std::fs::symlink_metadata(dst)
        && (dst_meta.file_type().is_symlink() || !dst_meta.file_type().is_file())
    {
        return false;
    }
    true
}

fn handle_desync_stats_cmd(pool: &FircPoolOutbound, path: &str, clear: bool) -> bool {
    let dst = std::path::Path::new(path);
    if !validate_desync_stats_dest(dst) {
        return false;
    }
    let (cands, active) = pool.snapshot_candidates();
    let desync_ob = active
        .iter()
        .filter_map(|&i| cands.get(i))
        .find(|n| n.kind == "Desync")
        .or_else(|| cands.iter().find(|n| n.kind == "Desync"))
        .map(|n| Arc::clone(&n.outbound));
    let Some(ob) = desync_ob else {
        return false;
    };
    if clear {
        let _ = ob.clear_desync_cache();
    }
    let Some(mut diag) = ob.desync_status() else {
        return false;
    };
    let mut bytes = match serde_json::to_vec(&diag) {
        Ok(b) => b,
        Err(_) => return false,
    };
    if bytes.len() > DESYNC_STATS_MAX_BYTES {
        if let Some(map) = diag.as_object_mut() {
            map.remove("tcp_cache");
            map.remove("quic_cache");
            map.remove("learner");
        }
        bytes = match serde_json::to_vec(&diag) {
            Ok(b) => b,
            Err(_) => return false,
        };
    }
    if bytes.is_empty() || bytes.len() > DESYNC_STATS_MAX_BYTES {
        return false;
    }
    let tmp_seq = DESYNC_STATS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        dst.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("desync-stats"),
        std::process::id(),
        tmp_seq
    );
    let tmp_path = dst.with_file_name(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&bytes)?;
        f.flush()?;
        drop(f);
        std::fs::rename(&tmp_path, dst)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return false;
    }
    true
}

const MAX_CTL_LINE_BYTES: usize = 64 * 1024;
#[cfg(target_pointer_width = "32")]
const MAX_FIRC_TCP_CONNS: usize = 512;
#[cfg(not(target_pointer_width = "32"))]
const MAX_FIRC_TCP_CONNS: usize = 1024;

/// Reads a single UTF-8 line from `reader` into `out` without ever allocating more than
/// `max_bytes` bytes (preventing OOM on malformed newline-less stdin/control streams).
/// Returns `Ok(0)` on clean EOF, `Ok(n)` with bytes read, or `Err(InvalidData)` if the line
/// exceeds `max_bytes` or contains invalid UTF-8.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<usize> {
    out.clear();
    if out.capacity() > 8192 {
        out.shrink_to(8192);
    }
    let mut raw = Vec::new();
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            break;
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if raw.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "control line exceeds maximum length",
                ));
            }
            raw.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let take = avail.len();
        if raw.len().saturating_add(take) > max_bytes {
            reader.consume(take);
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control line exceeds maximum length",
            ));
        }
        raw.extend_from_slice(avail);
        reader.consume(take);
    }
    if raw.is_empty() {
        return Ok(0);
    }
    let s = String::from_utf8(raw)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let n = s.len();
    *out = s;
    Ok(n)
}

fn spawn_stdin_reader(initial_done_rx: std::sync::mpsc::Receiver<()>) -> mpsc::Receiver<CtlCmd> {
    let (tx, rx) = mpsc::channel::<CtlCmd>(64);
    std::thread::spawn(move || {
        // Wait until initial startup links have been read from stdin before entering command loop.
        if initial_done_rx.recv().is_err() {
            return;
        }
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        let mut line = String::new();
        loop {
            match read_line_bounded(&mut reader, &mut line, MAX_CTL_LINE_BYTES) {
                Ok(0) | Err(_) => {
                    let _ = tx.blocking_send(CtlCmd::Eof);
                    break;
                }
                Ok(_) => {
                    let cmd = line.trim_end_matches(['\r', '\n']);
                    if cmd.is_empty() {
                        continue;
                    }
                    let block_res =
                        match cmd {
                            "nodes" => read_block(&mut reader, CTL_STDIN_MAX, usize::MAX)
                                .map(CtlCmd::Nodes),
                            "map" => read_block(&mut reader, CTL_STDIN_MAX, CMD_MAX_LINES)
                                .map(|lines| CtlCmd::Map { lines, all: false }),
                            "mapall" => read_block(&mut reader, CTL_STDIN_MAX, CMD_MAX_LINES)
                                .map(|lines| CtlCmd::Map { lines, all: true }),
                            "close" => read_block(&mut reader, CTL_STDIN_MAX, CMD_MAX_LINES)
                                .map(CtlCmd::Close),
                            "inbounds" => read_block(&mut reader, CTL_STDIN_MAX, CMD_MAX_LINES)
                                .map(CtlCmd::Inbounds),
                            "wake" => {
                                read_block(&mut reader, CTL_STDIN_MAX, usize::MAX).map(CtlCmd::Wake)
                            }
                            other => {
                                if let Some((seq, path, clear)) = parse_desync_ctl_line(other) {
                                    ReadBlock::Ok(CtlCmd::DesyncStats { seq, path, clear })
                                } else {
                                    log::warn!(
                                        "firc-worker stdin: unknown command '{other}' — ignored"
                                    );
                                    continue;
                                }
                            }
                        };
                    match block_res {
                        ReadBlock::Ok(c) => {
                            if tx.blocking_send(c).is_err() {
                                break;
                            }
                        }
                        ReadBlock::Eof => {
                            log::warn!(
                                "firc-worker stdin closed mid-command '{cmd}' — shutting down"
                            );
                            let _ = tx.blocking_send(CtlCmd::Eof);
                            break;
                        }
                    }
                }
            }
        }
    });
    rx
}

#[derive(Debug, PartialEq, Eq)]
enum ReadBlock<T> {
    Ok(T),
    Eof,
}

impl<T> ReadBlock<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> ReadBlock<U> {
        match self {
            Self::Ok(v) => ReadBlock::Ok(f(v)),
            Self::Eof => ReadBlock::Eof,
        }
    }
}

fn read_block<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    max_lines: usize,
) -> ReadBlock<Vec<String>> {
    let mut lines = Vec::new();
    let mut total_bytes = 0usize;
    let mut skipped_bytes = 0usize;
    let mut truncated = false;
    let mut buf = String::new();
    let skip_cap = max_bytes.saturating_mul(2).max(MAX_CTL_LINE_BYTES);
    loop {
        match read_line_bounded(reader, &mut buf, MAX_CTL_LINE_BYTES) {
            Ok(0) | Err(_) => return ReadBlock::Eof,
            Ok(n) => {
                let trimmed = buf.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    if truncated {
                        log::warn!(
                            "firc-worker stdin block exceeded {max_bytes} bytes; truncated to {} line(s)",
                            lines.len()
                        );
                    }
                    return ReadBlock::Ok(lines);
                }
                if truncated {
                    skipped_bytes = skipped_bytes.saturating_add(n);
                    if skipped_bytes > skip_cap {
                        return ReadBlock::Eof;
                    }
                    continue;
                }
                total_bytes = total_bytes.saturating_add(n);
                if total_bytes > max_bytes {
                    truncated = true;
                    continue;
                }
                if lines.len() < max_lines {
                    lines.push(trimmed.to_string());
                }
            }
        }
    }
}

fn apply_worker_overrides(ob: &mut OutboundConfig, args: &FircArgs) -> Result<()> {
    if let Some(tls) = ob.tls.as_mut()
        && tls.enabled
    {
        // Match C `tunvless` security policy (`sublink.c:1008-1017`): untrusted subscription
        // share links must not disable TLS certificate verification unless `--insecure` was
        // explicitly passed (TrustTunnel and AnyTLS follow their own link policy).
        if tls.insecure
            && !args.insecure
            && !tls.reality.as_ref().is_some_and(|r| r.enabled)
            && !matches!(ob.outbound_type.as_str(), "trusttunnel" | "anytls")
        {
            bail!("allowInsecure/insecure link requires --insecure");
        }
        if args.insecure {
            tls.insecure = true;
        }
        if let Some(ca) = &args.ca_path
            && tls.certificate.0.is_empty()
            && tls.certificate_path.is_none()
        {
            tls.certificate_path = Some(ca.clone());
        }
    }
    Ok(())
}

fn make_dial_opts(args: &FircArgs) -> DialOptions {
    DialOptions {
        routing_mark: args.mark,
        bind_interface: args.bind_dev.clone(),
        connect_timeout: Duration::from_secs(args.timeout_s),
        tcp_user_timeout: (args.silence_s > 0).then(|| Duration::from_secs(args.silence_s)),
        detour: None,
        domain_resolver: None,
        domain_resolver_tag: None,
        domain_strategy: None,
        tcp_fast_open: false,
    }
}

fn build_nodes_from_lines(
    lines: &[String],
    args: &FircArgs,
    index_table: &mut NodeIndexTable,
    dedup: bool,
) -> (Vec<PoolNode>, usize) {
    let dial_opts = make_dial_opts(args);
    let mut nodes = Vec::new();
    let mut seen_links = HashSet::new();
    let mut accepted_links = 0usize;
    let mut seq_idx: i32 = 0;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let row_idx = if dedup {
            if !seen_links.insert(trimmed.to_string()) {
                continue;
            }
            0
        } else {
            let i = seq_idx;
            seq_idx = seq_idx.saturating_add(1);
            i
        };
        let parsed: Vec<ParsedLink> = match parse_proxy_link(trimmed, args.fp.as_deref()) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("firc-worker skipping unusable link: {e:#}");
                continue;
            }
        };
        let mut built_for_link = Vec::new();
        for mut item in parsed {
            if let Err(e) = apply_worker_overrides(&mut item.outbound, args) {
                log::warn!("firc-worker skipping node '{}': {e:#}", item.name);
                continue;
            }
            let server_str = if item.outbound.outbound_type == "desync" {
                item.outbound.tag = format!("firc-{}", args.dev);
                let label = item
                    .outbound
                    .preset
                    .as_deref()
                    .or(item.outbound.mode.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("split");
                format!("desync:{label}")
            } else {
                let host = item.outbound.server.as_deref().unwrap_or("");
                if let Some(port) = item.outbound.server_port {
                    format!("{host}:{port}")
                } else if let Some(range) = item.outbound.server_ports.0.first() {
                    format!("{host}:{range}")
                } else {
                    format!("{host}:0")
                }
            };
            // `fircd` interprets `Active.v6` as IPv6-egress tunnel capability (`pool.c:313`),
            // NOT the server's own IP literal family; keep `false` until TUN IPv6 forwarding
            // and an IPv6 destination egress probe (`probe6`) exist.
            let is_v6 = false;
            match build_leaf_outbound(&item.outbound, dial_opts.clone()) {
                Ok(Some(ob)) => {
                    let kind = ob.kind();
                    built_for_link.push((
                        truncate_utf8_bytes(&item.name, 96),
                        kind,
                        server_str,
                        ob,
                        is_v6,
                    ));
                }
                Ok(None) => {}
                Err(e) => {
                    log::warn!("firc-worker failed to build node '{}': {e:#}", item.name);
                }
            }
        }
        if !built_for_link.is_empty() {
            let idx = if dedup {
                index_table.index_for(trimmed)
            } else {
                row_idx
            };
            accepted_links += 1;
            for (name, kind, server, outbound, v6) in built_for_link {
                nodes.push(PoolNode {
                    index: idx,
                    key: trimmed.to_string(),
                    name,
                    kind,
                    server,
                    outbound,
                    v6,
                });
            }
        }
    }
    (nodes, accepted_links)
}

enum ProbeEntry {
    Ready { idx: i32, nodes: Vec<PoolNode> },
    Skipped { idx: i32, name: String, why: String },
}

impl ProbeEntry {
    fn index(&self) -> i32 {
        match self {
            Self::Ready { idx, .. } | Self::Skipped { idx, .. } => *idx,
        }
    }
}

fn fallback_link_name(link: &str) -> String {
    if let Some((_, frag)) = link.rsplit_once('#') {
        let dec = percent_decode(frag);
        if !dec.trim().is_empty() {
            return truncate_utf8_bytes(&dec, 96);
        }
    }
    truncate_utf8_bytes(link, 48)
}

/// Builds 1-to-1 positional probe entries preserving exact 0-based input row indices even when
/// an input link fails parsing, `--insecure` policy, or outbound construction (`tunprobe.c`).
fn build_probe_entries(lines: &[String], args: &FircArgs) -> Vec<ProbeEntry> {
    let dial_opts = make_dial_opts(args);
    let mut entries = Vec::new();
    let mut seq_idx: i32 = 0;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let idx = seq_idx;
        seq_idx = seq_idx.saturating_add(1);
        let parsed = match parse_proxy_link(trimmed, args.fp.as_deref()) {
            Ok(v) => v,
            Err(e) => {
                entries.push(ProbeEntry::Skipped {
                    idx,
                    name: fallback_link_name(trimmed),
                    why: format!("{e:#}"),
                });
                continue;
            }
        };
        let mut built = Vec::new();
        let mut last_err: Option<String> = None;
        let first_name = parsed
            .first()
            .map(|p| truncate_utf8_bytes(&p.name, 96))
            .unwrap_or_else(|| fallback_link_name(trimmed));
        for mut item in parsed {
            if let Err(e) = apply_worker_overrides(&mut item.outbound, args) {
                last_err = Some(format!("{e:#}"));
                continue;
            }
            let server_str = if item.outbound.outbound_type == "desync" {
                item.outbound.tag = format!("firc-probe-{}", args.dev);
                item.outbound
                    .adaptive
                    .get_or_insert_with(Default::default)
                    .cache_file = Some("off".to_string());
                let label = item
                    .outbound
                    .preset
                    .as_deref()
                    .or(item.outbound.mode.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("split");
                format!("desync:{label}")
            } else {
                let host = item.outbound.server.as_deref().unwrap_or("");
                if let Some(port) = item.outbound.server_port {
                    format!("{host}:{port}")
                } else if let Some(range) = item.outbound.server_ports.0.first() {
                    format!("{host}:{range}")
                } else {
                    format!("{host}:0")
                }
            };
            match build_leaf_outbound(&item.outbound, dial_opts.clone()) {
                Ok(Some(ob)) => {
                    let kind = ob.kind();
                    built.push(PoolNode {
                        index: idx,
                        key: trimmed.to_string(),
                        name: truncate_utf8_bytes(&item.name, 96),
                        kind,
                        server: server_str,
                        outbound: ob,
                        v6: false,
                    });
                }
                Ok(None) => last_err = Some("unsupported group outbound".to_string()),
                Err(e) => last_err = Some(format!("{e:#}")),
            }
        }
        if built.is_empty() {
            entries.push(ProbeEntry::Skipped {
                idx,
                name: first_name,
                why: last_err.unwrap_or_else(|| "unusable node link".to_string()),
            });
        } else {
            entries.push(ProbeEntry::Ready { idx, nodes: built });
        }
    }
    entries
}

/// Probes `ob` against one or more HTTP/HTTPS URLs using `match_mode`:
/// - `ProbeMatchMode::Any`: succeeds as soon as any probe URL responds (cancelling slower probes).
/// - `ProbeMatchMode::All`: requires every probe URL to succeed within `timeout_ms` (returning max timings).
async fn probe_outbound_multi_timed(
    ob: OutboundRef,
    urls: &[String],
    match_mode: ProbeMatchMode,
    timeout_ms: u64,
) -> Result<(u32, u32)> {
    if urls.is_empty() {
        return probe_outbound_delay_timed(ob, PROBE_URL, timeout_ms).await;
    }
    if urls.len() == 1 {
        return probe_outbound_delay_timed(ob, &urls[0], timeout_ms).await;
    }
    let mut set = JoinSet::new();
    for url in urls.iter().cloned() {
        let ob_c = Arc::clone(&ob);
        set.spawn(async move {
            let res = probe_outbound_delay_timed(ob_c, &url, timeout_ms).await;
            (url, res)
        });
    }
    match match_mode {
        ProbeMatchMode::Any => {
            let mut last_err: Option<anyhow::Error> = None;
            while let Some(joined) = set.join_next().await {
                if let Ok((_url, res)) = joined {
                    match res {
                        Ok(timing) => {
                            set.abort_all();
                            return Ok(timing);
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all probe URLs failed")))
        }
        ProbeMatchMode::All => {
            let mut max_hs: u32 = 0;
            let mut max_ttfb: u32 = 0;
            let mut succeeded = 0usize;
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok((_url, Ok((hs, ttfb)))) => {
                        succeeded += 1;
                        max_hs = max_hs.max(hs);
                        max_ttfb = max_ttfb.max(ttfb);
                    }
                    Ok((url, Err(e))) => {
                        set.abort_all();
                        return Err(e.context(format!("probe URL '{url}' failed")));
                    }
                    Err(e) => {
                        set.abort_all();
                        bail!("probe task panicked: {e}");
                    }
                }
            }
            if succeeded != urls.len() {
                bail!("only {succeeded}/{} probe URLs succeeded", urls.len());
            }
            Ok((max_hs, max_ttfb))
        }
    }
}

/// Probes all expanded endpoints for a single input node index and returns exactly ONE result:
/// fastest succeeding endpoint if any answers, or the last error if all fail.
async fn probe_node_group(
    nodes: Vec<PoolNode>,
    probe_urls: Arc<[String]>,
    probe_match: ProbeMatchMode,
    timeout_ms: u64,
) -> (i32, String, Result<(u32, u32)>) {
    let idx = nodes[0].index;
    let name = nodes[0].name.clone();
    if nodes.len() == 1 {
        let res = probe_outbound_multi_timed(
            Arc::clone(&nodes[0].outbound),
            &probe_urls,
            probe_match,
            timeout_ms,
        )
        .await;
        return (idx, name, res);
    }
    let mut inner = JoinSet::new();
    for n in nodes {
        let urls_c = Arc::clone(&probe_urls);
        inner.spawn(async move {
            let r = probe_outbound_multi_timed(n.outbound, &urls_c, probe_match, timeout_ms).await;
            (n.name, r)
        });
    }
    let mut last_err: Option<anyhow::Error> = None;
    while let Some(joined) = inner.join_next().await {
        if let Ok((ep_name, res)) = joined {
            match res {
                Ok(timing) => {
                    inner.abort_all();
                    return (idx, ep_name, Ok(timing));
                }
                Err(e) => last_err = Some(e),
            }
        }
    }
    (
        idx,
        name,
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all endpoints failed"))),
    )
}

/// Formats one `--probe` output line matching `fircd`'s `tunprobe.c:102-140` 4-column parser.
fn format_probe_line(idx: i32, name: &str, res: &Result<(u32, u32)>) -> String {
    let clean_name = truncate_utf8_bytes(name, 96);
    match res {
        Ok((hs_ms, ttfb_ms)) => {
            format!("{idx}\t{clean_name}\tok\thandshake {hs_ms} ms, first byte {ttfb_ms} ms")
        }
        Err(e) => {
            let why = truncate_utf8_bytes(&format!("{e:#}"), 240);
            format!("{idx}\t{clean_name}\tfailed\t{why}")
        }
    }
}

/// Sanitizes control characters and truncates `s` to at most `max_bytes` valid UTF-8 bytes.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        let clean = if ch.is_control() { ' ' } else { ch };
        let needed = clean.len_utf8();
        if out.len() + needed > max_bytes {
            break;
        }
        out.push(clean);
    }
    out
}

fn build_bounded_active_event(candidates: &[PoolNode], active: &[usize]) -> FircEvent {
    let mut names = Vec::with_capacity(active.len());
    let mut indices = Vec::with_capacity(active.len());
    let mut v6s = Vec::with_capacity(active.len());
    for &i in active.iter().take(CTL_ACTIVE_MAX) {
        if let Some(n) = candidates.get(i) {
            names.push(truncate_utf8_bytes(&n.name, 96));
            indices.push(n.index);
            v6s.push(n.v6);
        }
    }
    let mut ev = FircEvent::Active {
        nodes: names,
        index: indices,
        v6: v6s,
    };
    // Enforce `fircd`'s `FIRC_TUN_LINE_MAX = 1024` bytes (including trailing '\n') even with
    // worst-case multibyte UTF-8 / JSON-escaped names across up to 8 active slots.
    let mut budget = 64usize;
    while ev.to_json_line().len() > FIRC_LINE_MAX_BYTES && budget > 0 {
        if let FircEvent::Active { nodes, .. } = &mut ev {
            for name in nodes.iter_mut() {
                *name = truncate_utf8_bytes(name, budget);
            }
        }
        budget /= 2;
    }
    if ev.to_json_line().len() > FIRC_LINE_MAX_BYTES
        && let FircEvent::Active { nodes, .. } = &mut ev
    {
        for name in nodes.iter_mut() {
            name.clear();
        }
    }
    ev
}

fn build_bounded_node_down_event(node: &str, index: i32, why: &str) -> FircEvent {
    let mut node_s = truncate_utf8_bytes(node, 128);
    let mut why_s = truncate_utf8_bytes(why, 256);
    let mut ev = FircEvent::NodeDown {
        node: node_s.clone(),
        index,
        why: why_s.clone(),
    };
    let mut budget = 128usize;
    while ev.to_json_line().len() > FIRC_LINE_MAX_BYTES && budget > 0 {
        why_s = truncate_utf8_bytes(&why_s, budget);
        node_s = truncate_utf8_bytes(&node_s, budget.min(64));
        ev = FircEvent::NodeDown {
            node: node_s.clone(),
            index,
            why: why_s.clone(),
        };
        budget /= 2;
    }
    ev
}

fn build_bounded_node_up_event(node: &str, index: i32) -> FircEvent {
    let mut node_s = truncate_utf8_bytes(node, 128);
    let mut ev = FircEvent::NodeUp {
        node: node_s.clone(),
        index,
    };
    let mut budget = 64usize;
    while ev.to_json_line().len() > FIRC_LINE_MAX_BYTES && budget > 0 {
        node_s = truncate_utf8_bytes(&node_s, budget);
        ev = FircEvent::NodeUp {
            node: node_s.clone(),
            index,
        };
        budget /= 2;
    }
    ev
}

fn build_bounded_inbound_event(port: u16, state: &str, why: Option<&str>) -> FircEvent {
    let mut why_s = why.map(|w| truncate_utf8_bytes(w, 256));
    let mut ev = FircEvent::Inbound {
        port,
        state: state.to_string(),
        why: why_s.clone(),
    };
    let mut budget = 128usize;
    while ev.to_json_line().len() > FIRC_LINE_MAX_BYTES && budget > 0 {
        why_s = why_s.map(|w| truncate_utf8_bytes(&w, budget));
        ev = FircEvent::Inbound {
            port,
            state: state.to_string(),
            why: why_s.clone(),
        };
        budget /= 2;
    }
    ev
}

fn load_standalone_lines(args: &FircArgs) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for src in &args.sources {
        if src == "-" {
            let stdin = std::io::stdin();
            let mut reader = stdin.lock();
            let mut buf = String::new();
            let mut total_bytes = 0usize;
            loop {
                match read_line_bounded(&mut reader, &mut buf, MAX_CTL_LINE_BYTES) {
                    Ok(0) => break,
                    Ok(n) => {
                        total_bytes = total_bytes.saturating_add(n);
                        if total_bytes > CTL_STDIN_MAX {
                            break;
                        }
                        let t = buf.trim();
                        if !t.is_empty() && !t.starts_with('#') {
                            lines.push(t.to_string());
                        }
                    }
                    Err(e) => return Err(e).context("failed to read node links from stdin"),
                }
            }
        } else if is_supported_link_scheme(src) {
            lines.push(src.clone());
        } else {
            use std::io::Read as _;
            let file = std::fs::File::open(src)
                .with_context(|| format!("failed to read node source '{src}'"))?;
            let mut raw = Vec::new();
            file.take(CTL_STDIN_MAX as u64 + 1)
                .read_to_end(&mut raw)
                .with_context(|| format!("failed to read node source '{src}'"))?;
            if raw.len() > CTL_STDIN_MAX {
                bail!("node source '{src}' exceeds {CTL_STDIN_MAX} bytes limit");
            }
            let content = String::from_utf8(raw)
                .with_context(|| format!("node source '{src}' is not valid UTF-8"))?;
            for l in content.lines() {
                let t = l.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    lines.push(t.to_string());
                }
            }
        }
    }
    Ok(lines)
}

/// Selects up to `max_active` candidate positions while guaranteeing at most ONE active slot per
/// distinct `node.index` (so multi-address `tt://` siblings act as failover, never consuming extra slots).
fn select_unique_index_prefix(candidates: &[PoolNode], max_active: usize) -> Vec<usize> {
    let mut active = Vec::new();
    let mut seen_idx = HashSet::new();
    for (pos, node) in candidates.iter().enumerate() {
        if seen_idx.insert(node.index) {
            active.push(pos);
            if active.len() >= max_active {
                break;
            }
        }
    }
    active
}

async fn select_active_nodes(
    candidates: &[PoolNode],
    max_active: usize,
    timeout_s: u64,
    no_probe: bool,
    probe_urls: &[String],
    probe_match: ProbeMatchMode,
) -> Vec<usize> {
    if candidates.is_empty() {
        return Vec::new();
    }
    if no_probe || candidates.len() == 1 {
        return select_unique_index_prefix(candidates, max_active);
    }
    let timeout_ms = timeout_s * 1000;
    let mut active = Vec::new();
    let mut active_indices = HashSet::new();
    for (idx, node) in candidates.iter().enumerate() {
        if active_indices.contains(&node.index) {
            continue;
        }
        if probe_outbound_multi_timed(
            Arc::clone(&node.outbound),
            probe_urls,
            probe_match,
            timeout_ms,
        )
        .await
        .is_ok()
        {
            active_indices.insert(node.index);
            active.push(idx);
            if active.len() >= max_active {
                break;
            }
        }
    }
    active
}

fn emit_active_event(emitter: &FircEmitter, candidates: &[PoolNode], active: &[usize]) {
    if active.is_empty() {
        emitter.emit(&FircEvent::NoNode {
            retry: NO_NODE_RETRY_SECS,
        });
        return;
    }
    emitter.emit(&build_bounded_active_event(candidates, active));
}

fn build_empty_router(final_outbound: &str) -> Result<Arc<Router>> {
    let cfg = Config {
        log: None,
        dns: None,
        inbounds: Vec::new(),
        outbounds: vec![OutboundConfig {
            outbound_type: "direct".to_string(),
            tag: final_outbound.to_string(),
            ..Default::default()
        }],
        endpoints: Vec::new(),
        route: Some(RouteConfig {
            final_outbound: Some(final_outbound.to_string()),
            ..Default::default()
        }),
        experimental: None,
        tun_mux: None,
    };
    Ok(Arc::new(Router::from_config(&cfg, None)?))
}

async fn reconcile_inbounds(
    running: &mut HashMap<u16, RunningInbound>,
    pinned_outbounds: &Arc<RwLock<HashMap<u16, OutboundRef>>>,
    lines: &[String],
    pool: &Arc<FircPoolOutbound>,
    index_table: &mut NodeIndexTable,
    args: &FircArgs,
    emitter: &FircEmitter,
) {
    let mut desired: Vec<ParsedInboundSpec> = Vec::new();
    let mut desired_ports = HashSet::new();
    for line in lines {
        match parse_inbound_line(line) {
            Ok(spec) => {
                if desired_ports.insert(spec.bind_addr.port()) {
                    desired.push(spec);
                }
            }
            Err(e) => {
                log::warn!("firc-worker malformed inbound line: {e:#}");
            }
        }
    }

    // Stop removed, modified, or unexpectedly exited inbounds and wait for their listener tasks
    // to drop fds BEFORE re-binding the same port, preventing spurious EADDRINUSE / "busy" states.
    let to_remove: Vec<u16> = running
        .iter()
        .filter_map(|(&port, r)| {
            let keep = !r.handle.is_finished()
                && desired
                    .iter()
                    .any(|d| d.bind_addr.port() == port && d == &r.spec);
            (!keep).then_some(port)
        })
        .collect();
    for port in to_remove {
        if let Some(old) = running.remove(&port) {
            old.stats.close_all();
            old.handle.abort();
            let _ = old.handle.await;
        }
        let removed_ob = pinned_outbounds
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&port);
        if let Some(ob) = removed_ob {
            let _ = tokio::task::spawn_blocking(move || ob.flush_desync_cache()).await;
        }
    }

    let dial_opts = make_dial_opts(args);
    let mut accepted_count = 0usize;
    for spec in desired {
        let port = spec.bind_addr.port();
        if let Some(existing) = running.get(&port) {
            // `fircd` resets all inbound states to "starting" on every `inbounds` push,
            // so unchanged running inbounds MUST re-emit their current state.
            emitter.emit(&build_bounded_inbound_event(
                port,
                existing.state,
                existing.why.as_deref(),
            ));
            accepted_count += 1;
            continue;
        }

        let (target_ob, ib_state, ib_why): (OutboundRef, &'static str, Option<String>) =
            match &spec.target {
                InboundTargetSpec::NoNode => (
                    Arc::new(BlockOutbound::new(format!("no-node-{port}"))) as OutboundRef,
                    "no-node",
                    None,
                ),
                InboundTargetSpec::Pool => (Arc::clone(pool) as OutboundRef, "up", None),
                InboundTargetSpec::Link(link) => {
                    // Offload pinned-link outbound construction (may read CA / desync cache files).
                    let link_owned = link.clone();
                    let args_b = args.clone();
                    let dial_b = dial_opts.clone();
                    let built = tokio::task::spawn_blocking(move || {
                        parse_proxy_link(&link_owned, args_b.fp.as_deref())
                            .ok()
                            .and_then(|v| v.into_iter().next())
                            .and_then(|mut p| {
                                apply_worker_overrides(&mut p.outbound, &args_b).ok()?;
                                build_leaf_outbound(&p.outbound, dial_b).ok().flatten()
                            })
                    })
                    .await
                    .ok()
                    .flatten();
                    match built {
                        Some(ob) => {
                            // Keep `NodeIndexTable` synchronized with `fircd`'s `index_inbound_links`
                            // (`tunsup.c:1825` / `ctlinb.c:130`).
                            let _ = index_table.index_for(link.trim());
                            (ob, "up", None)
                        }
                        None => {
                            // Match `ctlinb.c:128-158`: skip unusable pinned link without
                            // incrementing `accepted_count` so `fircd` detects `count < inb_sent`
                            // and enables `drift` instead of silently desynchronizing indices.
                            log::warn!(
                                "firc-worker skipping unusable pinned inbound link on port {port}"
                            );
                            emitter.emit(&build_bounded_inbound_event(
                                port,
                                "no-node",
                                Some("unusable node link"),
                            ));
                            continue;
                        }
                    }
                }
            };

        accepted_count += 1;
        let listener = match TcpListener::bind(spec.bind_addr).await {
            Ok(l) => l,
            Err(e) => {
                let why = e.to_string();
                emitter.emit(&build_bounded_inbound_event(port, "busy", Some(&why)));
                // Dropping a desync outbound flushes its cache to disk; keep that off the runtime.
                let _ = tokio::task::spawn_blocking(move || drop(target_ob)).await;
                continue;
            }
        };

        let ob_tag = format!("ib-{port}");
        let Ok(router) = build_empty_router(&ob_tag) else {
            drop(listener);
            let _ = tokio::task::spawn_blocking(move || drop(target_ob)).await;
            continue;
        };
        if matches!(spec.target, InboundTargetSpec::Link(_)) {
            pinned_outbounds
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(port, Arc::clone(&target_ob));
        }
        let outbounds = OutboundRegistry::from_entries(vec![(ob_tag.clone(), target_ob)]);
        let stats = StatsRegistry::new();
        let rt = Arc::new(InboundRuntime {
            router,
            outbounds,
            stats: Arc::clone(&stats),
            dns: None,
        });
        let users = if spec.user.is_some() || spec.pass.is_some() {
            vec![InboundUser {
                username: spec.user.clone().unwrap_or_default(),
                password: spec.pass.clone().unwrap_or_default(),
            }]
        } else {
            Vec::new()
        };
        let ib_cfg = InboundConfig {
            inbound_type: "mixed".to_string(),
            tag: ob_tag,
            listen: Some(spec.bind_addr.ip().to_string()),
            listen_port: Some(port),
            users,
            ..Default::default()
        };
        let handle = tokio::spawn(async move {
            if let Err(e) = serve_http_or_mixed_listener(listener, ib_cfg, rt, true).await {
                log::debug!("firc inbound :{port} stopped: {e:#}");
            }
        });
        running.insert(
            port,
            RunningInbound {
                spec,
                state: ib_state,
                why: ib_why.clone(),
                stats,
                last_tx: 0,
                last_rx: 0,
                handle,
            },
        );
        emitter.emit(&build_bounded_inbound_event(
            port,
            ib_state,
            ib_why.as_deref(),
        ));
    }

    emitter.emit(&FircEvent::Inbounds {
        count: accepted_count,
    });
}

fn parse_ipv4_cidrs(cidrs: &[String]) -> Vec<Ipv4Net> {
    cidrs
        .iter()
        .filter_map(|s| s.trim().parse::<Ipv4Net>().ok())
        .collect()
}

fn close_matching_flows(stats: &StatsRegistry, nets: &[Ipv4Net]) -> usize {
    if nets.is_empty() {
        return 0;
    }
    stats.close_where(|conn| {
        let Ok(ip) = conn.metadata.destination_ip.parse::<IpAddr>() else {
            return false;
        };
        let v4 = match ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => v4,
                None => return false,
            },
        };
        nets.iter().any(|net| net.contains(&v4))
    })
}

enum ProbeOutcome {
    Select {
        generation: u64,
        active: Vec<usize>,
    },
    Health {
        generation: u64,
        changed: bool,
        is_retry: bool,
        active: Vec<usize>,
        events: Vec<FircEvent>,
    },
}

/// Entry point for `awgm-core firc-worker` / `tunvless --control` drop-in mode.
pub async fn run_firc_worker(args: &[String], version: &str) -> Result<()> {
    let cfg = FircArgs::parse(args)?;
    if cfg.show_version {
        println!("tunvless {version}-awgm-core");
        return Ok(());
    }
    if cfg.show_help {
        print_firc_usage(version);
        return Ok(());
    }

    // Ensure the worker terminates cleanly with SIGTERM if its parent (`fircd`) dies abruptly.
    #[cfg(target_os = "linux")]
    if cfg.control {
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
        }
    }

    // Read initial nodes (blocking stdin before control loop, or positional sources)
    let (init_done_tx, init_done_rx) = std::sync::mpsc::channel::<()>();
    let initial_lines = if cfg.control {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        match read_block(&mut reader, CTL_STDIN_MAX, usize::MAX) {
            ReadBlock::Ok(lines) => lines,
            ReadBlock::Eof => return Ok(()),
        }
    } else {
        load_standalone_lines(&cfg)?
    };
    // Standalone `--probe` (preserves 1-to-1 positional row indices even when links are skipped)
    if cfg.probe {
        let mut entries = build_probe_entries(&initial_lines, &cfg);
        if !cfg.want_nodes.is_empty() {
            let mut filtered = Vec::new();
            for &want in &cfg.want_nodes {
                let want_i32 = i32::try_from(want).unwrap_or(-1);
                let pos = entries
                    .iter()
                    .position(|e| e.index() == want_i32)
                    .ok_or_else(|| anyhow::anyhow!("node index {want} out of range"))?;
                filtered.push(entries.remove(pos));
            }
            entries = filtered;
        }
        let timeout_ms = cfg.timeout_s * 1000;
        let probe_urls: Arc<[String]> = cfg.effective_probe_urls().into();
        let probe_match = cfg.probe_match;
        let sem = Arc::new(tokio::sync::Semaphore::new(cfg.jobs));
        let mut set = JoinSet::new();
        let stdout = std::io::stdout();
        for entry in entries {
            match entry {
                ProbeEntry::Skipped { idx, name, why } => {
                    let line = format_probe_line(idx, &name, &Err(anyhow::anyhow!(why)));
                    let mut out = stdout.lock();
                    let _ = writeln!(out, "{line}");
                    let _ = out.flush();
                }
                ProbeEntry::Ready { nodes, .. } => {
                    let sem_c = Arc::clone(&sem);
                    let urls_c = Arc::clone(&probe_urls);
                    set.spawn(async move {
                        let _p = sem_c.acquire().await.ok();
                        probe_node_group(nodes, urls_c, probe_match, timeout_ms).await
                    });
                }
            }
        }
        let mut ok_any = false;
        while let Some(joined) = set.join_next().await {
            if let Ok((idx, name, res)) = joined {
                if res.is_ok() {
                    ok_any = true;
                }
                let line = format_probe_line(idx, &name, &res);
                let mut out = stdout.lock();
                let _ = writeln!(out, "{line}");
                let _ = out.flush();
            }
        }
        if !ok_any {
            bail!("no probe candidate answered");
        }
        return Ok(());
    }

    let mut index_table = NodeIndexTable::default();
    let (mut all_nodes, _initial_link_count) =
        build_nodes_from_lines(&initial_lines, &cfg, &mut index_table, cfg.control);
    if !cfg.want_nodes.is_empty() {
        let mut filtered = Vec::new();
        for &want in &cfg.want_nodes {
            let want_i32 = i32::try_from(want).unwrap_or(-1);
            let matched: Vec<PoolNode> = all_nodes
                .iter()
                .filter(|n| n.index == want_i32)
                .cloned()
                .collect();
            if matched.is_empty() {
                bail!("node index {want} out of range");
            }
            filtered.extend(matched);
        }
        all_nodes = filtered;
    }

    // Standalone `--list`
    if cfg.list {
        for n in &all_nodes {
            println!("{}\t{}\t{}\t{}", n.index, n.name, n.server, n.kind);
        }
        return Ok(());
    }

    if !cfg.control && all_nodes.is_empty() {
        bail!("no usable proxy nodes loaded");
    }

    let emitter = Arc::new(FircEmitter::new(cfg.control));
    let pool = FircPoolOutbound::new(cfg.by);
    let ctl_map = CtlMap::new(cfg.tcp_pool);
    let tcp_flows = TcpFlowRegistry::new();

    // In standalone `--no-retry` mode, probe synchronously before opening TUN so we exit cleanly if none answer.
    struct ActiveProbe {
        is_select: bool,
        handle: JoinHandle<ProbeOutcome>,
    }
    let mut probe_gen: u64 = 1;
    let mut probe_task: Option<ActiveProbe> = None;
    let mut initial_emitted_sync = false;
    if cfg.no_retry || cfg.no_probe || all_nodes.len() <= 1 {
        let probe_urls = cfg.effective_probe_urls();
        let initial_active = select_active_nodes(
            &all_nodes,
            cfg.active,
            cfg.timeout_s,
            cfg.no_probe,
            &probe_urls,
            cfg.probe_match,
        )
        .await;
        if cfg.no_retry && initial_active.is_empty() {
            bail!("no proxy candidate answered at startup (--no-retry)");
        }
        let _ = pool.set_candidates_and_active(all_nodes, initial_active);
        initial_emitted_sync = true;
    } else {
        let _ = pool.set_candidates_and_active(all_nodes, Vec::new());
    }

    // Build separate StatsRegistry instances for TUN vs `--tcp-port` so byte deltas never double-count.
    let router = build_empty_router("firc-pool")?;
    let outbounds = OutboundRegistry::from_entries(vec![(
        "firc-pool".to_string(),
        Arc::clone(&pool) as OutboundRef,
    )]);
    let tun_stats = StatsRegistry::new();
    let tun_rt = Arc::new(InboundRuntime {
        router: Arc::clone(&router),
        outbounds: Arc::clone(&outbounds),
        stats: Arc::clone(&tun_stats),
        dns: None,
    });
    let tcp_stats = StatsRegistry::new();
    let tcp_rt = Arc::new(InboundRuntime {
        router,
        outbounds,
        stats: Arc::clone(&tcp_stats),
        dns: None,
    });

    // Optional `--tcp-port` redirected TCP listener (binds first so `tcpPort` is known for Ready).
    // In `--control` mode, degrade gracefully to `tcpPort=0` if bind fails.
    let mut bg_handles: Vec<JoinHandle<()>> = Vec::new();
    let bound_tcp_port = if let Some(port) = cfg.tcp_port {
        match TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).await {
            Ok(listener) => {
                let actual_port = listener.local_addr()?.port();
                let rt_c = Arc::clone(&tcp_rt);
                let map_c = Arc::clone(&ctl_map);
                let flows_c = Arc::clone(&tcp_flows);
                let emit_c = Arc::clone(&emitter);
                let tcp_sem = Arc::new(tokio::sync::Semaphore::new(MAX_FIRC_TCP_CONNS));
                bg_handles.push(tokio::spawn(async move {
                    loop {
                        let (stream, peer) = match listener.accept().await {
                            Ok(pair) => pair,
                            Err(e) => match e.kind() {
                                std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::ConnectionReset => continue,
                                _ => {
                                    log::warn!(
                                        "firc-worker --tcp-port accept error: {e}; retrying"
                                    );
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                    continue;
                                }
                            },
                        };
                        let Ok(_conn_permit) = Arc::clone(&tcp_sem).try_acquire_owned() else {
                            log::debug!(
                                "firc-worker --tcp-port concurrency limit ({MAX_FIRC_TCP_CONNS}) reached; dropping {peer}"
                            );
                            drop(stream);
                            continue;
                        };
                        let peer = normalize_sockaddr(peer);
                        let _ = stream.set_nodelay(true);
                        let rt_t = Arc::clone(&rt_c);
                        let map_t = Arc::clone(&map_c);
                        let flows_t = Arc::clone(&flows_c);
                        let emit_t = Arc::clone(&emit_c);
                        tokio::spawn(async move {
                            let _permit = _conn_permit;
                            let Ok(local_raw) = stream.local_addr() else {
                                return;
                            };
                            let Ok(orig_raw) = get_original_dst(&stream) else {
                                return;
                            };
                            let orig = normalize_sockaddr(orig_raw);
                            // Self-loop guard: drop connections whose original destination is this listener socket.
                            if orig == normalize_sockaddr(local_raw) {
                                log::debug!(
                                    "firc-worker ignoring self-looped tcp-port connection to {orig}"
                                );
                                return;
                            }
                            let (flow_handle, _flow_guard) = flows_t.register(orig.ip());
                            tokio::select! {
                                _ = flow_handle.wait_cancelled() => {}
                                _ = async {
                                    let Some(real_ip) = map_t.resolve(orig.ip(), &emit_t).await else {
                                        return;
                                    };
                                    flow_handle.set_real_ip(real_ip);
                                    let target = TargetAddr::Ip(SocketAddr::new(real_ip, orig.port()));
                                    let _ = relay_tcp_forced(
                                        rt_t,
                                        "firc-tcp",
                                        peer,
                                        stream,
                                        target,
                                        "firc-pool",
                                    )
                                    .await;
                                } => {}
                            }
                        });
                    }
                }));
                actual_port
            }
            Err(e) if cfg.control => {
                log::warn!(
                    "firc-worker failed to bind --tcp-port {port}: {e:#}; continuing with tcpPort=0"
                );
                0
            }
            Err(e) => return Err(e).with_context(|| format!("bind --tcp-port {port}")),
        }
    } else {
        0
    };

    // Start TUN channel and await startup result BEFORE emitting Active/NoNode or entering loop.
    let tun_ch = TunChannelConfig {
        name: cfg.dev.clone(),
        interface_name: cfg.dev.clone(),
        address: StringOrVec(vec![cfg.addr.clone()]),
        mtu: 1400,
        outbound: "firc-pool".to_string(),
        routing_mark: cfg.mark,
    };
    let emit_tun = Arc::clone(&emitter);
    let emit_cb: Arc<dyn Fn(&FircEvent) + Send + Sync> = Arc::new(move |ev: &FircEvent| match ev {
        // Defer `Ready` until `NetlinkRouteGuard::install` succeeds in `run_firc_worker`.
        FircEvent::Ready { .. } => {}
        // `fircd` reads TUN interface byte counters directly from `/sys/class/net/<dev>`
        // and adds `FircEvent::Bytes` exclusively for `--tcp-port` (`ktcp`) traffic (`api/tunnels.c:922`).
        FircEvent::Bytes { .. } => {}
        other => emit_tun.emit(other),
    });
    let (ready_tx, ready_rx) = oneshot::channel::<Result<String>>();
    let mut tun_handle: JoinHandle<Result<()>> = tokio::spawn(run_tun_channel_with_ready(
        tun_ch,
        Arc::clone(&tun_rt),
        Some(emit_cb),
        Some(ready_tx),
    ));

    let actual_dev = match ready_rx.await {
        Ok(Ok(dev)) => dev,
        Ok(Err(e)) => {
            for h in bg_handles {
                h.abort();
            }
            tun_handle.abort();
            return Err(e).context("TUN startup failed");
        }
        Err(_) => {
            for h in bg_handles {
                h.abort();
            }
            let exit_res = tun_handle.await;
            match exit_res {
                Ok(Err(e)) => return Err(e).context("TUN startup failed"),
                _ => bail!("TUN task exited unexpectedly during startup"),
            }
        }
    };

    // Install requested kernel routes via pure-Rust Linux rtnetlink (RAII cleanup on exit/failure).
    let route_table = cfg.table.unwrap_or(crate::netlink::RT_TABLE_MAIN);
    let mut route_specs = Vec::with_capacity(cfg.routes.len() + 1);
    for raw in &cfg.routes {
        // In RT_TABLE_MAIN, split `default` into `0.0.0.0/1` + `128.0.0.0/1` (matching `tunvless`)
        // so the router's primary `0.0.0.0/0` WAN gateway is never clobbered.
        if raw.trim().eq_ignore_ascii_case("default")
            && route_table == crate::netlink::RT_TABLE_MAIN
        {
            route_specs.push(crate::netlink::parse_route_spec("0.0.0.0/1", route_table)?);
            route_specs.push(crate::netlink::parse_route_spec(
                "128.0.0.0/1",
                route_table,
            )?);
        } else {
            route_specs.push(crate::netlink::parse_route_spec(raw, route_table)?);
        }
    }
    let route_guard = match crate::netlink::NetlinkRouteGuard::install(&actual_dev, &route_specs) {
        Ok(g) => g,
        Err(e) => {
            for h in bg_handles {
                h.abort();
            }
            tun_handle.abort();
            return Err(e).context("install kernel routes failed");
        }
    };
    emitter.emit(&FircEvent::Ready {
        dev: actual_dev.clone(),
        tcp_port: bound_tcp_port,
    });

    let pinned_outbounds: Arc<RwLock<HashMap<u16, OutboundRef>>> =
        Arc::new(RwLock::new(HashMap::new()));

    // Start zero-idle-CPU rtnetlink WAN monitor so both pooled and pinned inbound nodes refresh on WAN flaps.
    let pool_wan = Arc::clone(&pool);
    let pinned_wan = Arc::clone(&pinned_outbounds);
    if let Some(wan_handle) = crate::netlink::spawn_netlink_wan_monitor(
        vec![actual_dev.clone()],
        Arc::new(move || {
            pool_wan.on_network_change();
            let pinned: Vec<OutboundRef> = pinned_wan
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect();
            for ob in pinned {
                ob.on_network_change();
            }
        }),
    ) {
        bg_handles.push(wan_handle);
    }

    // Emit initial active state (or launch non-blocking startup selection probe)
    if initial_emitted_sync {
        let (cands, act) = pool.snapshot_candidates();
        emit_active_event(&emitter, &cands, &act);
    } else {
        let (cands, _) = pool.snapshot_candidates();
        let max_act = cfg.active;
        let timeout_s = cfg.timeout_s;
        let probe_urls = cfg.effective_probe_urls();
        let probe_match = cfg.probe_match;
        let generation = probe_gen;
        probe_task = Some(ActiveProbe {
            is_select: true,
            handle: tokio::spawn(async move {
                let active = select_active_nodes(
                    &cands,
                    max_act,
                    timeout_s,
                    false,
                    &probe_urls,
                    probe_match,
                )
                .await;
                ProbeOutcome::Select { generation, active }
            }),
        });
    }

    // Start stdin control reader if `--control`
    let mut ctl_rx = if cfg.control {
        let rx = spawn_stdin_reader(init_done_rx);
        let _ = init_done_tx.send(());
        Some(rx)
    } else {
        drop(init_done_tx);
        drop(init_done_rx);
        None
    };

    let mut running_inbounds: HashMap<u16, RunningInbound> = HashMap::new();
    let mut last_tcp_tx: u64 = 0;
    let mut last_tcp_rx: u64 = 0;

    let mut health_tick = tokio::time::interval(Duration::from_secs(cfg.interval_s));
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    health_tick.tick().await;

    let mut retry_tick = tokio::time::interval(Duration::from_secs(u64::from(NO_NODE_RETRY_SECS)));
    retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    retry_tick.tick().await;

    let mut stats_tick = tokio::time::interval(Duration::from_secs(2));
    stats_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    stats_tick.tick().await;

    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sighup = signal(SignalKind::hangup()).ok();
            tokio::select! {
                _ = crate::wait_for_shutdown_signal() => {}
                _ = async {
                    if let Some(s) = sighup.as_mut() {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            crate::wait_for_shutdown_signal().await;
        }
    };
    tokio::pin!(shutdown);

    let mut exit_err: Option<anyhow::Error> = None;
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            tun_res = &mut tun_handle => {
                match tun_res {
                    Ok(Ok(())) => log::warn!("firc-worker TUN loop stopped unexpectedly"),
                    Ok(Err(e)) => {
                        log::error!("firc-worker TUN loop failed: {e:#}");
                        exit_err = Some(e);
                    }
                    Err(e) => {
                        log::error!("firc-worker TUN task panicked: {e}");
                        exit_err = Some(anyhow::anyhow!("TUN task panicked: {e}"));
                    }
                }
                break;
            }
            outcome_res = async {
                match probe_task.as_mut() {
                    Some(p) => (&mut p.handle).await,
                    None => std::future::pending().await,
                }
            } => {
                probe_task = None;
                if let Ok(outcome) = outcome_res {
                    match outcome {
                        ProbeOutcome::Select { generation, active } => {
                            if generation == probe_gen {
                                pool.set_active(active.clone());
                                let (cands, _) = pool.snapshot_candidates();
                                emit_active_event(&emitter, &cands, &active);
                            }
                        }
                        ProbeOutcome::Health { generation, changed, is_retry, active, events } => {
                            if generation == probe_gen {
                                for ev in &events {
                                    emitter.emit(ev);
                                }
                                if changed {
                                    pool.set_active(active.clone());
                                    let (cands, _) = pool.snapshot_candidates();
                                    emit_active_event(&emitter, &cands, &active);
                                } else if is_retry && active.is_empty() {
                                    emitter.emit(&FircEvent::NoNode {
                                        retry: NO_NODE_RETRY_SECS,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            _ = stats_tick.tick() => {
                if cfg.control {
                    // Report `--tcp-port` byte deltas separately from TUN's internal counter.
                    let (tcp_up, tcp_down) = tcp_stats.totals();
                    let tcp_tx_d = tcp_up.saturating_sub(last_tcp_tx).min(u32::MAX as u64) as u32;
                    let tcp_rx_d = tcp_down.saturating_sub(last_tcp_rx).min(u32::MAX as u64) as u32;
                    last_tcp_tx = tcp_up;
                    last_tcp_rx = tcp_down;
                    if tcp_rx_d > 0 || tcp_tx_d > 0 {
                        emitter.emit(&FircEvent::Bytes {
                            rx: tcp_rx_d,
                            tx: tcp_tx_d,
                        });
                    }

                    for (&port, ib) in running_inbounds.iter_mut() {
                        let (up, down) = ib.stats.totals();
                        let tx_d = up.saturating_sub(ib.last_tx).min(u32::MAX as u64) as u32;
                        let rx_d = down.saturating_sub(ib.last_rx).min(u32::MAX as u64) as u32;
                        ib.last_tx = up;
                        ib.last_rx = down;
                        if rx_d > 0 || tx_d > 0 {
                            emitter.emit(&FircEvent::Ibytes { port, rx: rx_d, tx: tx_d });
                        }
                    }
                }
            }
            _ = retry_tick.tick() => {
                let (cand_len, active_len) = pool.counts();
                if cand_len > 0 && active_len == 0 && probe_task.is_none() {
                    let (cands, act) = pool.snapshot_candidates();
                    let cfg_c = cfg.clone();
                    let generation = probe_gen;
                    probe_task = Some(ActiveProbe {
                        is_select: false,
                        handle: tokio::spawn(async move {
                            run_health_check_bg(cands, act, &cfg_c, None, generation, true).await
                        }),
                    });
                }
            }
            _ = health_tick.tick() => {
                let (cand_len, _) = pool.counts();
                if cand_len > 0 && probe_task.is_none() {
                    let (cands, act) = pool.snapshot_candidates();
                    let cfg_c = cfg.clone();
                    let generation = probe_gen;
                    probe_task = Some(ActiveProbe {
                        is_select: false,
                        handle: tokio::spawn(async move {
                            run_health_check_bg(cands, act, &cfg_c, None, generation, false).await
                        }),
                    });
                }
            }
            cmd = async {
                match ctl_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match cmd {
                    None | Some(CtlCmd::Eof) => break,
                    Some(CtlCmd::Nodes(lines)) => {
                        let (cands_to_flush, _) = pool.snapshot_candidates();
                        if !cands_to_flush.is_empty() {
                            let _ = tokio::task::spawn_blocking(move || {
                                for node in &cands_to_flush {
                                    node.outbound.flush_desync_cache();
                                }
                            })
                            .await;
                        }
                        // Building outbounds may hit synchronous `std::fs` (CA files, desync
                        // cache load); keep it off the Tokio worker while traffic is relaying.
                        let mut moved_table = std::mem::take(&mut index_table);
                        let cfg_b = cfg.clone();
                        let (new_nodes, accepted_links, returned_table) =
                            match tokio::task::spawn_blocking(move || {
                                let (n, a) =
                                    build_nodes_from_lines(&lines, &cfg_b, &mut moved_table, true);
                                (n, a, moved_table)
                            })
                            .await
                            {
                                Ok(v) => v,
                                Err(e) => {
                                    log::error!("firc-worker node builder task failed: {e}");
                                    break;
                                }
                            };
                        index_table = returned_table;
                        emitter.emit(&FircEvent::Nodes { count: accepted_links });
                        if let Some(old) = probe_task.take() {
                            old.handle.abort();
                        }
                        probe_gen = probe_gen.wrapping_add(1).max(1);
                        if cfg.no_probe || new_nodes.len() <= 1 {
                            let new_active = select_unique_index_prefix(&new_nodes, cfg.active);
                            let old_nodes =
                                pool.set_candidates_and_active(new_nodes.clone(), new_active.clone());
                            if !old_nodes.is_empty() {
                                let _ = tokio::task::spawn_blocking(move || drop(old_nodes)).await;
                            }
                            emit_active_event(&emitter, &new_nodes, &new_active);
                        } else {
                            let old_nodes = pool.replace_candidates_preserving_active(
                                new_nodes.clone(),
                                cfg.active,
                            );
                            if !old_nodes.is_empty() {
                                let _ = tokio::task::spawn_blocking(move || drop(old_nodes)).await;
                            }
                            let max_act = cfg.active;
                            let timeout_s = cfg.timeout_s;
                            let probe_urls = cfg.effective_probe_urls();
                            let probe_match = cfg.probe_match;
                            let generation = probe_gen;
                            probe_task = Some(ActiveProbe {
                                is_select: true,
                                handle: tokio::spawn(async move {
                                    let active = select_active_nodes(
                                        &new_nodes,
                                        max_act,
                                        timeout_s,
                                        false,
                                        &probe_urls,
                                        probe_match,
                                    )
                                    .await;
                                    ProbeOutcome::Select { generation, active }
                                }),
                            });
                        }
                    }
                    Some(CtlCmd::Map { lines, all }) => {
                        let applied = ctl_map.apply_lines(&lines, all);
                        emitter.emit(&FircEvent::Map { count: applied });
                    }
                    Some(CtlCmd::Close(cidrs)) => {
                        let nets = parse_ipv4_cidrs(&cidrs);
                        let closed_tun = close_matching_flows(&tun_stats, &nets);
                        let closed_tcp = tcp_flows.close_matching(&nets);
                        ctl_map.cancel_cidrs(&nets);
                        emitter.emit(&FircEvent::Close {
                            count: closed_tun + closed_tcp,
                        });
                    }
                    Some(CtlCmd::Inbounds(lines)) => {
                        reconcile_inbounds(
                            &mut running_inbounds,
                            &pinned_outbounds,
                            &lines,
                            &pool,
                            &mut index_table,
                            &cfg,
                            &emitter,
                        )
                        .await;
                    }
                    Some(CtlCmd::DesyncStats { seq, path, clear }) => {
                        let pool_c = Arc::clone(&pool);
                        let ok = tokio::task::spawn_blocking(move || {
                            handle_desync_stats_cmd(&pool_c, &path, clear)
                        })
                        .await
                        .unwrap_or(false);
                        emitter.emit(&FircEvent::DesyncStats { ok, seq });
                    }
                    Some(CtlCmd::Wake(keys)) => {
                        let (cand_len, _) = pool.counts();
                        if cand_len > 0 {
                            let was_select = probe_task.as_ref().is_some_and(|p| p.is_select);
                            if let Some(old) = probe_task.take() {
                                old.handle.abort();
                            }
                            let (cands, act) = pool.snapshot_candidates();
                            let generation = probe_gen;
                            if was_select {
                                // Never downgrade a pending full `Select` probe into a partial
                                // `Health` probe; restart `Select` so priority order and guaranteed
                                // `Active`/`NoNode` emission are preserved.
                                let max_act = cfg.active;
                                let timeout_s = cfg.timeout_s;
                                let probe_urls = cfg.effective_probe_urls();
                                let probe_match = cfg.probe_match;
                                probe_task = Some(ActiveProbe {
                                    is_select: true,
                                    handle: tokio::spawn(async move {
                                        let active = select_active_nodes(
                                            &cands,
                                            max_act,
                                            timeout_s,
                                            false,
                                            &probe_urls,
                                            probe_match,
                                        )
                                        .await;
                                        ProbeOutcome::Select { generation, active }
                                    }),
                                });
                            } else {
                                let cfg_c = cfg.clone();
                                probe_task = Some(ActiveProbe {
                                    is_select: false,
                                    handle: tokio::spawn(async move {
                                        run_health_check_bg(
                                            cands,
                                            act,
                                            &cfg_c,
                                            Some(keys),
                                            generation,
                                            false,
                                        )
                                        .await
                                    }),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(p) = probe_task.take() {
        p.handle.abort();
    }
    for (_, ib) in running_inbounds {
        ib.stats.close_all();
        ib.handle.abort();
        let _ = ib.handle.await;
    }
    tcp_flows.close_all();
    tun_stats.close_all();
    tcp_stats.close_all();
    tun_handle.abort();
    for h in bg_handles {
        h.abort();
    }
    let old_pool_cands = pool.set_candidates_and_active(Vec::new(), Vec::new());
    let drained_pinned: Vec<Arc<dyn Outbound>> = {
        let mut map = pinned_outbounds.write().unwrap_or_else(|e| e.into_inner());
        map.drain().map(|(_, ob)| ob).collect()
    };
    if !old_pool_cands.is_empty() || !drained_pinned.is_empty() {
        let _ = tokio::task::spawn_blocking(move || {
            for node in &old_pool_cands {
                node.outbound.flush_desync_cache();
            }
            for ob in &drained_pinned {
                ob.flush_desync_cache();
            }
            drop(old_pool_cands);
            drop(drained_pinned);
        })
        .await;
    }
    drop(route_guard);
    match exit_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

async fn run_health_check_bg(
    candidates: Vec<PoolNode>,
    mut active: Vec<usize>,
    cfg: &FircArgs,
    wake_keys: Option<Vec<String>>,
    generation: u64,
    is_retry: bool,
) -> ProbeOutcome {
    if candidates.is_empty() {
        return ProbeOutcome::Health {
            generation,
            changed: false,
            is_retry,
            active: Vec::new(),
            events: Vec::new(),
        };
    }
    let timeout_ms = cfg.timeout_s * 1000;
    let probe_urls = cfg.effective_probe_urls();
    let probe_match = cfg.probe_match;
    let mut changed = false;
    let mut events = Vec::new();

    // 1. Verify currently active nodes
    let mut surviving = Vec::with_capacity(active.len());
    let mut failed_active = HashSet::new();
    for idx in active.drain(..) {
        let Some(node) = candidates.get(idx) else {
            changed = true;
            continue;
        };
        match probe_outbound_multi_timed(
            Arc::clone(&node.outbound),
            &probe_urls,
            probe_match,
            timeout_ms,
        )
        .await
        {
            Ok(_) => surviving.push(idx),
            Err(e) => {
                changed = true;
                failed_active.insert(idx);
                events.push(build_bounded_node_down_event(
                    &node.name,
                    node.index,
                    &format!("{e:#}"),
                ));
            }
        }
    }

    let mut active_indices: HashSet<i32> = surviving
        .iter()
        .filter_map(|&pos| candidates.get(pos).map(|n| n.index))
        .collect();

    // 1b. If explicit `wake` keys were provided, probe those nodes first (skipping just-failed
    // actives and keeping at most one active slot per distinct `node.index`).
    if let Some(keys) = wake_keys.as_deref()
        && surviving.len() < cfg.active
    {
        for (idx, node) in candidates.iter().enumerate() {
            if surviving.contains(&idx)
                || failed_active.contains(&idx)
                || active_indices.contains(&node.index)
                || !keys.iter().any(|k| k == &node.key || k == &node.name)
            {
                continue;
            }
            if probe_outbound_multi_timed(
                Arc::clone(&node.outbound),
                &probe_urls,
                probe_match,
                timeout_ms,
            )
            .await
            .is_ok()
            {
                active_indices.insert(node.index);
                surviving.push(idx);
                changed = true;
                events.push(build_bounded_node_up_event(&node.name, node.index));
                if surviving.len() >= cfg.active {
                    break;
                }
            }
        }
    }

    // 2. If `--failback`, probe higher-priority standby candidates before current active ones
    if cfg.failback && !surviving.is_empty() {
        let worst_active = *surviving.iter().max().unwrap_or(&0);
        for idx in 0..worst_active {
            if surviving.contains(&idx) || failed_active.contains(&idx) {
                continue;
            }
            let Some(node) = candidates.get(idx) else {
                continue;
            };
            // Never downgrade a surviving higher-priority sibling of the same multi-address link.
            if surviving
                .iter()
                .any(|&s| s <= idx && candidates.get(s).is_some_and(|c| c.index == node.index))
            {
                continue;
            }
            if probe_outbound_multi_timed(
                Arc::clone(&node.outbound),
                &probe_urls,
                probe_match,
                timeout_ms,
            )
            .await
            .is_ok()
            {
                // If a lower-priority sibling endpoint (`s > idx`) of the same multi-address link
                // is active, replace that sibling rather than duplicating `node.index`.
                if let Some(sib_pos) = surviving
                    .iter()
                    .position(|&s| candidates.get(s).is_some_and(|c| c.index == node.index))
                {
                    surviving[sib_pos] = idx;
                    surviving.sort_unstable();
                } else {
                    surviving.push(idx);
                    surviving.sort_unstable();
                    surviving.truncate(cfg.active);
                }
                active_indices = surviving
                    .iter()
                    .filter_map(|&pos| candidates.get(pos).map(|n| n.index))
                    .collect();
                changed = true;
                events.push(build_bounded_node_up_event(&node.name, node.index));
                break;
            }
        }
    }

    // 3. Refill missing active slots from healthy standbys (skipping just-failed actives and
    // duplicate `node.index` siblings of already-active links).
    if surviving.len() < cfg.active {
        for (idx, node) in candidates.iter().enumerate() {
            if surviving.contains(&idx)
                || failed_active.contains(&idx)
                || active_indices.contains(&node.index)
            {
                continue;
            }
            if probe_outbound_multi_timed(
                Arc::clone(&node.outbound),
                &probe_urls,
                probe_match,
                timeout_ms,
            )
            .await
            .is_ok()
            {
                active_indices.insert(node.index);
                surviving.push(idx);
                changed = true;
                events.push(build_bounded_node_up_event(&node.name, node.index));
                if surviving.len() >= cfg.active {
                    break;
                }
            }
        }
    }

    surviving.sort_unstable();
    ProbeOutcome::Health {
        generation,
        changed,
        is_retry,
        active: surviving,
        events,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_live_keenetic_tunvless_command_lines() {
        // Exact CLI arguments captured from 192.168.90.3 live `tunvless0`
        let argv: Vec<String> = [
            "--control",
            "-d",
            "tunvless0",
            "-a",
            "203.0.113.1/32",
            "-A",
            "1",
            "--by",
            "connection",
            "--interval",
            "60",
            "--silence",
            "20",
            "--failback",
            "-t",
            "8",
            "-m",
            "0x80000000",
            "--tcp-port",
            "12345",
            "--tcp-pool",
            "198.18.0.0/15",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        let parsed = FircArgs::parse(&argv).unwrap();
        assert!(parsed.control);
        assert_eq!(parsed.dev, "tunvless0");
        assert_eq!(parsed.addr, "203.0.113.1/32");
        assert_eq!(parsed.active, 1);
        assert_eq!(parsed.by, SpreadMode::Connection);
        assert_eq!(parsed.interval_s, 60);
        assert_eq!(parsed.silence_s, 20);
        assert!(parsed.failback);
        assert_eq!(parsed.timeout_s, 8);
        assert_eq!(parsed.mark, Some(0x8000_0000));
        assert_eq!(parsed.tcp_port, Some(12345));
        assert_eq!(parsed.tcp_pool.unwrap().to_string(), "198.18.0.0/15");
    }

    #[test]
    fn parses_firc_inbound_lines_and_percent_decodes_auth() {
        let a = parse_inbound_line("192.168.90.1:1099 user%20name p%40ss *").unwrap();
        assert_eq!(a.bind_addr, "192.168.90.1:1099".parse().unwrap());
        assert_eq!(a.user.as_deref(), Some("user name"));
        assert_eq!(a.pass.as_deref(), Some("p@ss"));
        assert_eq!(a.target, InboundTargetSpec::Pool);

        let b = parse_inbound_line("127.0.0.1:1100 - - -").unwrap();
        assert_eq!(b.user, None);
        assert_eq!(b.pass, None);
        assert_eq!(b.target, InboundTargetSpec::NoNode);

        let c = parse_inbound_line("127.0.0.1:1101 - secret *").unwrap();
        assert_eq!(c.user, None);
        assert_eq!(c.pass.as_deref(), Some("secret"));
        assert_eq!(c.target, InboundTargetSpec::Pool);

        assert!(parse_inbound_line("0.0.0.0:1080 - - *").is_err());
        assert!(parse_inbound_line("127.0.0.1:0 - - *").is_err());
    }

    #[tokio::test]
    async fn ctl_map_resolves_v4_v6_coalesces_misses_and_allows_reuse_after_eviction() {
        let map = CtlMap::new(Some("198.18.0.0/15".parse().unwrap()));
        let emitter = FircEmitter::new(false);

        let applied = map.apply_lines(
            &[
                "198.18.0.10 93.184.216.34".to_string(),
                "198.18.0.11 2606:2800:220:1:248:1893:25c8:1946".to_string(),
                "10.0.0.1 1.1.1.1".to_string(), // outside pool -> ignored
            ],
            false,
        );
        assert_eq!(applied, 2);

        assert_eq!(
            map.resolve("198.18.0.10".parse().unwrap(), &emitter).await,
            Some("93.184.216.34".parse().unwrap())
        );
        assert_eq!(
            map.resolve("198.18.0.11".parse().unwrap(), &emitter).await,
            Some("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap())
        );
        // Non-pool IP passes through unchanged
        assert_eq!(
            map.resolve("1.1.1.1".parse().unwrap(), &emitter).await,
            Some("1.1.1.1".parse().unwrap())
        );

        // Two concurrent misses coalesce into ONE pending ask and both wake when `map` arrives.
        let map_a = Arc::clone(&map);
        let map_b = Arc::clone(&map);
        let map_w = Arc::clone(&map);
        let h1 = tokio::spawn(async move {
            let em = FircEmitter::new(false);
            map_a.resolve("198.18.0.55".parse().unwrap(), &em).await
        });
        let h2 = tokio::spawn(async move {
            let em = FircEmitter::new(false);
            map_b.resolve("198.18.0.55".parse().unwrap(), &em).await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        {
            let g = map.state.read().unwrap();
            assert_eq!(g.pending_by_ip.len(), 1);
            let ask_id = *g
                .pending_by_ip
                .get(&"198.18.0.55".parse().unwrap())
                .unwrap();
            assert_eq!(g.asks.get(&ask_id).unwrap().waiters, 2);
        }
        map_w.apply_lines(&["198.18.0.55 8.8.8.8".to_string()], false);
        assert_eq!(h1.await.unwrap(), Some("8.8.8.8".parse().unwrap()));
        assert_eq!(h2.await.unwrap(), Some("8.8.8.8".parse().unwrap()));

        // `<fake> -` evicts entry and wakes ONLY active waiters with None, WITHOUT permanently
        // blacklisting the FakeIP when fircd reuses it later!
        map.apply_lines(&["198.18.0.10 -".to_string()], false);
        let map_deny = Arc::clone(&map);
        let waiter_denied = tokio::spawn(async move {
            let em = FircEmitter::new(false);
            map_deny.resolve("198.18.0.10".parse().unwrap(), &em).await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        map.apply_lines(&["198.18.0.10 -".to_string()], false);
        assert_eq!(waiter_denied.await.unwrap(), None);

        // Reuse the previously evicted FakeIP with a brand-new mapping.
        let map_reuse = Arc::clone(&map);
        let waiter_reuse = tokio::spawn(async move {
            let em = FircEmitter::new(false);
            map_reuse.resolve("198.18.0.10".parse().unwrap(), &em).await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        map.apply_lines(&["198.18.0.10 1.1.1.1".to_string()], false);
        assert_eq!(
            waiter_reuse.await.unwrap(),
            Some("1.1.1.1".parse().unwrap())
        );
    }

    #[test]
    fn builds_multi_protocol_nodes_with_persistent_indices_and_bounded_active_line() {
        let cfg = FircArgs::default();
        let tt = "tt://?AAEBAQ92cG4uZXhhbXBsZS5jb20CCzEuMi4zLjQ6NDQzAhJbMjAwMTpkYjg6OjFdOjg0NDMDD2Nkbi5leGFtcGxlLm9yZwUHcHJlbWl1bQYKczNjcmV0UGFzcwcBAQkBAgoBAQsNYWFiYmNjL2ZmZmZmZgwFTXVsdGkqBmZ1dHVyZQ0IBzEuMS4xLjE".to_string();
        let ss = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#MySS".to_string();
        let tr = "trojan://secret@t.example:443?sni=t.example#MyTrojan".to_string();

        let mut table = NodeIndexTable::default();
        let (nodes, accepted) = build_nodes_from_lines(
            &[tt.clone(), ss.clone(), tr.clone()],
            &cfg,
            &mut table,
            true,
        );
        assert_eq!(accepted, 3); // 3 distinct input links
        assert_eq!(nodes.len(), 4); // 2 TrustTunnel endpoints + 1 SS + 1 Trojan
        assert_eq!(nodes[0].index, 0);
        assert_eq!(nodes[1].index, 0); // same input link index for multi-address tt://
        assert_eq!(nodes[2].index, 1);
        assert_eq!(nodes[3].index, 2);
        assert_eq!(nodes[0].kind, "TrustTunnel");
        assert_eq!(nodes[1].server, "2001:db8::1:8443");
        assert!(!nodes[1].v6);

        // Reordered update preserves original persistent indices and appends new link at index 3
        let new_ss = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@8.8.4.4:8388#NewSS".to_string();
        let (nodes2, accepted2) =
            build_nodes_from_lines(&[tr.clone(), new_ss, ss.clone()], &cfg, &mut table, true);
        assert_eq!(accepted2, 3);
        assert_eq!(nodes2[0].index, 2); // tr kept index 2
        assert_eq!(nodes2[1].index, 3); // brand-new link got index 3
        assert_eq!(nodes2[2].index, 1); // ss kept index 1

        // Standalone (`dedup = false`) preserves duplicate links with distinct sequential indices
        let mut standalone_tbl = NodeIndexTable::default();
        let (dup_nodes, dup_cnt) =
            build_nodes_from_lines(&[ss.clone(), ss.clone()], &cfg, &mut standalone_tbl, false);
        assert_eq!(dup_cnt, 2);
        assert_eq!(dup_nodes[0].index, 0);
        assert_eq!(dup_nodes[1].index, 1);

        // Range-only mierus:// formats `<host>:<port-range>` instead of `<host>:0`.
        let mieru_range =
            "mierus://alice:secret@203.0.113.10?profile=udp&port=10072-10074&protocol=UDP#MieruUDP"
                .to_string();
        let (m_nodes, m_cnt) =
            build_nodes_from_lines(&[mieru_range], &cfg, &mut standalone_tbl, true);
        assert_eq!(m_cnt, 1);
        assert_eq!(m_nodes.len(), 1);
        assert_eq!(m_nodes[0].server, "203.0.113.10:10072-10074");

        // FiniteProto direct (`fp://`) and v2 VLESS (`mode=finiteproto`) links build FiniteProto nodes.
        let fp_sec = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6";
        let fp_link = format!(
            "fp://fp-client-1:{fp_sec}@cdn.example.com:443?path=%2Ffp&method=head_get&sni=cdn.example.com#FP-CDN"
        );
        let vless_fp = format!(
            "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?mode=finiteproto&client_id=fp-v2&secret={fp_sec}&path=%2Fapi&security=tls&sni=cdn.example.com#VLESS-FP"
        );
        let (fp_nodes, fp_cnt) =
            build_nodes_from_lines(&[fp_link, vless_fp], &cfg, &mut standalone_tbl, true);
        assert_eq!(fp_cnt, 2);
        assert_eq!(fp_nodes.len(), 2);
        assert_eq!(fp_nodes[0].kind, "FiniteProto");
        assert_eq!(fp_nodes[0].name, "FP-CDN");
        assert_eq!(fp_nodes[1].kind, "FiniteProto");
        assert_eq!(fp_nodes[1].name, "VLESS-FP");

        // Bounded JSON line length stays strictly < 1024 bytes even with 8 long multibyte names
        let emoji_name = "🚀Привет".repeat(40);
        let dummy_ob: OutboundRef = Arc::new(BlockOutbound::new("b".to_string()));
        let long_cands: Vec<PoolNode> = (0..8)
            .map(|i| PoolNode {
                index: i,
                key: format!("k{i}"),
                name: emoji_name.clone(),
                kind: "Reject",
                server: "1.1.1.1:443".to_string(),
                outbound: Arc::clone(&dummy_ob),
                v6: false,
            })
            .collect();
        let ev = build_bounded_active_event(&long_cands, &[0, 1, 2, 3, 4, 5, 6, 7]);
        let line = ev.to_json_line();
        assert!(
            line.len() <= FIRC_LINE_MAX_BYTES,
            "Active line {} bytes exceeded {FIRC_LINE_MAX_BYTES}",
            line.len()
        );
    }

    #[tokio::test]
    async fn tcp_flow_registry_cancels_pre_map_fake_ip_flows() {
        let reg = TcpFlowRegistry::new();
        let (h_fake, _g1) = reg.register("198.18.0.42".parse().unwrap());
        let (h_other, _g2) = reg.register("1.1.1.1".parse().unwrap());
        let nets = parse_ipv4_cidrs(&["198.18.0.0/16".to_string()]);
        assert_eq!(reg.close_matching(&nets), 1);
        assert!(h_fake.cancelled.load(Ordering::Acquire));
        assert!(!h_other.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn parses_route_and_table_flags_and_rejects_invalid() {
        let parsed = FircArgs::parse(&[
            "-r".to_string(),
            "default,10.20.0.0/16".to_string(),
            "--route".to_string(),
            "default6".to_string(),
            "-T".to_string(),
            "1000".to_string(),
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
        ])
        .unwrap();
        assert_eq!(
            parsed.routes,
            vec![
                "default".to_string(),
                "10.20.0.0/16".to_string(),
                "default6".to_string()
            ]
        );
        assert_eq!(parsed.table, Some(1000));

        let parsed_main = FircArgs::parse(&[
            "--table".to_string(),
            "main".to_string(),
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed_main.table, Some(254));

        // Reject invalid CIDR, empty route, and reserved tables 0 / 255 / local
        assert!(
            FircArgs::parse(&[
                "-r".to_string(),
                "not-a-cidr".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ])
            .is_err()
        );
        assert!(
            FircArgs::parse(&[
                "-r".to_string(),
                " , ".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ])
            .is_err()
        );
        assert!(
            FircArgs::parse(&[
                "-T".to_string(),
                "0".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ])
            .is_err()
        );
        assert!(
            FircArgs::parse(&[
                "-T".to_string(),
                "255".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ])
            .is_err()
        );
        assert!(
            FircArgs::parse(&[
                "-T".to_string(),
                "local".to_string(),
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#S".to_string(),
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn replace_candidates_preserves_exact_endpoint_and_reconcile_syncs_node_index() {
        let cfg = FircArgs::default();
        let tt = "tt://?AAEBAQ92cG4uZXhhbXBsZS5jb20CCzEuMi4zLjQ6NDQzAhJbMjAwMTpkYjg6OjFdOjg0NDMDD2Nkbi5leGFtcGxlLm9yZwUHcHJlbWl1bQYKczNjcmV0UGFzcwcBAQkBAgoBAQsNYWFiYmNjL2ZmZmZmZgwFTXVsdGkqBmZ1dHVyZQ0IBzEuMS4xLjE".to_string();
        let mut table = NodeIndexTable::default();
        let (nodes, _) = build_nodes_from_lines(&[tt], &cfg, &mut table, true);
        assert_eq!(nodes.len(), 2);

        // Only IPv4 endpoint (index 0) is active; reloading must NOT activate dead IPv6 sibling (index 1).
        let pool = FircPoolOutbound::new(SpreadMode::Connection);
        pool.set_candidates_and_active(nodes.clone(), vec![0]);
        pool.replace_candidates_preserving_active(nodes.clone(), 1);
        let (_, preserved_active) = pool.snapshot_candidates();
        assert_eq!(preserved_active, vec![0]);

        // Reconciling a pinned inbound registers its link in `index_table` just like fircd `tunsup.c`
        // and registers its outbound for WAN-change notifications.
        let mut running = HashMap::new();
        let pinned_obs: Arc<RwLock<HashMap<u16, OutboundRef>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let emitter = FircEmitter::new(false);
        let pinned_link = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#Pinned";
        let probe_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let free_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);
        let ib_line = format!("127.0.0.1:{free_port} - - {pinned_link}");
        reconcile_inbounds(
            &mut running,
            &pinned_obs,
            &[ib_line],
            &pool,
            &mut table,
            &cfg,
            &emitter,
        )
        .await;
        assert_eq!(table.index_for(pinned_link), 1);
        assert!(pinned_obs.read().unwrap().contains_key(&free_port));

        // Subsequent new node link receives index 2 (staying in lockstep with fircd).
        let next_link = "trojan://pw@t.example:443?sni=t.example#Next".to_string();
        let (nodes_after, _) = build_nodes_from_lines(&[next_link], &cfg, &mut table, true);
        assert_eq!(nodes_after[0].index, 2);

        for (_, ib) in running {
            ib.stats.close_all();
            ib.handle.abort();
        }
    }

    #[tokio::test]
    async fn probe_line_format_insecure_policy_and_site_client_spread() {
        // 1. `tunprobe.c` exact 4-column stdout contract
        let ok_line = format_probe_line(0, "Node\t1\n", &Ok((12, 45)));
        assert_eq!(ok_line, "0\tNode 1 \tok\thandshake 12 ms, first byte 45 ms");
        let err_line = format_probe_line(1, "Node2", &Err(anyhow::anyhow!("dial\nfailed\there")));
        assert_eq!(err_line, "1\tNode2\tfailed\tdial failed here");

        // 2. Untrusted share links with allowInsecure=1 are skipped unless `--insecure` is passed
        let insecure_trojan =
            "trojan://pw@t.example:443?sni=t.example&allowInsecure=1#UnsafeTr".to_string();
        let mut table = NodeIndexTable::default();
        let (rejected, n_rej) = build_nodes_from_lines(
            std::slice::from_ref(&insecure_trojan),
            &FircArgs::default(),
            &mut table,
            true,
        );
        assert_eq!(n_rej, 0);
        assert!(rejected.is_empty());

        let cfg_ins = FircArgs {
            insecure: true,
            ..Default::default()
        };
        let (accepted, n_acc) =
            build_nodes_from_lines(&[insecure_trojan], &cfg_ins, &mut table, true);
        assert_eq!(n_acc, 1);
        assert_eq!(accepted.len(), 1);

        // 3. `--by site-client` reads client IP from `awgm_proto::scope_client_ip`
        let pool = FircPoolOutbound::new(SpreadMode::SiteClient);
        let cands: Vec<PoolNode> = (0..4)
            .map(|i| PoolNode {
                index: i,
                key: format!("k{i}"),
                name: format!("n{i}"),
                kind: "Reject",
                server: format!("1.1.1.{i}:443"),
                outbound: Arc::new(BlockOutbound::new(format!("b{i}"))) as OutboundRef,
                v6: false,
            })
            .collect();
        pool.set_candidates_and_active(cands, vec![0, 1, 2, 3]);
        let dst = TargetAddr::from_host_port("example.com", 443);
        let mut seen = HashSet::new();
        for last_octet in 1u8..=32 {
            let cli: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 90, last_octet));
            let tag = awgm_proto::scope_client_ip(cli, async {
                pool.pick_node(&dst, awgm_proto::current_client_ip())
                    .unwrap()
                    .tag()
                    .to_string()
            })
            .await;
            seen.insert(tag);
        }
        assert!(
            seen.len() > 1,
            "site-client spread must vary across distinct client IPs"
        );

        // 4. VLESS+REALITY links carrying panel `allowInsecure=1` must remain accepted without `--insecure`
        let reality_with_allow_insecure = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&pbk=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY&sid=01&sni=vk.com&allowInsecure=1#RealOK".to_string();
        let mut rtbl = NodeIndexTable::default();
        let (rnodes, rcnt) = build_nodes_from_lines(
            &[reality_with_allow_insecure],
            &FircArgs::default(),
            &mut rtbl,
            true,
        );
        assert_eq!(rcnt, 1);
        assert_eq!(rnodes.len(), 1);

        // 5. `select_unique_index_prefix` takes at most one active slot per distinct `node.index`
        let tt_multi = "tt://?AAEBAQ92cG4uZXhhbXBsZS5jb20CCzEuMi4zLjQ6NDQzAhJbMjAwMTpkYjg6OjFdOjg0NDMDD2Nkbi5leGFtcGxlLm9yZwUHcHJlbWl1bQYKczNjcmV0UGFzcwcBAQkBAgoBAQsNYWFiYmNjL2ZmZmZmZgwFTXVsdGkqBmZ1dHVyZQ0IBzEuMS4xLjE".to_string();
        let ss_ok = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#SS2".to_string();
        let mut mtbl = NodeIndexTable::default();
        let (mcands, _) = build_nodes_from_lines(
            &[tt_multi, ss_ok.clone()],
            &FircArgs::default(),
            &mut mtbl,
            true,
        );
        assert_eq!(mcands.len(), 3); // 2 tt endpoints (index 0) + 1 ss (index 1)
        assert_eq!(select_unique_index_prefix(&mcands, 2), vec![0, 2]);

        // 6. `build_probe_entries` keeps 1-to-1 positional indices even when an earlier line fails
        let probe_entries = build_probe_entries(
            &["not-a-valid-link".to_string(), ss_ok],
            &FircArgs::default(),
        );
        assert_eq!(probe_entries.len(), 2);
        assert!(matches!(
            probe_entries[0],
            ProbeEntry::Skipped { idx: 0, .. }
        ));
        assert!(matches!(probe_entries[1], ProbeEntry::Ready { idx: 1, .. }));
    }

    #[tokio::test]
    async fn failback_does_not_downgrade_multi_address_sibling_or_starve_other_links() {
        use tokio::io::AsyncWriteExt;

        struct MockHealthyOutbound;
        impl Outbound for MockHealthyOutbound {
            fn tag(&self) -> &str {
                "mock-ok"
            }
            fn kind(&self) -> &'static str {
                "Mock"
            }
            fn dial_tcp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<ProxyStream>> {
                Box::pin(async move {
                    let (cli, mut srv) = tokio::io::duplex(256);
                    tokio::spawn(async move {
                        let _ = srv.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                        let _ = srv.shutdown().await;
                    });
                    Ok(Box::new(cli) as ProxyStream)
                })
            }
            fn dial_udp<'a>(
                &'a self,
                _target: &'a TargetAddr,
            ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
                Box::pin(async move { bail!("no udp") })
            }
        }

        let ok_ob: OutboundRef = Arc::new(MockHealthyOutbound);
        let mk = |index: i32, name: &str, srv: &str| PoolNode {
            index,
            key: format!("k{index}"),
            name: name.to_string(),
            kind: "Mock",
            server: srv.to_string(),
            outbound: Arc::clone(&ok_ob),
            v6: false,
        };
        let cfg = FircArgs {
            active: 2,
            failback: true,
            timeout_s: 2,
            ..Default::default()
        };

        // Case 1: [A_ep0(0), A_ep1(0), B(1)] with active=[0, 2] -> must NOT flap to [1, 2].
        let cands1 = vec![
            mk(0, "A-1", "1.1.1.1:443"),
            mk(0, "A-2", "1.1.1.2:443"),
            mk(1, "B", "2.2.2.2:443"),
        ];
        match run_health_check_bg(cands1, vec![0, 2], &cfg, None, 1, false).await {
            ProbeOutcome::Health {
                changed, active, ..
            } => {
                assert!(!changed, "healthy [0, 2] must not flap to sibling [1, 2]");
                assert_eq!(active, vec![0, 2]);
            }
            _ => panic!("expected Health outcome"),
        }

        // Case 2: [A_ep0(0), A_ep1(0), B(1), C(2)] with active=[0, 3] -> must fail back to [0, 2].
        let cands2 = vec![
            mk(0, "A-1", "1.1.1.1:443"),
            mk(0, "A-2", "1.1.1.2:443"),
            mk(1, "B", "2.2.2.2:443"),
            mk(2, "C", "3.3.3.3:443"),
        ];
        match run_health_check_bg(cands2, vec![0, 3], &cfg, None, 1, false).await {
            ProbeOutcome::Health {
                changed, active, ..
            } => {
                assert!(changed);
                assert_eq!(active, vec![0, 2]);
            }
            _ => panic!("expected Health outcome"),
        }

        // Case 3: [A_ep0(0), A_ep1(0), B(1)] with active=[1, 2] -> recovering A_ep0 replaces sibling 1 -> [0, 2].
        let cands3 = vec![
            mk(0, "A-1", "1.1.1.1:443"),
            mk(0, "A-2", "1.1.1.2:443"),
            mk(1, "B", "2.2.2.2:443"),
        ];
        match run_health_check_bg(cands3, vec![1, 2], &cfg, None, 1, false).await {
            ProbeOutcome::Health {
                changed, active, ..
            } => {
                assert!(changed);
                assert_eq!(active, vec![0, 2]);
            }
            _ => panic!("expected Health outcome"),
        }
    }

    #[test]
    fn parses_multi_probe_urls_and_match_mode() {
        let args: Vec<String> = [
            "--control",
            "--probe-url",
            "http://cp.cloudflare.com/generate_204",
            "--probe-url",
            "http://www.gstatic.com/generate_204,https://connectivitycheck.gstatic.com/generate_204",
            "--probe-url",
            "http://cp.cloudflare.com/generate_204",
            "--probe-match",
            "all",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let parsed = FircArgs::parse(&args).unwrap();
        assert_eq!(parsed.probe_match, ProbeMatchMode::All);
        assert_eq!(
            parsed.effective_probe_urls(),
            vec![
                "http://cp.cloudflare.com/generate_204".to_string(),
                "http://www.gstatic.com/generate_204".to_string(),
                "https://connectivitycheck.gstatic.com/generate_204".to_string(),
            ]
        );
        // Reject non-http(s) URLs, empty/hostless URLs, and bad match modes
        assert!(
            FircArgs::parse(&[
                "--control".to_string(),
                "--probe-url".to_string(),
                "ftp://example.com".to_string(),
            ])
            .is_err()
        );
        assert!(
            FircArgs::parse(&[
                "--control".to_string(),
                "--probe-url".to_string(),
                ",,,".to_string(),
            ])
            .is_err()
        );
        assert!(
            FircArgs::parse(&[
                "--control".to_string(),
                "--probe-url".to_string(),
                "http://".to_string(),
            ])
            .is_err()
        );
        for bad_url in [
            "http://example.com:0/",
            "http://example.com:99999/",
            "http://example.com:abc/",
            "http://[bad]/",
        ] {
            assert!(
                FircArgs::parse(&[
                    "--control".to_string(),
                    "--probe-url".to_string(),
                    bad_url.to_string(),
                ])
                .is_err(),
                "expected invalid probe URL '{bad_url}' to be rejected"
            );
        }
        assert!(
            FircArgs::parse(&[
                "--control".to_string(),
                "--probe-match".to_string(),
                "quorum".to_string(),
            ])
            .is_err()
        );
        // Explicit `--probe-match any` must override `AWGM_PROBE_MATCH=all`
        let env_override = FircArgs::parse_with_env(
            &[
                "--control".to_string(),
                "--probe-match".to_string(),
                "any".to_string(),
            ],
            Some("http://1.1.1.1/generate_204"),
            Some("all"),
        )
        .unwrap();
        assert_eq!(env_override.probe_match, ProbeMatchMode::Any);
        assert_eq!(
            env_override.effective_probe_urls(),
            vec!["http://1.1.1.1/generate_204".to_string()]
        );
        let env_default =
            FircArgs::parse_with_env(&["--control".to_string()], None, Some("all")).unwrap();
        assert_eq!(env_default.probe_match, ProbeMatchMode::All);
    }

    #[tokio::test]
    async fn multi_url_probe_any_and_all_semantics() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Start one working HTTP 204 listener and one closed port
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let ok_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = ok_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let direct = Arc::new(awgm_outbound::direct::DirectOutbound::new(
            "direct".to_string(),
            DialOptions::default(),
        )) as OutboundRef;

        let mixed_urls = vec![
            format!("http://{dead_addr}/dead"),
            format!("http://{ok_addr}/generate_204"),
        ];
        // Any mode: succeeds even when first URL is dead
        assert!(
            probe_outbound_multi_timed(Arc::clone(&direct), &mixed_urls, ProbeMatchMode::Any, 3000)
                .await
                .is_ok()
        );
        // All mode: fails when any URL is dead
        assert!(
            probe_outbound_multi_timed(Arc::clone(&direct), &mixed_urls, ProbeMatchMode::All, 3000)
                .await
                .is_err()
        );
        // All mode: succeeds when all URLs answer
        let good_urls = vec![format!("http://{ok_addr}/a"), format!("http://{ok_addr}/b")];
        assert!(
            probe_outbound_multi_timed(Arc::clone(&direct), &good_urls, ProbeMatchMode::All, 3000)
                .await
                .is_ok()
        );
        ok_srv.abort();
    }

    #[test]
    fn desync_ctl_line_parsing_and_file_dump_roundtrip() {
        let native_p7 = std::env::temp_dir().join("req-7.json");
        let native_p7_s = native_p7.to_str().unwrap();
        let native_p42 = std::env::temp_dir().join("req-42.json");
        let native_p42_s = native_p42.to_str().unwrap();
        assert_eq!(
            parse_desync_ctl_line(&format!("desync_stats 7 {native_p7_s}")),
            Some((7, native_p7_s.to_string(), false))
        );
        assert_eq!(
            parse_desync_ctl_line(&format!("desync_clear 42 {native_p42_s}")),
            Some((42, native_p42_s.to_string(), true))
        );
        #[cfg(unix)]
        {
            assert_eq!(
                parse_desync_ctl_line("desync_stats 7 /tmp/req-7.json"),
                Some((7, "/tmp/req-7.json".to_string(), false))
            );
            assert_eq!(
                parse_desync_ctl_line("desync_clear 42 /tmp/req-42.json"),
                Some((42, "/tmp/req-42.json".to_string(), true))
            );
        }
        assert_eq!(parse_desync_ctl_line("desync_stats nope /tmp/a.json"), None);
        assert_eq!(
            parse_desync_ctl_line("desync_stats 1 /tmp/a.json extra"),
            None
        );
        assert_eq!(parse_desync_ctl_line("unknown 1 /tmp/a.json"), None);
        assert_eq!(
            parse_desync_ctl_line("desync_stats 1 relative/a.json"),
            None
        );
        assert_eq!(
            parse_desync_ctl_line("desync_stats 1 /tmp/../etc/a.json"),
            None
        );
        assert_eq!(parse_desync_ctl_line("desync_stats 1 /"), None);
        assert_eq!(parse_desync_ctl_line("desync_stats 1 /tmp/dir/"), None);
        assert_eq!(parse_desync_ctl_line("desync_stats 1 /tmp/."), None);
        assert_eq!(parse_desync_ctl_line("desync_stats 1 /tmp/./a.json"), None);

        #[cfg(feature = "desync")]
        {
            let args = FircArgs {
                dev: "tunvless9".to_string(),
                ..FircArgs::default()
            };
            let mut idx = NodeIndexTable::default();
            let (nodes, accepted) = build_nodes_from_lines(
                &["desync://auto?foreign_interface=nwg3,nwg2#DPI".to_string()],
                &args,
                &mut idx,
                true,
            );
            assert_eq!(accepted, 1);
            assert_eq!(nodes.len(), 1);
            let pool = FircPoolOutbound::new(SpreadMode::Connection);
            let _ = pool.set_candidates_and_active(nodes, vec![0]);

            let dir = std::env::temp_dir().join(format!("awgm-firc-desync-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            let out_path = dir.join("req-1.json");
            let _ = std::fs::remove_file(&out_path);

            assert!(handle_desync_stats_cmd(
                &pool,
                out_path.to_str().unwrap(),
                false
            ));
            let raw = std::fs::read_to_string(&out_path).unwrap();
            let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(v["partition"], "firc-tunvless9");
            assert_eq!(v["hybrid"]["foreign_interface"], "nwg3,nwg2");
            assert_eq!(v["hybrid"]["foreign_devs"].as_array().unwrap().len(), 2);

            assert!(handle_desync_stats_cmd(
                &pool,
                out_path.to_str().unwrap(),
                true
            ));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn read_block_truncates_oversized_and_drains_to_blank_line() {
        let input = b"line1\nline2-overflow\nline3-also-drained\n\nnext-cmd\n";
        let mut cursor = std::io::Cursor::new(&input[..]);
        let res = read_block(&mut cursor, 10, usize::MAX);
        assert_eq!(res, ReadBlock::Ok(vec!["line1".to_string()]));
        let mut next = String::new();
        cursor.read_line(&mut next).unwrap();
        assert_eq!(next, "next-cmd\n");
    }

    #[test]
    fn tcp_flow_registry_closes_by_resolved_real_ip_and_counts_once() {
        let reg = TcpFlowRegistry::new();
        let (h1, _g1) = reg.register(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)));
        h1.set_real_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        let (h2, _g2) = reg.register(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 6)));
        h2.set_real_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));

        // Closing by real-IP CIDR must cancel h1 even though orig_ip is a FakeIP.
        let nets = parse_ipv4_cidrs(&["93.184.216.0/24".to_string()]);
        assert_eq!(reg.close_matching(&nets), 1);
        assert!(h1.cancelled.load(Ordering::Acquire));
        assert!(!h2.cancelled.load(Ordering::Acquire));

        // Matching both orig_ip and real_ip counts the flow only once.
        let both = parse_ipv4_cidrs(&["198.18.0.0/24".to_string(), "1.1.1.0/24".to_string()]);
        assert_eq!(reg.close_matching(&both), 2);
        assert!(h2.cancelled.load(Ordering::Acquire));
    }

    #[test]
    fn standalone_build_nodes_preserves_zero_based_row_indices_across_skipped_links() {
        let args = FircArgs::default();
        let mut idx = NodeIndexTable::default();
        let lines = vec![
            "# comment ignored".to_string(),
            "not-a-valid-link".to_string(),
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&allowInsecure=1#SkippedInsecure".to_string(),
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#GoodRow2".to_string(),
        ];
        let (nodes, accepted) = build_nodes_from_lines(&lines, &args, &mut idx, false);
        assert_eq!(accepted, 1);
        assert_eq!(nodes.len(), 1);
        assert_eq!(
            nodes[0].index, 2,
            "standalone node index must stay aligned with 0-based --probe row index"
        );
    }

    struct UdpCapMock {
        tag: String,
        udp: bool,
    }

    impl Outbound for UdpCapMock {
        fn tag(&self) -> &str {
            &self.tag
        }
        fn kind(&self) -> &'static str {
            "Mock"
        }
        fn supports_udp(&self) -> bool {
            self.udp
        }
        fn dial_tcp<'a>(&'a self, _t: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
            Box::pin(async { anyhow::bail!("mock") })
        }
        fn dial_udp<'a>(
            &'a self,
            _t: &'a TargetAddr,
        ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
            Box::pin(async { anyhow::bail!("mock") })
        }
    }

    #[test]
    fn udp_pick_only_selects_udp_capable_active_nodes() {
        let pool = FircPoolOutbound::new(SpreadMode::Connection);
        let cands: Vec<PoolNode> = (0..2)
            .map(|i| PoolNode {
                index: i,
                key: format!("k{i}"),
                name: format!("n{i}"),
                kind: "Mock",
                server: format!("1.1.1.{i}:443"),
                outbound: Arc::new(UdpCapMock {
                    tag: format!("m{i}"),
                    udp: i == 1,
                }) as OutboundRef,
                v6: false,
            })
            .collect();
        pool.set_candidates_and_active(cands, vec![0, 1]);
        let dst = TargetAddr::from_host_port("example.com", 443);
        for _ in 0..16 {
            let ob = pool.pick_node_filtered(&dst, None, true).unwrap();
            assert_eq!(ob.tag(), "m1");
        }
        let mut seen = HashSet::new();
        for _ in 0..8 {
            seen.insert(pool.pick_node(&dst, None).unwrap().tag().to_string());
        }
        assert_eq!(
            seen.len(),
            2,
            "TCP picks still spread across all active nodes"
        );
    }

    #[cfg(unix)]
    #[test]
    fn desync_stats_dest_rejects_symlinked_ancestor_directory() {
        use std::os::unix::fs::MetadataExt;
        let raw_base = std::env::temp_dir().join(format!(
            "awgm-firc-anc-{}-{}",
            std::process::id(),
            DESYNC_STATS_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&raw_base).unwrap();
        // Canonicalize so platform-level system symlinks (macOS `/var`) don't affect the test.
        let base = std::fs::canonicalize(&raw_base).unwrap();
        let real = base.join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(validate_desync_stats_dest(
            &real.join("sub").join("out.json")
        ));
        let link_owned_by_root = std::fs::symlink_metadata(&link).unwrap().uid() == 0;
        if !link_owned_by_root {
            assert!(!validate_desync_stats_dest(
                &link.join("sub").join("out.json")
            ));
        }
        // Immediate parent as a symlink is always rejected, even when root-owned.
        assert!(!validate_desync_stats_dest(&link.join("out.json")));

        let _ = std::fs::remove_dir_all(&base);
    }
}
