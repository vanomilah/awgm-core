use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;

use awgm_desync::{ProfileCatalog, ProfileProtocol, preset_by_name};
#[cfg(unix)]
use awgm_desync::{
    TcpDesyncConfig, build_fake_tls_client_hello, connect_tcp_with_observer,
    execute_tcp_plan_tokio, plan_tcp_desync, probe_raw_tcp_capability,
};
use awgm_outbound::desync::{parse_go_duration_strict, resolve_desync_options};
#[cfg(unix)]
use awgm_outbound::direct::resolve_target_with_opts;
use awgm_outbound::direct::{DialOptions, DirectOutbound};
#[cfg(unix)]
use awgm_proto::TargetAddr;
use awgm_proto::config::{DnsConfig, DnsServerConfig, OutboundConfig};
use awgm_proto::link::parse_proxy_link;
use awgm_proto::{DomainResolver, OutboundLookup, OutboundRef};
use awgm_router::DnsServer;

const MAX_DESYNC_INPUT_BYTES: usize = 256 * 1024;
#[cfg(unix)]
const MAX_PROBE_READ_BYTES: usize = 64 * 1024;

const KNOWN_DESYNC_KEYS: &[&str] = &[
    "type",
    "tag",
    "bind_interface",
    "routing_mark",
    "connect_timeout",
    "strategy",
    "preset",
    "mode",
    "split_pos",
    "fake_sni",
    "fake_sni_pool",
    "fake_host",
    "repeats",
    "ttl",
    "fooling",
    "autottl",
    "tlsrec_first",
    "udp_mode",
    "udp_ttl",
    "udp_repeats",
    "auto_tune",
    "adaptive",
    "tlsrec_pos",
    "segment_order",
    "fake_placement",
    "fake_delay",
    "fake_tls_random",
    "fake_tls_size",
    "fake_tls_template",
    "http_mod",
    "hostfake_mode",
    "quic_desync",
    "quic_repeats",
    "quic_split_pos",
    "quic_order",
    "foreign_interface",
    "desync_fallback",
    "fallback_outbound",
    "fallback",
    "chain",
    "geoip_file",
    "geoip_tag",
    "dpi_sni",
];

const KNOWN_ADAPTIVE_KEYS: &[&str] = &[
    "max_attempts",
    "max_concurrent",
    "max_entries",
    "ttl",
    "timeout",
    "max_buffer",
    "network_id",
    "cache_file",
    "fallback_while_learning",
    "fallback_target",
];

#[derive(Debug, Serialize)]
struct ProfileFamilyDto {
    number: u32,
    first: u32,
    last: u32,
    count: u32,
    name: &'static str,
}

#[derive(Debug, Serialize)]
struct ProfileEntryDto {
    number: u32,
    family: u32,
    preset: String,
    needs_timestamps: bool,
    requires_raw: bool,
    stage_count: u32,
    name: String,
    chain_label: String,
    processing: &'static str,
}

#[derive(Debug, Serialize)]
struct ProfilesCatalogDto {
    source: &'static str,
    commit: &'static str,
    profile_count: usize,
    family_count: usize,
    families: Vec<ProfileFamilyDto>,
    profiles: Vec<ProfileEntryDto>,
}

#[derive(Debug, Serialize)]
pub(crate) struct DesyncProbeResult {
    pub success: bool,
    pub protocol: String,
    pub target: String,
    pub latency_ms: f64,
    pub duration_ms: f64,
    pub bytes: i64,
    #[serde(skip_serializing_if = "is_zero_f64")]
    pub throughput_bps: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<u16>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

fn is_zero_f64(v: &f64) -> bool {
    *v <= 0.0
}

/// Entrypoint for `awgm-core desync <profiles|check|probe>` (and `tunvless desync ...` symlink).
/// Prints `Error: <reason>` to stderr and returns exit code `1` on invalid CLI/options input.
pub fn cmd_desync_sync(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    let res = match sub {
        "profiles" => cmd_desync_profiles(),
        "check" => cmd_desync_check(),
        "probe" => cmd_desync_probe_sync(rest),
        "" | "-h" | "--help" | "help" => {
            println!(
                "USAGE:\n  awgm-core desync profiles\n  awgm-core desync check < options.json\n  awgm-core desync probe --options <file> --target <host[:port]> --protocol <tls|http> [--timeout <dur>] [--dns-server <url>] [--ch-size <512..4000>] [--interface <dev>]"
            );
            Ok(())
        }
        other => Err(anyhow!("unknown desync subcommand '{other}'")),
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Error: {e:#}");
            1
        }
    }
}

pub(crate) fn build_profiles_catalog_json() -> serde_json::Value {
    let tcp_cat = ProfileCatalog::default_tcp();
    let quic_cat = ProfileCatalog::default_quic();

    let golden_zapret: Vec<awgm_desync::DesyncProfile> = (1u32..=45u32)
        .filter_map(|n| preset_by_name(&format!("zapret-{n}")).ok())
        .collect();
    let golden_ids: std::collections::HashSet<&str> =
        golden_zapret.iter().map(|p| p.id.as_str()).collect();

    let mut socket_safe = Vec::new();
    let mut silver_zapret = Vec::new();
    let mut classic = Vec::new();
    for p in tcp_cat.profiles() {
        if !p.requires_raw() {
            socket_safe.push(p);
        } else if p.id.starts_with("zapret-") {
            if !golden_ids.contains(p.id.as_str()) {
                silver_zapret.push(p);
            }
        } else {
            classic.push(p);
        }
    }

    let mut families = Vec::new();
    let mut profiles = Vec::new();
    let mut next_num: u32 = 1;

    let mut push_group =
        |family_num: u32, family_name: &'static str, list: &[&awgm_desync::DesyncProfile]| {
            if list.is_empty() {
                return;
            }
            let first = next_num;
            for p in list {
                let needs_ts = p.tcp.as_ref().is_some_and(|t| {
                    t.fooling.bad_timestamp
                        || t.fooling.ts_first
                        || matches!(t.fooling.ts_offset, Some(v) if v != 0)
                });
                let processing = match p.protocol {
                    ProfileProtocol::Tcp => "tls",
                    ProfileProtocol::Quic => "quic",
                };
                profiles.push(ProfileEntryDto {
                    number: next_num,
                    family: family_num,
                    preset: p.id.clone(),
                    needs_timestamps: needs_ts,
                    requires_raw: p.requires_raw(),
                    stage_count: 1,
                    name: p.description.clone(),
                    chain_label: p.description.clone(),
                    processing,
                });
                next_num += 1;
            }
            let last = next_num - 1;
            families.push(ProfileFamilyDto {
                number: family_num,
                first,
                last,
                count: last - first + 1,
                name: family_name,
            });
        };

    push_group(1, "Socket-Safe TCP (awgm-core native)", &socket_safe);
    let golden_refs: Vec<&awgm_desync::DesyncProfile> = golden_zapret.iter().collect();
    push_group(2, "Zapret2 Golden TCP (1..45)", &golden_refs);
    push_group(3, "Zapret2 Silver Champions", &silver_zapret);
    push_group(4, "Classic & GT TCP", &classic);
    let quic_refs: Vec<&awgm_desync::DesyncProfile> = quic_cat.profiles().iter().collect();
    push_group(5, "Golden QUIC", &quic_refs);

    let dto = ProfilesCatalogDto {
        source: "awgm-desync",
        commit: env!("CARGO_PKG_VERSION"),
        profile_count: profiles.len(),
        family_count: families.len(),
        families,
        profiles,
    };
    serde_json::to_value(dto).expect("ProfilesCatalogDto serialization is infallible")
}

fn cmd_desync_profiles() -> Result<()> {
    let val = build_profiles_catalog_json();
    println!("{}", serde_json::to_string(&val)?);
    Ok(())
}

/// Parses JSON options object, `desync://...` URI, or `key=value` strategy string
/// (matching both `singbox_router_desync.go` and `firc_desync.go`).
pub(crate) fn parse_desync_input(raw: &str) -> Result<OutboundConfig> {
    if raw.len() > MAX_DESYNC_INPUT_BYTES {
        bail!("desync options exceed maximum size ({MAX_DESYNC_INPUT_BYTES} bytes)");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("desync options are empty");
    }

    if trimmed.starts_with('{') {
        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(trimmed).context("invalid desync JSON options")?;
        for k in map.keys() {
            if !KNOWN_DESYNC_KEYS.contains(&k.as_str()) {
                bail!("unknown desync option field '{k}'");
            }
        }
        if let Some(t_val) = map.get("type") {
            match t_val.as_str() {
                Some("desync") => {}
                Some(other) => bail!("outbound type must be 'desync', got '{other}'"),
                None => bail!("outbound type must be string 'desync'"),
            }
        }
        if let Some(ad_val) = map.get("adaptive")
            && !ad_val.is_null()
        {
            let Some(ad_map) = ad_val.as_object() else {
                bail!("adaptive must be a JSON object");
            };
            for k in ad_map.keys() {
                if !KNOWN_ADAPTIVE_KEYS.contains(&k.as_str()) {
                    bail!("unknown desync adaptive field '{k}'");
                }
            }
        }
        map.insert(
            "type".to_string(),
            serde_json::Value::String("desync".to_string()),
        );
        map.entry("tag".to_string())
            .or_insert_with(|| serde_json::Value::String("desync-check".to_string()));
        let ob: OutboundConfig = serde_json::from_value(serde_json::Value::Object(map))
            .context("invalid desync options schema")?;
        return Ok(ob);
    }

    if trimmed
        .as_bytes()
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"desync://"))
    {
        let parsed = parse_proxy_link(trimmed, None)?;
        let first = parsed
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("empty desync URI"))?;
        return Ok(first.outbound);
    }

    Ok(OutboundConfig {
        outbound_type: "desync".to_string(),
        tag: "desync-check".to_string(),
        preset: Some("custom".to_string()),
        strategy: Some(trimmed.to_string()),
        ..Default::default()
    })
}

fn cmd_desync_check() -> Result<()> {
    let mut buf = Vec::new();
    std::io::stdin()
        .take((MAX_DESYNC_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .context("read stdin")?;
    if buf.len() > MAX_DESYNC_INPUT_BYTES {
        bail!("desync check input exceeds {MAX_DESYNC_INPUT_BYTES} bytes");
    }
    let raw = String::from_utf8(buf).context("desync check input must be valid UTF-8")?;
    let ob = parse_desync_input(&raw)?;
    let resolved = resolve_desync_options(&ob)?;
    println!("{}", serde_json::to_string(&resolved.normalized_json())?);
    Ok(())
}

#[derive(Debug)]
struct ProbeArgs {
    options_path: String,
    target: String,
    protocol: String,
    timeout: Duration,
    dns_server: Option<String>,
    #[cfg_attr(not(unix), allow(dead_code))]
    ch_size: Option<usize>,
    interface: Option<String>,
}

fn parse_probe_args(args: &[String]) -> Result<ProbeArgs> {
    let mut options_path: Option<String> = None;
    let mut target: Option<String> = None;
    let mut protocol: Option<String> = None;
    let mut timeout = Duration::from_secs(10);
    let mut dns_server: Option<String> = None;
    let mut ch_size: Option<usize> = None;
    let mut interface: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let raw = args[i].as_str();
        let (flag, inline_val) = match raw.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (raw, None),
        };
        let take_val = |idx: &mut usize, name: &str| -> Result<String> {
            if let Some(v) = inline_val {
                *idx += 1;
                return Ok(v.to_string());
            }
            let Some(v) = args.get(*idx + 1) else {
                bail!("flag '{name}' requires a value");
            };
            *idx += 2;
            Ok(v.clone())
        };
        match flag {
            "--options" => options_path = Some(take_val(&mut i, "--options")?),
            "--target" => target = Some(take_val(&mut i, "--target")?),
            "--protocol" => protocol = Some(take_val(&mut i, "--protocol")?),
            "--timeout" => {
                let s = take_val(&mut i, "--timeout")?;
                let d = parse_go_duration_strict(&s, "--timeout")?;
                timeout = d.clamp(Duration::from_millis(100), Duration::from_secs(30));
            }
            "--dns-server" => dns_server = Some(take_val(&mut i, "--dns-server")?),
            "--ch-size" => {
                let s = take_val(&mut i, "--ch-size")?;
                let v: usize = s
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("invalid --ch-size '{s}'"))?;
                if v != 0 && !(512..=4000).contains(&v) {
                    bail!("--ch-size must be 0 or 512..=4000 (got {v})");
                }
                ch_size = (v > 0).then_some(v);
            }
            "--interface" => {
                let s = take_val(&mut i, "--interface")?;
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    if trimmed.len() > 15
                        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'/')
                    {
                        bail!("invalid --interface '{trimmed}'");
                    }
                    interface = Some(trimmed.to_string());
                }
            }
            other => bail!("unknown flag '{other}' for desync probe"),
        }
    }

    let options_path = options_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("--options is required"))?;
    let target = target
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("--target is required"))?;
    if target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("invalid --target '{target}'");
    }
    let protocol = protocol
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("--protocol is required"))?;
    if protocol != "tls" && protocol != "http" {
        bail!("--protocol must be 'tls' or 'http', got '{protocol}'");
    }

    Ok(ProbeArgs {
        options_path,
        target,
        protocol,
        timeout,
        dns_server: dns_server
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        ch_size,
        interface,
    })
}

fn split_target_host_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            bail!("malformed bracketed IPv6 target '{raw}'");
        };
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| anyhow!("invalid IPv6 literal in target '{raw}'"))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            let v: u16 = p
                .parse()
                .map_err(|_| anyhow!("invalid port in target '{raw}'"))?;
            if v == 0 {
                bail!("port cannot be 0 in target '{raw}'");
            }
            v
        } else if after.is_empty() {
            default_port
        } else {
            bail!("malformed target '{raw}'");
        };
        return Ok((ip.to_string(), port));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok((ip.to_string(), default_port));
    }
    if let Some((h, p)) = s.rsplit_once(':')
        && !h.contains(':')
    {
        if h.is_empty() {
            bail!("empty host in target '{raw}'");
        }
        let port: u16 = p
            .parse()
            .map_err(|_| anyhow!("invalid port in target '{raw}'"))?;
        if port == 0 {
            bail!("port cannot be 0 in target '{raw}'");
        }
        return Ok((h.to_string(), port));
    }
    if s.contains(':') {
        bail!("malformed host/IPv6 target '{raw}' (bracket IPv6 addresses as [addr]:port)");
    }
    Ok((s.to_string(), default_port))
}

fn format_target_label(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

struct ProbeDirectLookup {
    direct: OutboundRef,
}

impl OutboundLookup for ProbeDirectLookup {
    fn get_outbound(&self, tag: &str) -> Option<OutboundRef> {
        (tag == "probe-direct").then(|| Arc::clone(&self.direct))
    }
}

struct ProbeDnsHandle {
    server: Arc<DnsServer>,
    // Keep the owning Arc alive because `DnsServer` stores `Weak<dyn OutboundLookup>`.
    _lookup: Option<Arc<dyn OutboundLookup>>,
}

fn build_probe_dns_server(
    url: &str,
    bind_iface: Option<&str>,
    routing_mark: Option<u32>,
    timeout: Duration,
) -> Result<Option<ProbeDnsHandle>> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("invalid --dns-server '{trimmed}': contains control or whitespace characters");
    }
    let mut srv_cfg = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let scheme_lower = scheme.to_ascii_lowercase();
        match scheme_lower.as_str() {
            "https" => {
                let (hostport, path) = match rest.find('/') {
                    Some(idx) => (&rest[..idx], rest[idx..].to_string()),
                    None => (rest, "/dns-query".to_string()),
                };
                if hostport.is_empty() {
                    bail!("invalid --dns-server '{trimmed}': missing host");
                }
                let (host, port) = split_target_host_port(hostport, 443)?;
                DnsServerConfig {
                    tag: "probe".to_string(),
                    server_type: Some("https".to_string()),
                    server: Some(host),
                    server_port: Some(port),
                    path: Some(path),
                    ..Default::default()
                }
            }
            "tls" => {
                if rest.is_empty() || rest.contains('/') {
                    bail!("invalid --dns-server '{trimmed}': invalid tls:// endpoint");
                }
                let (host, port) = split_target_host_port(rest, 853)?;
                DnsServerConfig {
                    tag: "probe".to_string(),
                    server_type: Some("tls".to_string()),
                    server: Some(host),
                    server_port: Some(port),
                    ..Default::default()
                }
            }
            "udp" => {
                if rest.is_empty() || rest.contains('/') {
                    bail!("invalid --dns-server '{trimmed}': invalid udp:// endpoint");
                }
                let (host, port) = split_target_host_port(rest, 53)?;
                DnsServerConfig {
                    tag: "probe".to_string(),
                    server_type: Some("udp".to_string()),
                    server: Some(host),
                    server_port: Some(port),
                    ..Default::default()
                }
            }
            other => bail!(
                "unsupported --dns-server scheme '{other}' (expected https://, tls://, or udp://)"
            ),
        }
    } else {
        if trimmed.contains('/') {
            bail!("invalid --dns-server '{trimmed}'");
        }
        let (host, port) = split_target_host_port(trimmed, 53)?;
        DnsServerConfig {
            tag: "probe".to_string(),
            server_type: Some("udp".to_string()),
            server: Some(host),
            server_port: Some(port),
            ..Default::default()
        }
    };

    let lookup: Option<Arc<dyn OutboundLookup>> = if bind_iface.is_some() || routing_mark.is_some()
    {
        srv_cfg.detour = Some("probe-direct".to_string());
        let direct: OutboundRef = Arc::new(DirectOutbound::new(
            "probe-direct".to_string(),
            DialOptions {
                routing_mark,
                bind_interface: bind_iface.map(str::to_string),
                connect_timeout: timeout,
                ..Default::default()
            },
        ));
        Some(Arc::new(ProbeDirectLookup { direct }) as Arc<dyn OutboundLookup>)
    } else {
        None
    };

    let dns_cfg = DnsConfig {
        servers: vec![srv_cfg],
        final_server: Some("probe".to_string()),
        ..Default::default()
    };
    let srv = DnsServer::from_config_with_deps(
        &dns_cfg,
        None,
        routing_mark,
        Arc::new(std::sync::RwLock::new(HashMap::new())),
        lookup.as_ref().map(Arc::downgrade),
    )?;
    Ok(Some(ProbeDnsHandle {
        server: Arc::new(srv),
        _lookup: lookup,
    }))
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn normalize_probe_host(raw: &str) -> &str {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.')
}

#[cfg(unix)]
async fn resolve_probe_addr(
    host: &str,
    port: u16,
    dns_server: Option<&ProbeDnsHandle>,
    bind_iface: Option<&str>,
    routing_mark: Option<u32>,
    timeout: Duration,
) -> Result<SocketAddr> {
    let opts = DialOptions {
        routing_mark,
        bind_interface: bind_iface.map(str::to_string),
        connect_timeout: timeout,
        ..Default::default()
    };
    resolve_probe_addr_with(host, port, dns_server, timeout, move |h, p, rem| {
        let mut fb_opts = opts.clone();
        // Leave small headroom below the outer `timeout(rem, ...)` so an inner AAAA grace
        // timeout inside `resolve_via_resolv_conf_udp` unwinds and returns already-received
        // IPv4 A records before the outer deadline aborts the future.
        fb_opts.connect_timeout = rem
            .saturating_sub(Duration::from_millis(15))
            .max(Duration::from_millis(1));
        async move {
            let addrs =
                resolve_target_with_opts(&TargetAddr::Domain(h.clone(), p), &fb_opts).await?;
            addrs
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("no DNS records for {h}"))
        }
    })
    .await
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
async fn resolve_probe_addr_with<F, Fut>(
    host: &str,
    port: u16,
    dns_server: Option<&ProbeDnsHandle>,
    timeout: Duration,
    fallback_resolve: F,
) -> Result<SocketAddr>
where
    F: FnOnce(String, u16, Duration) -> Fut,
    Fut: std::future::Future<Output = Result<SocketAddr>>,
{
    let host_clean = normalize_probe_host(host);
    if host_clean.is_empty() {
        bail!("empty probe host");
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    if host_clean.eq_ignore_ascii_case("localhost") {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    let deadline = Instant::now() + timeout;
    let doh_err = if let Some(handle) = dns_server {
        // Reserve at least half of `timeout` for local DNS fallback (even on short `--timeout`
        // down to 100ms), while capping the explicit --dns-server wait at 3s for large timeouts
        // so an ISP-blocked/blackholed DoH IP (e.g. 1.1.1.1) never starves system DNS fallback.
        let doh_budget = (timeout / 2).min(Duration::from_secs(3));
        match tokio::time::timeout(
            doh_budget,
            handle
                .server
                .resolve_host(host_clean, Some("probe"), Some("prefer_ipv4")),
        )
        .await
        {
            Ok(Ok(ips)) => {
                if let Some(ip) = ips.into_iter().next() {
                    return Ok(SocketAddr::new(ip, port));
                }
                Some(anyhow!(
                    "configured --dns-server returned no records for {host_clean}"
                ))
            }
            Ok(Err(e)) => Some(e),
            Err(_) => Some(anyhow!(
                "configured --dns-server timed out resolving {host_clean}"
            )),
        }
    } else {
        None
    };

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(doh_err.unwrap_or_else(|| anyhow!("DNS resolve timeout for {host_clean}")));
    }
    let fb_res = match tokio::time::timeout(
        rem,
        fallback_resolve(host_clean.to_string(), port, rem),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => Err(anyhow!("system DNS fallback timed out for {host_clean}")),
    };
    match (doh_err, fb_res) {
        (_, Ok(sa)) => Ok(sa),
        (Some(de), Err(fe)) => Err(anyhow!("{de:#}; system DNS fallback failed: {fe:#}")),
        (None, Err(fe)) => Err(fe),
    }
}

/// Parses TLS ServerHello record (`0x16 0x03 ...`, handshake type `0x02`) and returns
/// negotiated protocol version (`0x0304` = 772 for TLS 1.3 via `supported_versions`, or legacy).
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) fn parse_tls_server_hello_version(buf: &[u8]) -> Result<u16> {
    if buf.len() < 5 {
        bail!("truncated TLS response ({} bytes)", buf.len());
    }
    if buf.starts_with(b"HTTP/") {
        bail!("ISP HTTP redirect/block page received on TLS port");
    }
    if buf[0] == 0x15 {
        let desc = buf.get(6).copied().unwrap_or(0);
        bail!("TLS alert received (description={desc})");
    }
    if buf[0] != 0x16 || buf[1] != 0x03 {
        bail!(
            "unexpected non-TLS response header {:02x} {:02x}",
            buf[0],
            buf[1]
        );
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let total_rec = 5usize.saturating_add(rec_len);
    if buf.len() < total_rec {
        bail!(
            "truncated TLS ServerHello record ({} of {total_rec} bytes)",
            buf.len()
        );
    }
    let payload = &buf[5..total_rec];
    // Handshake header (4) + legacy_version (2) + random (32) + sid_len (1) + cipher (2) + comp (1) = 42
    if payload.len() < 42 || payload[0] != 0x02 {
        bail!("TLS handshake record is not a valid ServerHello");
    }
    let hs_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    let sh_end = 4usize.saturating_add(hs_len);
    if sh_end < 42 || sh_end > payload.len() {
        bail!(
            "truncated or malformed TLS ServerHello handshake length (need {sh_end}, record has {} bytes)",
            payload.len()
        );
    }
    let sh = &payload[..sh_end];
    let legacy_ver = u16::from_be_bytes([sh[4], sh[5]]);
    let sid_len = sh[38] as usize;
    let after_sid = 39usize.saturating_add(sid_len);
    // cipher_suite (2) + compression (1)
    let ext_pos = after_sid.saturating_add(3);
    if sh.len() < ext_pos {
        bail!("truncated TLS ServerHello session_id/cipher_suite");
    }
    if sh.len() >= ext_pos + 2 {
        let exts_len = u16::from_be_bytes([sh[ext_pos], sh[ext_pos + 1]]) as usize;
        let mut p = ext_pos + 2;
        let end = p.saturating_add(exts_len).min(sh.len());
        while p + 4 <= end {
            let etype = u16::from_be_bytes([sh[p], sh[p + 1]]);
            let elen = u16::from_be_bytes([sh[p + 2], sh[p + 3]]) as usize;
            p += 4;
            if p + elen > end {
                break;
            }
            // supported_versions (0x002b) in ServerHello carries a 2-byte selected version
            if etype == 0x002b && elen == 2 {
                return Ok(u16::from_be_bytes([sh[p], sh[p + 1]]));
            }
            p += elen;
        }
    }
    Ok(legacy_ver)
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) fn parse_http_status_code(buf: &[u8]) -> Result<u16> {
    let line_end = buf
        .windows(2)
        .position(|w| w == b"\r\n")
        .or_else(|| buf.iter().position(|&b| b == b'\n'))
        .unwrap_or(buf.len().min(128));
    let line = std::str::from_utf8(&buf[..line_end])
        .map_err(|_| anyhow!("non-UTF8 HTTP response status line"))?;
    let mut parts = line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        bail!("unexpected HTTP response line '{line}'");
    }
    let code_str = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP status code in '{line}'"))?;
    let code: u16 = code_str
        .parse()
        .map_err(|_| anyhow!("invalid HTTP status code '{code_str}'"))?;
    Ok(code)
}

#[cfg(unix)]
fn build_probe_client_hello(sni: &str, ch_size: Option<usize>) -> Result<Vec<u8>> {
    let base =
        build_fake_tls_client_hello(sni, 0).map_err(|e| anyhow!("build TLS ClientHello: {e}"))?;
    if let Some(target_sz) = ch_size
        && target_sz > base.len()
    {
        // Padding extension (0x0015) adds a 4-byte type+length header before `pad_size` zero bytes.
        let pad_bytes = (target_sz - base.len()).saturating_sub(4);
        if pad_bytes > 0 {
            return build_fake_tls_client_hello(sni, pad_bytes)
                .map_err(|e| anyhow!("build padded TLS ClientHello: {e}"));
        }
    }
    Ok(base)
}

fn read_bounded_options_file(path: &str) -> Result<String> {
    let f = std::fs::File::open(path).with_context(|| format!("open --options '{path}'"))?;
    let mut buf = Vec::new();
    f.take((MAX_DESYNC_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("read --options '{path}'"))?;
    if buf.len() > MAX_DESYNC_INPUT_BYTES {
        bail!("--options file exceeds maximum size ({MAX_DESYNC_INPUT_BYTES} bytes)");
    }
    String::from_utf8(buf).with_context(|| format!("--options '{path}' must be valid UTF-8"))
}

fn cmd_desync_probe_sync(args: &[String]) -> Result<()> {
    let parsed = parse_probe_args(args)?;
    let raw_opts = read_bounded_options_file(&parsed.options_path)?;
    let mut ob = parse_desync_input(&raw_opts)?;
    if parsed.interface.is_some() {
        ob.bind_interface = parsed.interface.clone();
    }
    let routing_mark = ob.routing_mark;
    let resolved = resolve_desync_options(&ob)?;
    let eff_iface = parsed
        .interface
        .as_deref()
        .or(resolved.bind_interface.as_deref());
    let dns_srv = match parsed.dns_server.as_deref() {
        Some(url) => build_probe_dns_server(url, eff_iface, routing_mark, parsed.timeout)?,
        None => None,
    };
    let default_port = if parsed.protocol == "tls" { 443 } else { 80 };
    let (host, port) = split_target_host_port(&parsed.target, default_port)?;
    let target_label = format_target_label(&host, port);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(execute_desync_probe(
        &parsed,
        &resolved,
        dns_srv.as_ref(),
        routing_mark,
        &host,
        port,
        &target_label,
    ));
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

async fn execute_desync_probe(
    parsed: &ProbeArgs,
    resolved: &awgm_outbound::desync::ResolvedDesyncOptions,
    dns_srv: Option<&ProbeDnsHandle>,
    routing_mark: Option<u32>,
    host: &str,
    port: u16,
    target_label: &str,
) -> DesyncProbeResult {
    #[cfg(unix)]
    let raw_capable = probe_raw_tcp_capability();
    #[cfg(not(unix))]
    let raw_capable = false;
    execute_desync_probe_with_raw_cap(
        parsed,
        resolved,
        dns_srv,
        routing_mark,
        host,
        port,
        target_label,
        raw_capable,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_desync_probe_with_raw_cap(
    parsed: &ProbeArgs,
    resolved: &awgm_outbound::desync::ResolvedDesyncOptions,
    dns_srv: Option<&ProbeDnsHandle>,
    routing_mark: Option<u32>,
    host: &str,
    port: u16,
    target_label: &str,
    raw_capable: bool,
) -> DesyncProbeResult {
    let fail = |msg: String, started: Instant| DesyncProbeResult {
        success: false,
        protocol: parsed.protocol.clone(),
        target: target_label.to_string(),
        latency_ms: 0.0,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        bytes: 0,
        throughput_bps: 0.0,
        status: None,
        tls_version: None,
        error: msg,
    };

    let started = Instant::now();
    if !resolved.adaptive && resolved.tcp_requires_raw && !raw_capable {
        return fail(
            format!(
                "TCP desync mode '{:?}' requires raw packet injection (CAP_NET_RAW / TCP_REPAIR unavailable; socket-safe modes: split, multi_split, tlsrec, tlsrec_split, oob, none)",
                resolved.tcp_config.mode
            ),
            started,
        );
    }

    #[cfg(not(unix))]
    {
        let _ = (dns_srv, routing_mark, host, port);
        return fail("desync probe requires Unix/Linux".to_string(), started);
    }

    #[cfg(unix)]
    {
        let deadline = started + parsed.timeout;
        let rem = || deadline.saturating_duration_since(Instant::now());

        let iface = parsed
            .interface
            .as_deref()
            .or(resolved.bind_interface.as_deref());
        let dst = match resolve_probe_addr(
            host,
            port,
            dns_srv,
            iface,
            routing_mark,
            rem().max(Duration::from_millis(50)),
        )
        .await
        {
            Ok(sa) => sa,
            Err(e) => return fail(format!("dns resolve failed: {e:#}"), started),
        };

        let left = rem();
        if left.is_zero() {
            return fail("probe timeout during DNS resolution".to_string(), started);
        }

        let wire_host = normalize_probe_host(host);
        let payload = if parsed.protocol == "tls" {
            let sni = if wire_host.is_empty() || wire_host.parse::<IpAddr>().is_ok() {
                "example.com"
            } else {
                wire_host
            };
            match build_probe_client_hello(sni, parsed.ch_size) {
                Ok(p) => p,
                Err(e) => return fail(format!("{e:#}"), started),
            }
        } else {
            let host_hdr = if port == 80 {
                if wire_host.contains(':') {
                    format!("[{wire_host}]")
                } else {
                    wire_host.to_string()
                }
            } else {
                format_target_label(wire_host, port)
            };
            format!(
                "GET / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: awgm-core\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        };

        if !resolved.adaptive {
            return probe_single_tcp_strategy(
                parsed,
                &resolved.tcp_config,
                dst,
                iface,
                routing_mark,
                &payload,
                target_label,
                raw_capable,
                rem(),
                started,
            )
            .await
            .0;
        }

        // Adaptive (`preset: "auto"`) probe: walk prioritized strategies within the total probe
        // budget so DPI blackholes on early candidates (e.g. plain `split`) rotate to working
        // Zapret2 / OOB / TLS-record strategies instead of burning the entire deadline on one try.
        let candidates = adaptive_probe_candidates(raw_capable);
        let mut last_err = String::new();
        let mut tried = 0usize;
        let total = candidates.len();
        for (idx, cfg) in candidates.iter().enumerate() {
            let left = rem();
            if left.is_zero() {
                break;
            }
            let budget = if idx + 1 == total {
                left
            } else {
                (left / 3)
                    .clamp(Duration::from_millis(600), Duration::from_millis(1800))
                    .min(left)
            };
            tried += 1;
            let (res, connect_failed) = probe_single_tcp_strategy(
                parsed,
                cfg,
                dst,
                iface,
                routing_mark,
                &payload,
                target_label,
                raw_capable,
                budget,
                started,
            )
            .await;
            if res.success {
                return res;
            }
            if connect_failed {
                if tried == 1 || !rem().is_zero() {
                    return res;
                }
                break;
            }
            last_err = res.error;
        }

        fail(
            if last_err.is_empty() {
                format!("adaptive desync probe timed out after {tried} strategies")
            } else {
                format!("adaptive desync probe exhausted {tried} strategies ({last_err})")
            },
            started,
        )
    }
}

#[cfg(unix)]
fn adaptive_probe_candidates(raw_capable: bool) -> Vec<TcpDesyncConfig> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let priority: &[&str] = if raw_capable {
        &[
            "split",
            "zapret-2",
            "zapret-22",
            "zapret-23",
            "oob",
            "tlsrec",
            "zapret-21",
            "zapret-63",
            "zapret-345",
            "zapret-57",
            "disorder",
            "fake_split",
            "tlsrec_split",
        ]
    } else {
        &["split", "tlsrec", "oob", "multi_split", "tlsrec_split"]
    };

    for &name in priority {
        if let Ok(p) = preset_by_name(name)
            && (!p.requires_raw() || raw_capable)
            && seen.insert(p.id.clone())
            && let Some(tcp) = p.tcp
        {
            out.push(tcp);
        }
    }

    let catalog = if raw_capable {
        ProfileCatalog::default_tcp()
    } else {
        ProfileCatalog::socket_safe_tcp()
    };
    for p in catalog.profiles() {
        if p.id == "none" || (p.requires_raw() && !raw_capable) {
            continue;
        }
        if seen.insert(p.id.clone())
            && let Some(tcp) = p.tcp.clone()
        {
            out.push(tcp);
        }
    }
    out
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn probe_single_tcp_strategy(
    parsed: &ProbeArgs,
    cfg: &TcpDesyncConfig,
    dst: SocketAddr,
    iface: Option<&str>,
    routing_mark: Option<u32>,
    payload: &[u8],
    target_label: &str,
    raw_capable: bool,
    attempt_budget: Duration,
    overall_started: Instant,
) -> (DesyncProbeResult, bool) {
    use tokio::io::AsyncReadExt;

    let fail = |msg: String, connect_failed: bool| {
        (
            DesyncProbeResult {
                success: false,
                protocol: parsed.protocol.clone(),
                target: target_label.to_string(),
                latency_ms: 0.0,
                duration_ms: overall_started.elapsed().as_secs_f64() * 1000.0,
                bytes: 0,
                throughput_bps: 0.0,
                status: None,
                tls_version: None,
                error: msg,
            },
            connect_failed,
        )
    };

    let attempt_started = Instant::now();
    let deadline = attempt_started + attempt_budget;
    let rem = || deadline.saturating_duration_since(Instant::now());

    let plan = match plan_tcp_desync(payload, cfg) {
        Ok(p) => p,
        Err(e) => return fail(format!("plan TCP desync failed: {e}"), false),
    };
    if plan.requires_raw && !raw_capable {
        return fail(
            format!(
                "TCP desync mode '{:?}' requires raw packet injection",
                plan.mode
            ),
            false,
        );
    }

    let left = rem();
    if left.is_zero() {
        return fail("probe timeout before connect".to_string(), true);
    }
    let want_obs = plan.requires_raw || plan.autottl;
    let (mut stream, synack_obs) =
        match connect_tcp_with_observer(dst, routing_mark, iface, left, want_obs).await {
            Ok(pair) => pair,
            Err(e) => return fail(format!("connect {dst} failed: {e}"), true),
        };

    let left = rem();
    if left.is_zero() {
        return fail("probe timeout before send".to_string(), false);
    }
    let send_timeout = left.min(Duration::from_secs(2));
    match tokio::time::timeout(
        send_timeout,
        execute_tcp_plan_tokio(&mut stream, &plan, synack_obs.as_ref(), send_timeout),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return fail(format!("send desync payload failed: {e}"), false),
        Err(_) => return fail("send desync payload timed out".to_string(), false),
    }

    let mut resp = Vec::with_capacity(4096);
    let mut chunk = vec![0u8; 4096];
    let mut ttfb_ms: Option<f64> = None;

    while resp.len() < MAX_PROBE_READ_BYTES {
        let left = rem();
        if left.is_zero() {
            if resp.is_empty() {
                return fail("timed out waiting for server response".to_string(), false);
            }
            break;
        }
        let read_wait = if resp.is_empty() {
            left
        } else {
            left.min(Duration::from_millis(150))
        };
        match tokio::time::timeout(read_wait, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if ttfb_ms.is_none() {
                    ttfb_ms = Some(attempt_started.elapsed().as_secs_f64() * 1000.0);
                }
                let take = n.min(MAX_PROBE_READ_BYTES - resp.len());
                resp.extend_from_slice(&chunk[..take]);
                if parsed.protocol == "tls" && resp.len() >= 5 {
                    if resp[0] == 0x16 || resp[0] == 0x15 {
                        let rec_need =
                            5usize.saturating_add(u16::from_be_bytes([resp[3], resp[4]]) as usize);
                        if resp.len() >= rec_need {
                            break;
                        }
                    } else {
                        break;
                    }
                } else if parsed.protocol == "http" && resp.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Ok(Err(e)) => {
                if resp.is_empty() {
                    return fail(format!("read response failed: {e}"), false);
                }
                break;
            }
            Err(_) => {
                if resp.is_empty() {
                    return fail("timed out waiting for server response".to_string(), false);
                }
                break;
            }
        }
    }

    if resp.is_empty() {
        return fail("connection closed with empty response".to_string(), false);
    }

    let total_ms = overall_started.elapsed().as_secs_f64() * 1000.0;
    let attempt_ms = attempt_started.elapsed().as_secs_f64() * 1000.0;
    let latency_ms = ttfb_ms.unwrap_or(attempt_ms);
    let bytes = resp.len() as i64;
    let throughput_bps = if attempt_ms > 0.0 {
        (resp.len() as f64) / (attempt_ms / 1000.0)
    } else {
        0.0
    };

    if parsed.protocol == "tls" {
        match parse_tls_server_hello_version(&resp) {
            Ok(ver) => (
                DesyncProbeResult {
                    success: true,
                    protocol: parsed.protocol.clone(),
                    target: target_label.to_string(),
                    latency_ms,
                    duration_ms: total_ms,
                    bytes,
                    throughput_bps,
                    status: None,
                    tls_version: Some(ver),
                    error: String::new(),
                },
                false,
            ),
            Err(e) => fail(e.to_string(), false),
        }
    } else {
        match parse_http_status_code(&resp) {
            Ok(code) => (
                DesyncProbeResult {
                    success: true,
                    protocol: parsed.protocol.clone(),
                    target: target_label.to_string(),
                    latency_ms,
                    duration_ms: total_ms,
                    bytes,
                    throughput_bps,
                    status: Some(code),
                    tls_version: None,
                    error: String::new(),
                },
                false,
            ),
            Err(e) => fail(e.to_string(), false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_three_desync_check_formats_and_rejects_unknown_keys() {
        // 1. JSON object (stripped of type/tag as sent by awg-manager)
        let ob1 = parse_desync_input(r#"{"preset":"auto","ttl":3,"udp_mode":"auto"}"#).unwrap();
        let r1 = resolve_desync_options(&ob1).unwrap();
        assert!(r1.adaptive);
        assert_eq!(r1.normalized_json()["preset"], "auto");

        // 2. Canonical desync:// URI
        let ob2 =
            parse_desync_input("desync://split?split_pos=1,midsld&tlsrec_first=true#DPI").unwrap();
        let r2 = resolve_desync_options(&ob2).unwrap();
        assert_eq!(r2.preset_name, "split");
        assert!(r2.tcp_config.tlsrec_first);

        // 3. Key=value strategy string
        let ob3 = parse_desync_input("mode=multi_split split_pos=1,midsld").unwrap();
        let r3 = resolve_desync_options(&ob3).unwrap();
        assert!(!r3.tcp_requires_raw);

        // 4. Reject unknown top-level, nested adaptive keys, and non-string type
        assert!(parse_desync_input(r#"{"preset":"split","bogus_field":1}"#).is_err());
        assert!(parse_desync_input(r#"{"preset":"auto","adaptive":{"nope":1}}"#).is_err());
        assert!(parse_desync_input(r#"{"type":123,"preset":"split"}"#).is_err());
        // 5. Reject adaptive.max_buffer == 0
        let bad_buf =
            parse_desync_input(r#"{"preset":"auto","adaptive":{"max_buffer":0}}"#).unwrap();
        assert!(resolve_desync_options(&bad_buf).is_err());
        // 6. Reject malformed targets, multi-byte UTF-8 non-panicking, and invalid --dns-server schemes
        let utf8_ob = parse_desync_input("абвгдежз").unwrap();
        assert!(resolve_desync_options(&utf8_ob).is_err());
        assert!(split_target_host_port("a:b:c", 443).is_err());
        assert!(
            build_probe_dns_server(
                "http://1.1.1.1/dns-query",
                None,
                None,
                Duration::from_secs(2)
            )
            .is_err()
        );
        assert!(
            build_probe_dns_server(
                "https://1.1.1.1/dns-query",
                None,
                None,
                Duration::from_secs(2)
            )
            .is_ok()
        );
        assert!(
            build_probe_dns_server(
                "HTTPS://1.1.1.1/dns-query",
                None,
                None,
                Duration::from_secs(2)
            )
            .is_ok()
        );
    }

    #[test]
    fn profiles_catalog_has_valid_shape() {
        let cat = build_profiles_catalog_json();
        assert!(cat["profile_count"].as_u64().unwrap() >= 80);
        assert!(cat["family_count"].as_u64().unwrap() >= 4);
        assert!(cat["families"].as_array().unwrap().len() >= 4);
        let profiles = cat["profiles"].as_array().unwrap();
        assert!(profiles.len() >= 80);
        // R4 L5: Zapret2 ts_offset presets (e.g. zapret-1 / zapret-2) must advertise needs_timestamps=true
        let z1 = profiles
            .iter()
            .find(|p| p["preset"] == "zapret-1")
            .expect("zapret-1 in profiles catalog");
        assert_eq!(z1["needs_timestamps"], true);
        // All 45 Golden Zapret2 profiles must appear in catalog without duplicates
        let mut seen = std::collections::HashSet::new();
        for p in profiles {
            let id = p["preset"].as_str().unwrap();
            assert!(
                seen.insert(id.to_string()),
                "duplicate preset '{id}' in catalog"
            );
        }
        for n in 1..=45 {
            assert!(
                seen.contains(&format!("zapret-{n}")),
                "missing golden zapret-{n} in profiles catalog"
            );
        }
        assert!(seen.contains("zapret-63"));
        assert!(seen.contains("zapret-481"));
    }

    #[test]
    fn parses_tls_server_hello_tls12_and_tls13_and_rejects_alert_or_http302() {
        // Minimal TLS 1.3 ServerHello with supported_versions extension (0x002b -> 0x0304)
        let mut sh = vec![0x02, 0x00, 0x00, 0x2e]; // handshake header
        sh.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
        sh.extend_from_slice(&[0xAA; 32]); // random
        sh.push(0x00); // session_id_len = 0
        sh.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        sh.push(0x00); // compression
        sh.extend_from_slice(&[0x00, 0x06]); // extensions len = 6
        sh.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions = TLS 1.3
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend_from_slice(&(sh.len() as u16).to_be_bytes());
        rec.extend_from_slice(&sh);
        assert_eq!(parse_tls_server_hello_version(&rec).unwrap(), 0x0304);

        // R1 H1 regressions: 43-byte ServerHello must NOT panic (returns Err); truncated cipher/sid rejected;
        // TLS 1.3 ServerHello with 32-byte session_id_echo (>74B) returns 0x0304 cleanly.
        let mut exact43 = vec![
            0x16, 0x03, 0x03, 0x00, 0x26, 0x02, 0x00, 0x00, 0x22, 0x03, 0x03,
        ];
        exact43.extend_from_slice(&[0xBB; 32]);
        assert_eq!(exact43.len(), 43);
        assert!(parse_tls_server_hello_version(&exact43).is_err());

        let mut sh32 = vec![0x02, 0x00, 0x00, 0x4e, 0x03, 0x03];
        sh32.extend_from_slice(&[0xCC; 32]);
        sh32.push(32); // 32-byte legacy session_id_echo
        sh32.extend_from_slice(&[0xDD; 32]);
        sh32.extend_from_slice(&[0x13, 0x01, 0x00]); // cipher + compression
        sh32.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let mut rec32 = vec![0x16, 0x03, 0x03];
        rec32.extend_from_slice(&(sh32.len() as u16).to_be_bytes());
        rec32.extend_from_slice(&sh32);
        // Truncated first 64 bytes must fail rather than misclassifying TLS 1.3 as TLS 1.2
        assert!(parse_tls_server_hello_version(&rec32[..64]).is_err());
        assert_eq!(parse_tls_server_hello_version(&rec32).unwrap(), 0x0304);

        // R2 L1 regressions: coalesced ServerHello (no extensions) + Certificate message in one
        // TLS record must not misparse Certificate bytes as extensions; truncated hs_len fails.
        let mut sh12 = vec![0x02, 0x00, 0x00, 0x26, 0x03, 0x03];
        sh12.extend_from_slice(&[0xEE; 32]);
        sh12.push(0x00); // sid_len = 0
        sh12.extend_from_slice(&[0x00, 0x2f, 0x00]); // cipher + compression (hs_len = 38 = 0x26)
        // Follow immediately with a fake Certificate message containing bytes 0x00 0x2b 0x00 0x02 0x03 0x04
        let mut coalesced_payload = sh12.clone();
        coalesced_payload.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let mut coalesced_rec = vec![0x16, 0x03, 0x03];
        coalesced_rec.extend_from_slice(&(coalesced_payload.len() as u16).to_be_bytes());
        coalesced_rec.extend_from_slice(&coalesced_payload);
        assert_eq!(
            parse_tls_server_hello_version(&coalesced_rec).unwrap(),
            0x0303
        );
        // Truncated hs_len (declares 80 bytes inside a 42-byte record) must fail
        let mut bad_hs = sh12;
        bad_hs[3] = 80;
        let mut bad_hs_rec = vec![0x16, 0x03, 0x03];
        bad_hs_rec.extend_from_slice(&(bad_hs.len() as u16).to_be_bytes());
        bad_hs_rec.extend_from_slice(&bad_hs);
        assert!(parse_tls_server_hello_version(&bad_hs_rec).is_err());

        // TLS alert rejected
        assert!(
            parse_tls_server_hello_version(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]).is_err()
        );
        // HTTP 302 ISP redirect rejected on TLS port
        assert!(
            parse_tls_server_hello_version(b"HTTP/1.1 302 Found\r\nLocation: http://block\r\n\r\n")
                .is_err()
        );
        // HTTP status parser
        assert_eq!(
            parse_http_status_code(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap(),
            204
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_probe_succeeds_for_http_and_reports_raw_unsupported_cleanly() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
                .await
                .unwrap();
        });

        let ob = parse_desync_input(r#"{"preset":"split"}"#).unwrap();
        let resolved = resolve_desync_options(&ob).unwrap();
        let parsed = ProbeArgs {
            options_path: String::new(),
            target: addr.to_string(),
            protocol: "http".to_string(),
            timeout: Duration::from_secs(3),
            dns_server: None,
            ch_size: None,
            interface: None,
        };
        let res = execute_desync_probe(
            &parsed,
            &resolved,
            None,
            None,
            "127.0.0.1",
            addr.port(),
            &addr.to_string(),
        )
        .await;
        assert!(res.success, "expected HTTP split probe success: {res:?}");
        assert_eq!(res.status, Some(200));
        assert!(res.bytes > 0);
        srv.await.unwrap();

        // Raw-only mode returns success=false (exit 0) instead of crashing or lying when raw is unavailable
        let raw_ob = parse_desync_input(r#"{"preset":"fake_split"}"#).unwrap();
        let raw_res = resolve_desync_options(&raw_ob).unwrap();
        let r2 = execute_desync_probe_with_raw_cap(
            &parsed,
            &raw_res,
            None,
            None,
            "127.0.0.1",
            addr.port(),
            &addr.to_string(),
            false,
        )
        .await;
        assert!(!r2.success);
        assert!(r2.error.contains("raw packet injection"));

        // R3 Nit 1: build_probe_client_hello hits exact target --ch-size without 4-byte overshoot
        let padded = build_probe_client_hello("example.com", Some(1200)).unwrap();
        assert_eq!(padded.len(), 1200);

        // R3 L2: Fragmented 5+2 byte TLS Alert (handshake_failure=40) must read full 7 bytes
        let alert_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alert_addr = alert_listener.local_addr().unwrap();
        let alert_srv = tokio::spawn(async move {
            let (mut sock, _) = alert_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await;
            sock.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02])
                .await
                .unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            sock.write_all(&[0x02, 40]).await.unwrap();
        });
        let tls_parsed = ProbeArgs {
            options_path: String::new(),
            target: alert_addr.to_string(),
            protocol: "tls".to_string(),
            timeout: Duration::from_secs(3),
            dns_server: None,
            ch_size: None,
            interface: None,
        };
        let alert_res = execute_desync_probe(
            &tls_parsed,
            &resolved,
            None,
            None,
            "127.0.0.1",
            alert_addr.port(),
            &alert_addr.to_string(),
        )
        .await;
        alert_srv.await.unwrap();
        assert!(!alert_res.success);
        assert!(
            alert_res.error.contains("description=40"),
            "expected full TLS alert description=40, got: {}",
            alert_res.error
        );

        // R3 M5: --dns-server honors bind_iface / routing_mark via probe-direct detour
        let dns_handle = build_probe_dns_server(
            "https://1.1.1.1/dns-query",
            Some("lo"),
            Some(0x1234),
            Duration::from_secs(2),
        )
        .unwrap()
        .expect("probe dns handle");
        assert!(dns_handle._lookup.is_some());
        assert!(
            dns_handle
                ._lookup
                .as_ref()
                .unwrap()
                .get_outbound("probe-direct")
                .is_some()
        );

        // Regression: when configured --dns-server is unreachable (e.g. ISP blocks 1.1.1.1),
        // resolve_probe_addr must fall back to system DNS within the probe timeout budget.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let dead_doh = build_probe_dns_server(
            &format!("https://127.0.0.1:{closed_port}/dns-query"),
            None,
            None,
            Duration::from_secs(2),
        )
        .unwrap()
        .expect("dead doh handle");
        let resolved_sa = resolve_probe_addr_with(
            "example.com.",
            443,
            Some(&dead_doh),
            Duration::from_secs(2),
            |h, p, rem| async move {
                assert_eq!(h, "example.com");
                assert_eq!(p, 443);
                assert!(!rem.is_zero());
                Ok(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    p,
                ))
            },
        )
        .await
        .expect("unreachable --dns-server must fall back to local DNS");
        assert_eq!(
            resolved_sa,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443)
        );

        // When both --dns-server and system DNS fallback fail, report both causes clearly.
        let both_err = resolve_probe_addr_with(
            "nonexistent.invalid",
            443,
            Some(&dead_doh),
            Duration::from_secs(2),
            |_h, _p, _rem| async { bail!("local NXDOMAIN") },
        )
        .await
        .expect_err("both DNS paths failing must return Err");
        let err_msg = format!("{both_err:#}");
        assert!(
            err_msg.contains("system DNS fallback failed") && err_msg.contains("local NXDOMAIN"),
            "expected combined DoH + fallback error, got: {err_msg}"
        );

        // Regression: trailing-dot target ("127.0.0.1.") must normalize consistently between
        // DNS resolution and HTTP Host / TLS SNI (no trailing dot on wire).
        let host_check_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_check_addr = host_check_listener.local_addr().unwrap();
        let host_check_srv = tokio::spawn(async move {
            let (mut sock, _) = host_check_listener.accept().await.unwrap();
            let mut req_buf = Vec::with_capacity(512);
            let mut tmp = [0u8; 1024];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") && req_buf.len() < 4096 {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
            }
            let req = String::from_utf8_lossy(&req_buf).to_string();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            req
        });
        let trailing_res = execute_desync_probe(
            &parsed,
            &resolved,
            None,
            None,
            "127.0.0.1.",
            host_check_addr.port(),
            &host_check_addr.to_string(),
        )
        .await;
        let captured_req = host_check_srv.await.unwrap();
        assert!(
            trailing_res.success,
            "expected trailing-dot probe success: {trailing_res:?}"
        );
        assert!(
            captured_req.contains(&format!("Host: 127.0.0.1:{}\r\n", host_check_addr.port())),
            "expected normalized Host without trailing dot, got: {captured_req}"
        );
    }

    #[tokio::test]
    async fn resolve_probe_addr_falls_back_on_stalling_doh_even_for_short_timeout_and_handles_ipv6_brackets()
     {
        use tokio::net::TcpListener;

        // Silently stalling DoH endpoint: accepts TCP and holds it open without replying.
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        let stall_task = tokio::spawn(async move {
            let _accepted = stall_listener.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let stall_doh = build_probe_dns_server(
            &format!("https://127.0.0.1:{stall_port}/dns-query"),
            None,
            None,
            Duration::from_secs(2),
        )
        .unwrap()
        .expect("stall doh handle");

        // Short 200ms timeout (<= 250ms): DoH must yield at 100ms so local fallback still runs.
        let started = Instant::now();
        let sa = resolve_probe_addr_with(
            "example.com.",
            443,
            Some(&stall_doh),
            Duration::from_millis(200),
            |h, p, rem| async move {
                assert_eq!(h, "example.com");
                assert_eq!(p, 443);
                assert!(!rem.is_zero(), "fallback must still have remaining budget");
                Ok(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    p,
                ))
            },
        )
        .await
        .expect("short-timeout stalling DoH must fall back cleanly");
        assert_eq!(
            sa,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443)
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "fallback must not wait past short timeout"
        );

        // Bracketed IPv6 literal must hit the IP fast path immediately without touching DNS.
        let v6_sa = resolve_probe_addr_with(
            "[::1]",
            443,
            Some(&stall_doh),
            Duration::from_millis(200),
            |_h, _p, _rem| async { bail!("IP literal must never invoke DNS fallback") },
        )
        .await
        .expect("bracketed IPv6 literal must resolve immediately");
        assert_eq!(
            v6_sa,
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 443)
        );

        assert_eq!(normalize_probe_host("1.2.3.4."), "1.2.3.4");
        assert_eq!(normalize_probe_host("example.com.."), "example.com");
        assert_eq!(normalize_probe_host("[2001:db8::1]"), "2001:db8::1");
        assert!(
            resolve_probe_addr_with(".", 443, None, Duration::from_secs(1), |_, _, _| async {
                bail!("unused")
            })
            .await
            .is_err()
        );

        stall_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn adaptive_probe_rotates_from_blocked_split_to_working_tlsrec() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Simulated DPI server: drops connections whose first TLS record spans the whole
        // ClientHello (as `split` sends), and returns a valid TLS 1.3 ServerHello when the
        // ClientHello is fragmented into small TLS records (as `tlsrec` sends).
        let full_rec_len = build_probe_client_hello("example.com", None).unwrap().len() - 5;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let mut sh = vec![0x02, 0x00, 0x00, 0x2e, 0x03, 0x03];
            sh.extend_from_slice(&[0xAB; 32]);
            sh.extend_from_slice(&[
                0x00, 0x13, 0x01, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,
            ]);
            let mut sh_rec = vec![0x16, 0x03, 0x03];
            sh_rec.extend_from_slice(&(sh.len() as u16).to_be_bytes());
            sh_rec.extend_from_slice(&sh);

            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut hdr = [0u8; 5];
                if sock.read_exact(&mut hdr).await.is_err() {
                    continue;
                }
                let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                if hdr[0] == 0x16 && rec_len > 0 && rec_len < full_rec_len {
                    // Fragmented TLS record (`tlsrec` / `tlsrec_split`) -> pass!
                    let _ = sock.write_all(&sh_rec).await;
                    let _ = sock.flush().await;
                    break;
                }
                // Unfragmented single TLS record -> simulate DPI immediate FIN/close.
                drop(sock);
            }
        });

        let ob = parse_desync_input(r#"{"preset":"auto"}"#).unwrap();
        let resolved = resolve_desync_options(&ob).unwrap();
        assert!(resolved.adaptive);
        let parsed = ProbeArgs {
            options_path: String::new(),
            target: addr.to_string(),
            protocol: "tls".to_string(),
            timeout: Duration::from_secs(6),
            dns_server: None,
            ch_size: None,
            interface: None,
        };
        // Verify adaptive candidate lists include raw Zapret2 profiles when raw_capable=true
        // and strictly socket-safe profiles when raw_capable=false.
        let raw_cands = adaptive_probe_candidates(true);
        assert!(
            raw_cands.iter().any(|c| c.mode.requires_raw_socket()),
            "raw_capable=true adaptive candidates must include raw Zapret2 modes"
        );
        let safe_cands = adaptive_probe_candidates(false);
        assert!(
            !safe_cands.is_empty() && safe_cands.iter().all(|c| !c.mode.requires_raw_socket()),
            "raw_capable=false adaptive candidates must all be socket-safe"
        );

        let res = execute_desync_probe_with_raw_cap(
            &parsed,
            &resolved,
            None,
            None,
            "127.0.0.1",
            addr.port(),
            &addr.to_string(),
            false,
        )
        .await;
        srv.abort();
        let _ = srv.await;
        assert!(
            res.success,
            "adaptive probe should rotate past blocked split and succeed via tlsrec: {res:?}"
        );
        assert_eq!(res.tls_version, Some(0x0304));

        // Adaptive probe must stop after 1 connect failure (no redundant SYN retries across candidates)
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let closed_parsed = ProbeArgs {
            target: closed_addr.to_string(),
            ..parsed
        };
        let fail_res = execute_desync_probe_with_raw_cap(
            &closed_parsed,
            &resolved,
            None,
            None,
            "127.0.0.1",
            closed_addr.port(),
            &closed_addr.to_string(),
            false,
        )
        .await;
        assert!(!fail_res.success);
        assert!(
            fail_res.error.contains("connect "),
            "connect failure should return direct connect error without exhausting all candidates: {}",
            fail_res.error
        );
    }

    #[test]
    fn parse_desync_options_accepts_adaptive_cache_file() {
        let ob = parse_desync_input(
            r#"{"mode":"tlsrec","adaptive":{"max_attempts":4,"cache_file":"/tmp/desync.json"}}"#,
        )
        .expect("adaptive.cache_file must be accepted by desync check/probe");
        assert_eq!(
            ob.adaptive.as_ref().and_then(|a| a.cache_file.as_deref()),
            Some("/tmp/desync.json")
        );
    }
}
