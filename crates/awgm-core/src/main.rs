mod autolist_cmd;
#[cfg(feature = "desync")]
mod desync_cmd;
mod firc_worker;
mod ipset_nl;
mod netlink;
#[cfg(feature = "scout")]
mod scout_cmd;
#[cfg(feature = "servers")]
mod servers_cmd;

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, bail};
use log::{Level, LevelFilter, Metadata, Record};
use serde_json::{Map, Value};

use awgm_api::{ClashApiServer, ClashApiState, FircEmitter};
use awgm_inbound::{DEFAULT_TUN_INTERFACE_NAME, InboundRuntime, run_tun_mux, start_inbounds};
use awgm_outbound::OutboundRegistry;
use awgm_proto::{
    Config, DomainResolver, FircEvent, LogBroadcaster, OutboundLookup, StatsRegistry,
};
use awgm_router::{DnsServer, FakeIpPool, Router};

const VERSION: &str = env!("CARGO_PKG_VERSION");

static LOG_BROADCASTER: OnceLock<LogBroadcaster> = OnceLock::new();

fn log_broadcaster() -> &'static LogBroadcaster {
    LOG_BROADCASTER.get_or_init(|| LogBroadcaster::new(256))
}

struct SimpleLogger {
    max_level: AtomicUsize,
}

static LOGGER: SimpleLogger = SimpleLogger {
    max_level: AtomicUsize::new(LevelFilter::Info as usize),
};

impl log::Log for SimpleLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() as usize <= self.max_level.load(Ordering::Relaxed)
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            let (lvl, clash_lvl) = match record.level() {
                Level::Error => ("ERROR", "error"),
                Level::Warn => ("WARN", "warning"),
                Level::Info => ("INFO", "info"),
                Level::Debug => ("DEBUG", "debug"),
                Level::Trace => ("TRACE", "debug"),
            };
            let msg = format!("{}", record.args());
            {
                let mut stderr = std::io::stderr().lock();
                let _ = writeln!(stderr, "[{lvl}] {msg}");
            }
            if let Some(bc) = LOG_BROADCASTER.get() {
                bc.publish(clash_lvl, msg);
            }
        }
    }

    fn flush(&self) {}
}

fn init_logger(level_str: &str, disabled: bool) {
    let filter = if disabled {
        LevelFilter::Off
    } else {
        match level_str.to_ascii_lowercase().as_str() {
            "trace" => LevelFilter::Trace,
            "debug" => LevelFilter::Debug,
            "warn" | "warning" => LevelFilter::Warn,
            "error" | "fatal" => LevelFilter::Error,
            _ => LevelFilter::Info,
        }
    };
    LOGGER.max_level.store(filter as usize, Ordering::Relaxed);
    let _ = log::set_logger(&LOGGER);
    log::set_max_level(filter);
}

fn print_usage() {
    println!(
        "awgm-core {VERSION} — Pure-Rust High-Performance Proxy & Multi-TUN Core for Keenetic\n\n\
         USAGE:\n\
         \tawgm-core run (-c <config.json> | -C <config.d>)...\n\
         \tawgm-core check (-c <config.json> | -C <config.d>)...\n\
         \tawgm-core version [--json]\n\
         \tawgm-core generate <uuid | reality-keypair | wg-keypair | rand [hex|base64] [bytes]>\n\
         \tawgm-core probe-tls <host[:port]> [--sni <hostname>]\n\
         \tawgm-core rule-set <match|decompile|compile> [options]\n\
         \tawgm-core tun-mux (-c <config.json> | -C <config.d>)...\n\
         \tawgm-core firc-worker --control [tunvless options]  (or invoke via 'tunvless' symlink)\n\
         \tawgm-core servers [check] -c <servers.json>\n\
         \tawgm-core scout [--version|--selftest] < config.json  (or invoke via 'awgm-warpscout' symlink)\n\
         \tawgm-core desync <profiles|check|probe> [options]\n\
         \tawgm-core autolist <serve|probe|check> [options]\n\
         \tawgm-core ipset <probe|list|replace|del|flush|destroy> [options]\n"
    );
}

enum ConfigSource {
    File(PathBuf),
    Dir(PathBuf),
}

fn is_config_flag(s: &str) -> bool {
    matches!(s, "-c" | "--config" | "-C" | "--config-directory")
        || s.starts_with("--config=")
        || s.starts_with("--config-directory=")
}

fn parse_config_sources(args: &[String]) -> Result<Vec<ConfigSource>> {
    let mut sources = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-c" || a == "--config" {
            let Some(val) = args.get(i + 1) else {
                bail!("flag '{a}' requires a file path");
            };
            if val.is_empty() || is_config_flag(val) {
                bail!("flag '{a}' requires a non-empty file path (got '{val}')");
            }
            sources.push(ConfigSource::File(PathBuf::from(val)));
            i += 2;
        } else if let Some(rest) = a.strip_prefix("--config=") {
            if rest.is_empty() {
                bail!("flag '--config=' requires a non-empty file path");
            }
            sources.push(ConfigSource::File(PathBuf::from(rest)));
            i += 1;
        } else if a == "-C" || a == "--config-directory" {
            let Some(val) = args.get(i + 1) else {
                bail!("flag '{a}' requires a directory path");
            };
            if val.is_empty() || is_config_flag(val) {
                bail!("flag '{a}' requires a non-empty directory path (got '{val}')");
            }
            sources.push(ConfigSource::Dir(PathBuf::from(val)));
            i += 2;
        } else if let Some(rest) = a.strip_prefix("--config-directory=") {
            if rest.is_empty() {
                bail!("flag '--config-directory=' requires a non-empty directory path");
            }
            sources.push(ConfigSource::Dir(PathBuf::from(rest)));
            i += 1;
        } else {
            i += 1;
        }
    }
    if sources.is_empty() {
        bail!("missing required flag: -c <config.json> or -C <config.d>");
    }
    Ok(sources)
}

fn strip_null_object_fields(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (k, v) in map {
                if !v.is_null() {
                    clean.insert(k, strip_null_object_fields(v));
                }
            }
            Value::Object(clean)
        }
        Value::Array(items) => {
            Value::Array(items.into_iter().map(strip_null_object_fields).collect())
        }
        other => other,
    }
}

fn merge_nested_object(base: &mut Map<String, Value>, overlay: Map<String, Value>) {
    for (k, v) in overlay {
        match v {
            Value::Null => {}
            Value::Object(obj) => match base.get_mut(&k) {
                Some(Value::Object(existing)) => merge_nested_object(existing, obj),
                _ => {
                    let mut clean = Map::new();
                    merge_nested_object(&mut clean, obj);
                    base.insert(k, Value::Object(clean));
                }
            },
            other => {
                base.insert(k, strip_null_object_fields(other));
            }
        }
    }
}

fn merge_section_with_arrays(
    base: &mut Map<String, Value>,
    overlay: Map<String, Value>,
    array_keys: &[&str],
) {
    for (k, v) in overlay {
        match v {
            Value::Null => {}
            Value::Array(items) if array_keys.contains(&k.as_str()) => {
                let cleaned: Vec<Value> = items.into_iter().map(strip_null_object_fields).collect();
                match base.get_mut(&k) {
                    Some(Value::Array(existing)) => existing.extend(cleaned),
                    _ => {
                        base.insert(k, Value::Array(cleaned));
                    }
                }
            }
            Value::Object(obj) => match base.get_mut(&k) {
                Some(Value::Object(existing)) => merge_nested_object(existing, obj),
                _ => {
                    let mut clean = Map::new();
                    merge_nested_object(&mut clean, obj);
                    base.insert(k, Value::Object(clean));
                }
            },
            other => {
                base.insert(k, strip_null_object_fields(other));
            }
        }
    }
}

fn merge_nested_object_first_wins(base: &mut Map<String, Value>, overlay: Map<String, Value>) {
    for (k, v) in overlay {
        match v {
            Value::Null => {}
            Value::Object(obj) => match base.get_mut(&k) {
                Some(Value::Object(existing)) => merge_nested_object_first_wins(existing, obj),
                Some(_) => {}
                None => {
                    let mut clean = Map::new();
                    merge_nested_object_first_wins(&mut clean, obj);
                    base.insert(k, Value::Object(clean));
                }
            },
            other => {
                if !base.contains_key(&k) {
                    base.insert(k, strip_null_object_fields(other));
                }
            }
        }
    }
}

fn merge_section_with_arrays_first_wins(
    base: &mut Map<String, Value>,
    overlay: Map<String, Value>,
    array_keys: &[&str],
) {
    for (k, v) in overlay {
        match v {
            Value::Null => {}
            Value::Array(items) if array_keys.contains(&k.as_str()) => {
                let cleaned: Vec<Value> = items.into_iter().map(strip_null_object_fields).collect();
                match base.get_mut(&k) {
                    Some(Value::Array(existing)) => existing.extend(cleaned),
                    _ => {
                        base.insert(k, Value::Array(cleaned));
                    }
                }
            }
            Value::Object(obj) => match base.get_mut(&k) {
                Some(Value::Object(existing)) => merge_nested_object_first_wins(existing, obj),
                Some(_) => {}
                None => {
                    let mut clean = Map::new();
                    merge_nested_object_first_wins(&mut clean, obj);
                    base.insert(k, Value::Object(clean));
                }
            },
            other => {
                if !base.contains_key(&k) {
                    base.insert(k, strip_null_object_fields(other));
                }
            }
        }
    }
}

/// Merges sing-box `config.d` fragments in lexicographical order:
/// ignores JSON `null` placeholders, concatenates `inbounds`, `outbounds`, `endpoints`,
/// `dns.servers`, `dns.rules`, `route.rules`, `route.rule_set`, and `tun_mux.channels`,
/// resolves scalar/object sub-keys under `dns` and `route` FIRST-FILE-WINS (matching sing-box
/// and `awg-manager` `99-defaults.json`), and uses last-wins for `log`, `experimental`, and
/// other top-level keys.
fn merge_config_object(base: &mut Map<String, Value>, overlay: Map<String, Value>) {
    for (k, v) in overlay {
        match (k.as_str(), v) {
            (_, Value::Null) => {}
            ("inbounds" | "outbounds" | "endpoints" | "http_clients", Value::Array(items)) => {
                let cleaned: Vec<Value> = items.into_iter().map(strip_null_object_fields).collect();
                match base.get_mut(&k) {
                    Some(Value::Array(existing)) => existing.extend(cleaned),
                    _ => {
                        base.insert(k, Value::Array(cleaned));
                    }
                }
            }
            ("dns", Value::Object(obj)) => match base.get_mut("dns") {
                Some(Value::Object(existing)) => {
                    merge_section_with_arrays_first_wins(existing, obj, &["servers", "rules"]);
                }
                _ => {
                    let mut clean = Map::new();
                    merge_section_with_arrays_first_wins(&mut clean, obj, &["servers", "rules"]);
                    base.insert(k, Value::Object(clean));
                }
            },
            ("route", Value::Object(obj)) => match base.get_mut("route") {
                Some(Value::Object(existing)) => {
                    merge_section_with_arrays_first_wins(existing, obj, &["rules", "rule_set"]);
                }
                _ => {
                    let mut clean = Map::new();
                    merge_section_with_arrays_first_wins(&mut clean, obj, &["rules", "rule_set"]);
                    base.insert(k, Value::Object(clean));
                }
            },
            ("tun_mux", Value::Object(obj)) => match base.get_mut("tun_mux") {
                Some(Value::Object(existing)) => {
                    merge_section_with_arrays(existing, obj, &["channels"]);
                }
                _ => {
                    let mut clean = Map::new();
                    merge_section_with_arrays(&mut clean, obj, &["channels"]);
                    base.insert(k, Value::Object(clean));
                }
            },
            ("log" | "experimental", Value::Object(obj)) => match base.get_mut(&k) {
                Some(Value::Object(existing)) => merge_nested_object(existing, obj),
                _ => {
                    let mut clean = Map::new();
                    merge_nested_object(&mut clean, obj);
                    base.insert(k, Value::Object(clean));
                }
            },
            (_, val) => {
                base.insert(k, strip_null_object_fields(val));
            }
        }
    }
}

fn collect_config_files(sources: &[ConfigSource]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for src in sources {
        match src {
            ConfigSource::File(p) => files.push(p.clone()),
            ConfigSource::Dir(dir) => {
                let mut dir_files = Vec::new();
                for entry in std::fs::read_dir(dir).with_context(|| {
                    format!("failed to read config directory '{}'", dir.display())
                })? {
                    let entry = entry?;
                    let path = entry.path();
                    if path.is_file()
                        && path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                    {
                        dir_files.push(path);
                    }
                }
                dir_files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
                if dir_files.is_empty() {
                    bail!(
                        "config directory '{}' contains no .json files",
                        dir.display()
                    );
                }
                files.extend(dir_files);
            }
        }
    }
    Ok(files)
}

fn load_config_files(files: &[PathBuf]) -> Result<Config> {
    let mut merged = Map::new();
    for path in files {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file '{}'", path.display()))?;
        let val: Value = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in '{}'", path.display()))?;
        let Value::Object(obj) = val else {
            bail!(
                "config file '{}' must contain a JSON object",
                path.display()
            );
        };
        merge_config_object(&mut merged, obj);
    }
    let cfg: Config =
        serde_json::from_value(Value::Object(merged)).context("failed to deserialize config")?;
    cfg.validate()?;
    Ok(cfg)
}

fn load_config_from_args(args: &[String]) -> Result<Config> {
    let sources = parse_config_sources(args)?;
    let files = collect_config_files(&sources)?;
    load_config_files(&files)
}

fn build_profile_name() -> &'static str {
    match (
        cfg!(feature = "servers"),
        cfg!(feature = "scout"),
        cfg!(feature = "desync"),
    ) {
        (true, true, true) => "full",
        (false, false, false) => "lite",
        _ => "custom",
    }
}

fn cmd_version(args: &[String]) {
    let as_json = args.iter().any(|a| a == "--json");
    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    let crypto = awgm_crypto::crypto_backend_name();
    let profile = build_profile_name();
    if as_json {
        let servers: Vec<&str> = if cfg!(feature = "servers") {
            vec![
                "telegram-faketls",
                "telegram-raw",
                "tg-web",
                "vless-xhttp",
                "vless-reality",
                "finiteproto",
            ]
        } else {
            Vec::new()
        };
        let scout: Vec<&str> = if cfg!(feature = "scout") {
            vec!["warp-wg", "warp-awg", "proton-wg", "masque-h3", "masque-h2"]
        } else {
            Vec::new()
        };
        let mut features: Vec<&str> = vec![
            "reality",
            "xtls-rprx-vision",
            "utls",
            "ech",
            "pq-x25519mlkem768",
            "quic-utls",
            "tls-record-fragment",
            "ws",
            "grpc",
            "httpupgrade",
            "xhttp",
            "vmess-aead",
            "sing-mux",
            "tcp-fast-open",
            "ss-2022",
            "salamander",
            "naive-h2",
            "naive-h3",
            "mieru-tcp",
            "mieru-udp",
            "anytls-v2",
            "trusttunnel-h2",
            "wireguard",
            "awg-3.1",
            "masque-h3",
            "masque-h2",
            "l3-bypass",
            "ipv6-tun",
            "rtnetlink-routes",
            "wan-hot-recovery",
            "live-endpoint-swap",
            "tls-fragment",
            "custom-ca",
            "detour",
            "urltest-probe",
            "udp-tproxy",
            "dns-rules",
            "doh",
            "dot",
            "doq",
            "doh3",
            "edns0-ecs",
            "fakeip",
            "clash-api",
            "clash-ws",
            "srs",
            "firc-events",
            "firc-control",
            "multi-url-probe",
            "finiteproto-client",
            "wg-parallel-crypto",
            "autolist-daemon",
            "autolist-probe",
            "ipset-netlink",
        ];
        if cfg!(feature = "servers") {
            features.push("native-servers");
        }
        if cfg!(feature = "scout") {
            features.push("native-scout");
            features.push("scout-api");
        }
        let mut outbounds = vec![
            "direct",
            "block",
            "shadowsocks",
            "vmess",
            "vless",
            "trojan",
            "anytls",
            "socks",
            "http",
            "hysteria2",
            "tuic",
            "naive",
            "mieru",
            "trusttunnel",
            "finiteproto",
            "wireguard",
            "awg",
            "masque",
            "selector",
            "urltest",
            "fallback",
        ];
        if cfg!(feature = "desync") {
            outbounds.push("desync");
            features.push("native-desync");
            features.push("desync-api");
        }
        let info = serde_json::json!({
            "name": "awgm-core",
            "version": VERSION,
            "profile": profile,
            "arch": arch,
            "os": os,
            "crypto": crypto,
            "inbounds": ["socks", "http", "mixed", "tproxy", "redirect", "tun", "tun-mux"],
            "outbounds": outbounds,
            "endpoints": ["wireguard", "awg", "masque"],
            "servers": servers,
            "scout": scout,
            "features": features
        });
        println!("{}", serde_json::to_string_pretty(&info).unwrap());
    } else {
        println!("awgm-core {VERSION} ({profile}, {os}/{arch}, {crypto})");
    }
}

fn cmd_generate(args: &[String]) -> Result<()> {
    let what = args.first().map(|s| s.as_str()).unwrap_or("");
    match what {
        "uuid" => {
            println!("{}", awgm_crypto::generate_uuid_v4());
        }
        "reality-keypair" => {
            let (priv_k, pub_k) = awgm_crypto::generate_reality_keypair();
            println!("PrivateKey: {priv_k}");
            println!("PublicKey: {pub_k}");
        }
        "wg-keypair" => {
            let (priv_k, pub_k) = awgm_crypto::generate_wg_keypair();
            println!("PrivateKey: {priv_k}");
            println!("PublicKey: {pub_k}");
        }
        "rand" => {
            let fmt = args.get(1).map(|s| s.as_str()).unwrap_or("hex");
            let len: usize = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(16)
                .clamp(1, 1024);
            let mut buf = vec![0u8; len];
            awgm_crypto::random_bytes(&mut buf)?;
            match fmt {
                "base64" | "b64" => {
                    use std::io::stdout;
                    let mut out = stdout().lock();
                    let _ = writeln!(out, "{}", base64_std_encode(&buf));
                }
                _ => {
                    for b in &buf {
                        print!("{b:02x}");
                    }
                    println!();
                }
            }
        }
        _ => {
            bail!(
                "usage: awgm-core generate <uuid | reality-keypair | wg-keypair | rand [hex|base64] [bytes]>"
            );
        }
    }
    Ok(())
}

fn base64_std_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn cmd_rule_set(args: &[String]) -> Result<()> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    match sub {
        "match" => {
            let mut format: Option<String> = None;
            let mut positional: Vec<String> = Vec::new();
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "-f" | "--format" => {
                        let Some(val) = rest.get(i + 1) else {
                            bail!("rule-set match: flag '{}' requires a value", rest[i]);
                        };
                        format = Some(val.clone());
                        i += 2;
                    }
                    s if s.starts_with("--format=") => {
                        format = Some(s["--format=".len()..].to_string());
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        bail!("rule-set match: unknown flag '{other}'");
                    }
                    val => {
                        positional.push(val.to_string());
                        i += 1;
                    }
                }
            }
            if positional.len() < 2 {
                bail!("usage: awgm-core rule-set match [-f <binary|source>] <path> <domain|ip>");
            }
            let path = &positional[0];
            let input = positional[1].trim();
            let rs = awgm_router::RuleSetData::from_file(path, format.as_deref())?;
            let matched = if let Ok(ip) = input.parse::<std::net::IpAddr>() {
                rs.matches_ip(ip)
            } else {
                let norm = input.trim_end_matches('.').to_ascii_lowercase();
                rs.matches_domain(&norm)
            };
            if matched {
                println!("match rules.");
                Ok(())
            } else {
                eprintln!("no match");
                std::process::exit(1);
            }
        }
        "decompile" => {
            let mut output: Option<String> = None;
            let mut input: Option<String> = None;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "-o" | "--output" => {
                        let Some(val) = rest.get(i + 1) else {
                            bail!("rule-set decompile: flag '{}' requires a value", rest[i]);
                        };
                        output = Some(val.clone());
                        i += 2;
                    }
                    s if s.starts_with("--output=") => {
                        output = Some(s["--output=".len()..].to_string());
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        bail!("rule-set decompile: unknown flag '{other}'");
                    }
                    val => {
                        input = Some(val.to_string());
                        i += 1;
                    }
                }
            }
            let Some(in_path) = input else {
                bail!("usage: awgm-core rule-set decompile [-o <out.json>] <in.srs>");
            };
            let rs = awgm_router::RuleSetData::from_file(&in_path, Some("binary"))?;
            let rendered = serde_json::to_string_pretty(&rs.to_source_json()?)?;
            if let Some(out_path) = output {
                std::fs::write(&out_path, format!("{rendered}\n"))
                    .with_context(|| format!("write decompiled rule-set '{out_path}'"))?;
            } else {
                println!("{rendered}");
            }
            Ok(())
        }
        "compile" => {
            let mut output: Option<String> = None;
            let mut input: Option<String> = None;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "-o" | "--output" => {
                        let Some(val) = rest.get(i + 1) else {
                            bail!("rule-set compile: flag '{}' requires a value", rest[i]);
                        };
                        output = Some(val.clone());
                        i += 2;
                    }
                    s if s.starts_with("--output=") => {
                        output = Some(s["--output=".len()..].to_string());
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        bail!("rule-set compile: unknown flag '{other}'");
                    }
                    val => {
                        input = Some(val.to_string());
                        i += 1;
                    }
                }
            }
            let Some(in_path) = input else {
                bail!("usage: awgm-core rule-set compile [-o <out.srs>] <in.json>");
            };
            let raw = std::fs::read(&in_path)
                .with_context(|| format!("read source rule-set '{in_path}'"))?;
            let srs = awgm_router::RuleSetData::compile_source_json_to_srs(&raw)?;
            let out_path = output.unwrap_or_else(|| {
                if let Some(stem) = in_path.strip_suffix(".json") {
                    format!("{stem}.srs")
                } else {
                    format!("{in_path}.srs")
                }
            });
            std::fs::write(&out_path, &srs)
                .with_context(|| format!("write compiled rule-set '{out_path}'"))?;
            Ok(())
        }
        _ => {
            bail!("usage: awgm-core rule-set <match|decompile|compile> [options]");
        }
    }
}

async fn cmd_probe_tls(args: &[String]) -> Result<()> {
    let target = args.first().ok_or_else(|| {
        anyhow::anyhow!(
            "usage: awgm-core probe-tls <host[:port]> [--sni <sni>] [--fp <chrome|firefox|safari|ios|edge|random>] [--ech <auto|base64>]"
        )
    })?;
    if target.is_empty() || target.starts_with('-') {
        bail!("probe-tls: invalid target host '{target}'");
    }
    let mut sni: Option<&str> = None;
    let mut fp_arg: Option<&str> = None;
    let mut ech_arg: Option<&str> = None;
    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--sni" | "--fp" | "--ech" => {
                let val = args
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with('-'))
                    .ok_or_else(|| anyhow::anyhow!("probe-tls: {flag} requires a value"))?;
                match flag {
                    "--sni" => sni = Some(val.as_str()),
                    "--fp" => fp_arg = Some(val.as_str()),
                    "--ech" => ech_arg = Some(val.as_str()),
                    _ => unreachable!(),
                }
                i += 2;
            }
            other => {
                bail!("probe-tls: unknown argument '{other}'");
            }
        }
    }
    let (host, port) = awgm_proto::config::split_host_port_default(target, 443)
        .with_context(|| format!("probe-tls: invalid target '{target}'"))?;
    let clean_host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if clean_host.is_empty() {
        bail!("probe-tls: invalid target host '{target}'");
    }
    let clean_sni = match sni {
        Some(raw) => {
            let trimmed = raw
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if trimmed.is_empty() {
                bail!("probe-tls: --sni must not be empty");
            }
            Some(trimmed)
        }
        None => None,
    };
    let fp = fp_arg.map(awgm_crypto::utls::UtlsFingerprint::parse);
    let ech_wire = match ech_arg {
        Some(v) if v.eq_ignore_ascii_case("auto") => {
            let query_dom = clean_sni.unwrap_or(clean_host);
            let fetched = awgm_router::dns::fetch_https_ech_via_cloudflare_doh(query_dom).await?;
            if fetched.is_none() {
                bail!("no DNS HTTPS ECH config published for '{query_dom}'");
            }
            fetched
        }
        Some(v) => Some(awgm_crypto::ech::decode_ech_config_list_text(v)?),
        None => None,
    };
    let res = if clean_host.parse::<std::net::IpAddr>().is_ok() {
        awgm_crypto::tls::probe_tls_with_options(clean_host, port, clean_sni, fp, ech_wire).await?
    } else {
        // Resolve via pure-Rust `/etc/resolv.conf` UDP resolver first to avoid musl
        // `getaddrinfo` `EAI_AGAIN` failures on Keenetic when AAAA times out.
        let resolved = awgm_outbound::direct::resolve_target(
            &awgm_proto::TargetAddr::Domain(clean_host.to_string(), port),
            std::time::Duration::from_secs(10),
        )
        .await
        .with_context(|| format!("probe-tls: DNS resolve failed for {clean_host}:{port}"))?;
        let effective_sni = clean_sni.unwrap_or(clean_host);
        let mut last_err = None;
        let mut probe_ok = None;
        for sa in resolved.iter().take(4) {
            let ip_str = sa.ip().to_string();
            match awgm_crypto::tls::probe_tls_with_options(
                &ip_str,
                sa.port(),
                Some(effective_sni),
                fp,
                ech_wire.clone(),
            )
            .await
            {
                Ok(r) => {
                    probe_ok = Some(r);
                    break;
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if msg.contains("TCP connect") {
                        last_err = Some(e);
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        match probe_ok {
            Some(r) => r,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    anyhow::anyhow!("probe-tls: failed to connect to {clean_host}:{port}")
                }));
            }
        }
    };
    println!("Target:   {}", res.target);
    println!("SNI:      {}", res.sni);
    println!("TCP:      {:.1} ms", res.tcp_ms);
    println!("TLS:      {:.1} ms", res.tls_ms);
    println!("Version:  {}", res.protocol_version);
    println!("Cipher:   {}", res.cipher_suite);
    if let Some(kx) = &res.key_exchange {
        println!("KeyExch:  {kx}");
    }
    println!("ALPN:     {}", res.alpn.as_deref().unwrap_or("(none)"));
    println!(
        "ECH:      {}",
        if res.ech_accepted { "accepted" } else { "off" }
    );
    println!("Certs:    {}", res.cert_count);
    Ok(())
}

fn build_fakeip_pool(cfg: &Config) -> Result<Option<Arc<FakeIpPool>>> {
    let Some(dns_cfg) = &cfg.dns else {
        return Ok(None);
    };
    let Some(fip) = dns_cfg.effective_fakeip_config() else {
        return Ok(None);
    };
    Ok(Some(Arc::new(FakeIpPool::from_config(&fip)?)))
}

async fn cmd_run(cfg: Config) -> Result<()> {
    if let Some(log_cfg) = &cfg.log {
        init_logger(&log_cfg.level, log_cfg.disabled);
    } else {
        init_logger("info", false);
    }

    let fakeip = build_fakeip_pool(&cfg)?;

    let router = Arc::new(Router::from_config(&cfg, fakeip.clone())?);
    let outbounds = OutboundRegistry::from_config(&cfg)?;
    let stats = StatsRegistry::new();

    let mut bg_tasks = Vec::new();
    let default_mark = cfg.route.as_ref().and_then(|r| r.default_mark);
    let has_hijack_dns = cfg.route.as_ref().is_some_and(|r| {
        r.rules.iter().any(|rule| {
            rule.action
                .as_deref()
                .map(str::trim)
                .is_some_and(|a| a.eq_ignore_ascii_case("hijack-dns"))
        })
    });
    let dns: Option<Arc<DnsServer>> = if let Some(dns_cfg) = &cfg.dns {
        let ob_lookup: Arc<dyn OutboundLookup> = Arc::clone(&outbounds) as Arc<dyn OutboundLookup>;
        let srv = Arc::new(DnsServer::from_config_with_deps(
            dns_cfg,
            fakeip,
            default_mark,
            router.rule_sets(),
            Some(Arc::downgrade(&ob_lookup)),
        )?);
        // Attach pure-Rust DomainResolver BEFORE starting background probes so `urltest`/`fallback`
        // and all outbounds honor `domain_resolver` / `default_domain_resolver` from the first probe.
        outbounds.set_domain_resolver(Arc::clone(&srv) as Arc<dyn DomainResolver>);
        if srv.has_listener() {
            let srv_run = Arc::clone(&srv);
            bg_tasks.push(tokio::spawn(async move {
                if let Err(e) = srv_run.run().await {
                    log::error!("DNS server stopped: {e:#}");
                }
            }));
        }
        Some(srv)
    } else if has_hijack_dns {
        // Do NOT hijack outbound DNS to hardcoded 1.1.1.1 when `cfg.dns` is omitted;
        // outbounds keep using pure-Rust `/etc/resolv.conf` resolution.
        Some(Arc::new(DnsServer::default_for_hijack(
            fakeip,
            default_mark,
        )))
    } else {
        None
    };

    // Start background health probes for urltest/fallback groups after DNS resolver is wired
    bg_tasks.extend(outbounds.start_background_tasks());
    bg_tasks.extend(spawn_remote_ruleset_updaters(
        &cfg,
        Arc::clone(&outbounds),
        Arc::clone(&router),
    ));

    // Start Clash REST API if configured
    if let Some(exp) = &cfg.experimental
        && let Some(clash_cfg) = &exp.clash_api
    {
        let state = Arc::new(ClashApiState::new(
            format!("awgm-core {VERSION}"),
            clash_cfg.secret.clone(),
            Arc::clone(&outbounds),
            Arc::clone(&router),
            Arc::clone(&stats),
            log_broadcaster().clone(),
        ));
        if let Some(api_srv) = ClashApiServer::from_config(clash_cfg, state)? {
            bg_tasks.push(tokio::spawn(async move {
                if let Err(e) = api_srv.run().await {
                    log::error!("Clash API stopped: {e:#}");
                }
            }));
        }
    }

    // Collect our own TUN interface names so the rtnetlink WAN monitor never self-triggers on them.
    let mut ignored_ifnames: Vec<String> = cfg
        .inbounds
        .iter()
        .filter(|ib| ib.inbound_type == "tun")
        .map(|ib| {
            ib.interface_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_TUN_INTERFACE_NAME)
                .to_string()
        })
        .collect();
    if let Some(mux_cfg) = &cfg.tun_mux {
        for ch in &mux_cfg.channels {
            let dev = ch.interface_name.trim();
            if !dev.is_empty() && !ignored_ifnames.iter().any(|x| x == dev) {
                ignored_ifnames.push(dev.to_string());
            }
        }
    }

    // Start all inbounds
    let rt = Arc::new(InboundRuntime {
        router,
        outbounds: Arc::clone(&outbounds),
        stats,
        dns: dns.clone(),
    });
    let mut inbound_handles = start_inbounds(&cfg.inbounds, Arc::clone(&rt))?;

    // Start Mode 2 multi-TUN channels (`tun_mux`) if configured
    if let Some(mux_cfg) = cfg.tun_mux.clone() {
        let emitter = Arc::new(FircEmitter::new(mux_cfg.firc_events));
        let emit_cb: Arc<dyn Fn(&FircEvent) + Send + Sync> = Arc::new(move |ev: &FircEvent| {
            emitter.emit(ev);
        });
        let mux_handles = run_tun_mux(mux_cfg, Arc::clone(&rt), Some(emit_cb)).await?;
        inbound_handles.extend(mux_handles);
    }

    // Spawn zero-idle-CPU rtnetlink WAN monitor AFTER inbounds/TUNs are initialized.
    let ob_wan = Arc::clone(&outbounds);
    let dns_wan = dns.clone();
    if let Some(wan_handle) = netlink::spawn_netlink_wan_monitor(
        ignored_ifnames,
        Arc::new(move || {
            // Flush DNS cache & DoQ/DoH3 pools BEFORE waking outbounds so WireGuard/MASQUE
            // reconnects immediately resolve fresh IPs on the new WAN.
            if let Some(d) = &dns_wan {
                d.on_network_change();
            }
            ob_wan.notify_network_change();
        }),
    ) {
        bg_tasks.push(wan_handle);
    }

    log::info!(
        "awgm-core {VERSION} started ({} inbounds, {} outbounds, {} endpoints)",
        cfg.inbounds.len(),
        cfg.outbounds.len(),
        cfg.endpoints.len()
    );

    wait_for_shutdown_signal().await;
    log::info!("shutdown signal received, stopping awgm-core...");
    outbounds.flush_desync_caches();
    for h in inbound_handles {
        h.abort();
    }
    for h in bg_tasks {
        h.abort();
    }
    Ok(())
}

fn parse_ruleset_update_interval(raw: Option<&str>) -> std::time::Duration {
    use std::time::Duration;
    const DEFAULT_INTERVAL: Duration = Duration::from_secs(24 * 3600);
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_INTERVAL;
    };
    let parsed = if let Some(v) = s.strip_suffix('d') {
        v.trim()
            .parse::<u64>()
            .ok()
            .map(|d| Duration::from_secs(d.saturating_mul(86_400)))
    } else if let Some(v) = s.strip_suffix('h') {
        v.trim()
            .parse::<u64>()
            .ok()
            .map(|h| Duration::from_secs(h.saturating_mul(3600)))
    } else if let Some(v) = s.strip_suffix('m') {
        v.trim()
            .parse::<u64>()
            .ok()
            .map(|m| Duration::from_secs(m.saturating_mul(60)))
    } else if let Some(v) = s.strip_suffix('s') {
        v.trim().parse::<u64>().ok().map(Duration::from_secs)
    } else {
        s.parse::<u64>().ok().map(Duration::from_secs)
    };
    parsed
        .unwrap_or(DEFAULT_INTERVAL)
        .clamp(Duration::from_secs(300), Duration::from_secs(7 * 86_400))
}

fn spawn_remote_ruleset_updaters(
    cfg: &Config,
    outbounds: Arc<OutboundRegistry>,
    router: Arc<Router>,
) -> Vec<tokio::task::JoinHandle<()>> {
    use std::time::Duration;
    let Some(route) = &cfg.route else {
        return Vec::new();
    };
    let mut handles = Vec::new();
    for rs in &route.rule_set {
        if !rs.source_type.eq_ignore_ascii_case("remote") {
            continue;
        }
        let Some(url) = rs
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            continue;
        };
        let tag = rs.tag.clone();
        let format = rs.format.clone();
        let cache_path = rs
            .path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let detour_tag = rs
            .download_detour
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let interval = parse_ruleset_update_interval(rs.update_interval.as_deref());
        let had_cache = cache_path
            .as_deref()
            .is_some_and(|p| std::path::Path::new(p).exists());
        let outbounds_c = Arc::clone(&outbounds);
        let router_c = Arc::clone(&router);
        handles.push(tokio::spawn(async move {
            let initial_delay = if had_cache {
                Duration::from_secs(15)
            } else {
                Duration::from_secs(1)
            };
            tokio::time::sleep(initial_delay).await;
            loop {
                let ob = detour_tag
                    .as_deref()
                    .and_then(|t| outbounds_c.get(t))
                    .or_else(|| outbounds_c.get("direct"))
                    .or_else(|| outbounds_c.get(router_c.final_outbound()));
                let Some(ob) = ob else {
                    log::warn!(
                        "remote rule_set '{tag}': no outbound available for download; retrying later"
                    );
                    tokio::time::sleep(Duration::from_secs(300)).await;
                    continue;
                };
                match awgm_outbound::fetch_http_bytes_via_outbound(
                    ob,
                    &url,
                    16 * 1024 * 1024,
                    Duration::from_secs(20),
                )
                .await
                {
                    Ok(bytes) => {
                        let byte_len = bytes.len();
                        let fmt_c = format.clone();
                        let cache_c = cache_path.clone();
                        let tag_c = tag.clone();
                        let parse_res = tokio::task::spawn_blocking(move || {
                            let parsed = awgm_router::ruleset::RuleSetData::from_bytes(
                                &bytes,
                                &fmt_c,
                                cache_c.as_deref(),
                                &tag_c,
                            )?;
                            if let Some(ref p) = cache_c {
                                let path = std::path::Path::new(p);
                                if let Some(parent) = path.parent()
                                    && !parent.as_os_str().is_empty()
                                {
                                    let _ = std::fs::create_dir_all(parent);
                                }
                                let tmp = format!("{p}.tmp");
                                if let Err(e) = std::fs::write(&tmp, &bytes) {
                                    let _ = std::fs::remove_file(&tmp);
                                    log::warn!(
                                        "remote rule_set '{tag_c}' cache write '{tmp}' failed: {e}"
                                    );
                                } else if let Err(e) = std::fs::rename(&tmp, path) {
                                    let _ = std::fs::remove_file(&tmp);
                                    log::warn!(
                                        "remote rule_set '{tag_c}' cache rename '{tmp}' -> '{p}' failed: {e}"
                                    );
                                }
                            }
                            Ok::<awgm_router::ruleset::RuleSetData, anyhow::Error>(parsed)
                        })
                        .await;
                        match parse_res {
                            Ok(Ok(parsed)) => {
                                router_c.update_rule_set(tag.clone(), parsed);
                                log::info!(
                                    "remote rule_set '{tag}' updated ({byte_len} bytes from {url})"
                                );
                                tokio::time::sleep(interval).await;
                            }
                            Ok(Err(e)) => {
                                log::warn!("remote rule_set '{tag}' parse failed: {e:#}");
                                tokio::time::sleep(Duration::from_secs(300)).await;
                            }
                            Err(e) => {
                                log::warn!("remote rule_set '{tag}' parse worker panicked: {e}");
                                tokio::time::sleep(Duration::from_secs(300)).await;
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!("remote rule_set '{tag}' download from {url} failed: {e:#}");
                        tokio::time::sleep(Duration::from_secs(300)).await;
                    }
                }
            }
        }));
    }
    handles
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn is_direct_warpscout_invocation(argv0: &str) -> bool {
    std::path::Path::new(argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().contains("warpscout"))
}

fn is_direct_firc_worker_invocation(argv0: &str, args: &[String]) -> bool {
    let invoked_as_tunvless = std::path::Path::new(argv0)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().contains("tunvless"));
    invoked_as_tunvless
        || args
            .first()
            .is_some_and(|a| a == "--control" || a == "--probe")
}

fn main() -> Result<()> {
    let argv0 = std::env::args().next().unwrap_or_default();
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Drop-in `awgm-warpscout` symlink mode: enter `scout` directly when argv[0] basename
    // contains `warpscout` (preserving exact exit codes 0/1/2/3 and stdin/stdout NDJSON).
    #[cfg(feature = "scout")]
    if is_direct_warpscout_invocation(&argv0) {
        let code = scout_cmd::cmd_scout_sync(&args);
        std::process::exit(code.as_i32());
    }
    #[cfg(not(feature = "scout"))]
    if is_direct_warpscout_invocation(&argv0) {
        bail!("scout is disabled in this 'lite' build of awgm-core");
    }

    // Handle `desync <profiles|check|probe>` BEFORE `is_direct_firc_worker_invocation` so both
    // `awgm-core desync ...` and `tunvless desync ...` (symlink / FIRC_TUNVLESS_BIN) work identically.
    if args.first().is_some_and(|a| a == "desync") {
        #[cfg(feature = "desync")]
        {
            let code = desync_cmd::cmd_desync_sync(&args[1..]);
            if code != 0 {
                std::process::exit(code);
            }
            return Ok(());
        }
        #[cfg(not(feature = "desync"))]
        {
            bail!("'desync' subcommand is disabled in this 'lite' build of awgm-core");
        }
    }

    // Drop-in `tunvless` symlink / `FIRC_TUNVLESS_BIN` mode: enter `firc-worker` when
    // argv[0] basename contains `tunvless`, or when fircd passes `--control` / `--probe`
    // directly as the first argument (without intercepting `awgm-core firc-worker --control`).
    if is_direct_firc_worker_invocation(&argv0, &args) {
        init_logger("warn", false);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        return rt.block_on(firc_worker::run_firc_worker(&args, VERSION));
    }

    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        print_usage();
        return Ok(());
    }

    match args[0].as_str() {
        "autolist" => {
            init_logger("info", false);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(autolist_cmd::run_autolist_cmd(&args[1..], VERSION))
        }
        "ipset" => ipset_nl::cmd_ipset_sync(&args[1..]),
        "firc-worker" => {
            init_logger("warn", false);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(firc_worker::run_firc_worker(&args[1..], VERSION))
        }
        "version" | "-v" | "--version" => {
            cmd_version(&args[1..]);
            Ok(())
        }
        "generate" => cmd_generate(&args[1..]),
        "rule-set" => cmd_rule_set(&args[1..]),
        "check" => {
            let cfg = load_config_from_args(&args[1..])?;
            let fakeip = build_fakeip_pool(&cfg)?;
            let router = Router::from_config(&cfg, fakeip.clone())?;
            let outbounds = OutboundRegistry::from_config(&cfg)?;
            if let Some(dns_cfg) = &cfg.dns {
                let default_mark = cfg.route.as_ref().and_then(|r| r.default_mark);
                let ob_lookup: Arc<dyn OutboundLookup> =
                    Arc::clone(&outbounds) as Arc<dyn OutboundLookup>;
                let srv = Arc::new(DnsServer::from_config_with_deps(
                    dns_cfg,
                    fakeip,
                    default_mark,
                    router.rule_sets(),
                    Some(Arc::downgrade(&ob_lookup)),
                )?);
                outbounds.set_domain_resolver(srv as Arc<dyn DomainResolver>);
            }
            for ib in &cfg.inbounds {
                let kind = ib.inbound_type.trim().to_ascii_lowercase();
                match kind.as_str() {
                    "socks" | "http" | "mixed" | "tproxy" | "redirect" => {
                        let port = ib.listen_port.ok_or_else(|| {
                            anyhow::anyhow!(
                                "inbound '{}' (type '{kind}') missing listen_port",
                                ib.tag
                            )
                        })?;
                        if port == 0 {
                            anyhow::bail!(
                                "inbound '{}' (type '{kind}') listen_port cannot be 0",
                                ib.tag
                            );
                        }
                        if let Some(host) = ib
                            .listen
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let clean = host.trim_start_matches('[').trim_end_matches(']');
                            clean.parse::<std::net::IpAddr>().with_context(|| {
                                format!("inbound '{}' invalid listen address '{host}'", ib.tag)
                            })?;
                        }
                    }
                    "tun" | "direct" => {}
                    other => {
                        anyhow::bail!("inbound '{}' has unsupported type '{other}'", ib.tag);
                    }
                }
            }
            if let Some(exp) = &cfg.experimental
                && let Some(clash_cfg) = &exp.clash_api
                && let Some(ctrl) = clash_cfg
                    .external_controller
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let addr_str = if ctrl.starts_with(':') {
                    format!("127.0.0.1{ctrl}")
                } else {
                    ctrl.to_string()
                };
                addr_str.parse::<std::net::SocketAddr>().with_context(|| {
                    format!("invalid experimental.clash_api.external_controller '{ctrl}'")
                })?;
            }
            let rules_n = cfg.route.as_ref().map(|r| r.rules.len()).unwrap_or(0);
            println!(
                "OK: {} inbounds, {} outbounds, {} endpoints, {} route rules",
                cfg.inbounds.len(),
                cfg.outbounds.len(),
                cfg.endpoints.len(),
                rules_n
            );
            Ok(())
        }
        "probe-tls" => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(cmd_probe_tls(&args[1..]))
        }
        "run" => {
            let cfg = load_config_from_args(&args[1..])?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(cmd_run(cfg))
        }
        "tun-mux" => {
            let cfg = load_config_from_args(&args[1..])?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(cmd_run(cfg))
        }
        #[cfg(feature = "servers")]
        "servers" => servers_cmd::cmd_servers_sync(&args[1..], VERSION),
        #[cfg(not(feature = "servers"))]
        "servers" => bail!("'servers' subcommand is disabled in this 'lite' build of awgm-core"),
        #[cfg(feature = "scout")]
        "scout" => {
            let code = scout_cmd::cmd_scout_sync(&args[1..]);
            if code != awgm_scout::ScoutExitCode::Ok {
                std::process::exit(code.as_i32());
            }
            Ok(())
        }
        #[cfg(not(feature = "scout"))]
        "scout" => bail!("'scout' subcommand is disabled in this 'lite' build of awgm-core"),
        other => {
            print_usage();
            bail!("unknown subcommand '{other}'");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_config_directory_in_sorted_order_ignoring_non_json() {
        let dir = std::env::temp_dir().join(format!("awgm-cfgd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("disabled")).unwrap();
        std::fs::write(
            dir.join("00-base.json"),
            r#"{"log":{"level":"info"},"dns":{"servers":[{"tag":"b","type":"udp","server":"1.1.1.1"}]},"outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("15-awg.json"),
            r#"{"dns":{"servers":[{"tag":"awg-dns","type":"udp","server":"1.1.1.1","detour":"awg20"}]},"outbounds":[{"type":"direct","tag":"awg20","bind_interface":"nwg0","domain_resolver":{"server":"awg-dns"}}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("99-defaults.json"),
            r#"{"dns":{"strategy":"prefer_ipv4","servers":null},"inbounds":null,"experimental":{"clash_api":{"secret":"tok"}},"route":{"default_domain_resolver":{"server":"b"}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("01-clash.json"),
            r#"{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}"#,
        )
        .unwrap();
        std::fs::write(dir.join("10-tunnels.json.bak"), "not json").unwrap();
        std::fs::write(
            dir.join("disabled").join("99-ignored.json"),
            r#"{"outbounds":[{"type":"direct","tag":"should-not-load"}]}"#,
        )
        .unwrap();

        // Flag parsing rejects empty values and flag-as-value
        assert!(parse_config_sources(&["--config=".to_string()]).is_err());
        assert!(parse_config_sources(&["-c".to_string(), "-C".to_string()]).is_err());

        let args = vec!["-C".to_string(), dir.to_string_lossy().into_owned()];
        let cfg = load_config_from_args(&args).unwrap();
        assert_eq!(cfg.outbounds.len(), 2);
        assert_eq!(cfg.outbounds[1].tag, "awg20");
        assert_eq!(
            cfg.outbounds[1]
                .domain_resolver
                .as_ref()
                .and_then(|r| r.server()),
            Some("awg-dns")
        );
        let dns = cfg.dns.as_ref().unwrap();
        assert_eq!(dns.servers.len(), 2);
        assert_eq!(dns.strategy.as_deref(), Some("prefer_ipv4"));
        let clash = cfg
            .experimental
            .as_ref()
            .unwrap()
            .clash_api
            .as_ref()
            .unwrap();
        assert_eq!(clash.external_controller.as_deref(), Some("127.0.0.1:9090"));
        assert_eq!(clash.secret.as_deref(), Some("tok"));
        assert_eq!(
            cfg.route
                .as_ref()
                .and_then(|r| r.default_domain_resolver.as_ref())
                .and_then(|r| r.server()),
            Some("b")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strips_null_placeholders_in_single_file_and_nested_first_fragment() {
        let dir = std::env::temp_dir().join(format!("awgm-cfgd-null-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("00-only.json"),
            r#"{
                "inbounds": [{"type": "socks", "tag": "s-in", "listen": "127.0.0.1", "listen_port": 1080, "users": null}],
                "outbounds": [{"type": "direct", "tag": "direct", "outbounds": null, "tls": {"enabled": false, "alpn": null}}],
                "dns": {
                    "servers": [{"tag": "local", "type": "udp", "server": "1.1.1.1"}],
                    "fakeip": {"enabled": false, "inet4_range": null}
                },
                "route": {
                    "rules": [
                        {"type": "logical", "mode": "or", "rules": [{"domain": null, "port": [443]}], "outbound": "direct"}
                    ]
                },
                "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090", "secret": null}}
            }"#,
        )
        .unwrap();

        let args = vec!["-C".to_string(), dir.to_string_lossy().into_owned()];
        let cfg = load_config_from_args(&args).unwrap();
        assert_eq!(cfg.inbounds.len(), 1);
        assert_eq!(cfg.outbounds.len(), 1);
        assert_eq!(cfg.route.as_ref().unwrap().rules.len(), 1);
        let fakeip = cfg.dns.as_ref().unwrap().fakeip.as_ref().unwrap();
        assert!(!fakeip.enabled);
        assert_eq!(fakeip.inet4_range, "198.18.0.0/15");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merges_endpoints_from_config_d_like_awg_manager_16_awg3_json() {
        let dir = std::env::temp_dir().join(format!("awgm-cfgd-ep-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (priv_k, pub_k) = awgm_crypto::generate_wg_keypair();
        let (_, hpk) = awgm_crypto::generate_wg_keypair();
        std::fs::write(
            dir.join("00-base.json"),
            r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("16-awg3.json"),
            format!(
                r#"{{"endpoints":[{{"type":"awg","tag":"awg-amsterdam","address":["10.10.0.2/32"],"private_key":"{priv_k}","s1":12,"s2":12,"s3":12,"s4":12,"header_protection_key":"{hpk}","random_trailers":true,"disable_cookies":true,"useIntegratedTun":false,"peers":[{{"address":"1.2.3.4","port":51820,"public_key":"{pub_k}","allowed_ips":["0.0.0.0/0"]}}]}}]}}"#
            ),
        )
        .unwrap();
        std::fs::write(
            dir.join("17-masque.json"),
            r#"{"endpoints":[{"type":"masque","tag":"warp-h3","endpoint_v4":"162.159.198.1","ipv4":"172.16.0.2","transport":"h3"}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("20-route.json"),
            r#"{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["awg-amsterdam","warp-h3","direct"]}],"route":{"final":"proxy"}}"#,
        )
        .unwrap();

        let args = vec!["-C".to_string(), dir.to_string_lossy().into_owned()];
        let cfg = load_config_from_args(&args).unwrap();
        assert_eq!(cfg.endpoints.len(), 2);
        let reg = OutboundRegistry::from_config(&cfg).unwrap();
        assert_eq!(reg.get("awg-amsterdam").unwrap().kind(), "AmneziaWG");
        assert_eq!(reg.get("warp-h3").unwrap().kind(), "MASQUE-H3");
        assert!(reg.get("awg-amsterdam").unwrap().supports_udp());
        assert!(reg.get("warp-h3").unwrap().supports_udp());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merges_dns_and_route_scalars_first_file_wins_like_singbox() {
        let dir = std::env::temp_dir().join(format!("awgm-cfgd-ffw-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("00-base.json"),
            r#"{"dns":{"servers":[{"tag":"dns-bootstrap","type":"udp","server":"1.1.1.1"}]},"outbounds":[{"type":"direct","tag":"direct"}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("21-fakeip.json"),
            r#"{"dns":{"servers":[{"tag":"real","type":"udp","server":"8.8.8.8"}],"final":"real","strategy":"ipv4_only"},"route":{"default_domain_resolver":{"server":"real"},"final":"direct"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("99-defaults.json"),
            r#"{"dns":{"strategy":"prefer_ipv4"},"route":{"default_domain_resolver":{"server":"dns-bootstrap"}}}"#,
        )
        .unwrap();

        let args = vec!["-C".to_string(), dir.to_string_lossy().into_owned()];
        let cfg = load_config_from_args(&args).unwrap();
        assert_eq!(
            cfg.dns.as_ref().unwrap().strategy.as_deref(),
            Some("ipv4_only")
        );
        assert_eq!(
            cfg.dns.as_ref().unwrap().final_server.as_deref(),
            Some("real")
        );
        assert_eq!(
            cfg.route
                .as_ref()
                .and_then(|r| r.default_domain_resolver.as_ref())
                .and_then(|r| r.server()),
            Some("real")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_firc_worker_dispatch_handles_control_probe_and_subcommand() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        assert!(is_direct_firc_worker_invocation(
            "/opt/sbin/tunvless",
            &s(&["--control", "-d", "tunvless0"])
        ));
        assert!(is_direct_firc_worker_invocation(
            "/opt/bin/awgm-core",
            &s(&["--control", "-d", "tunvless0"])
        ));
        assert!(is_direct_firc_worker_invocation(
            "/opt/bin/awgm-core",
            &s(&["--probe", "-t", "5", "-"])
        ));
        assert!(!is_direct_firc_worker_invocation(
            "/opt/bin/awgm-core",
            &s(&["firc-worker", "--control", "-d", "tunvless0"])
        ));
        assert!(!is_direct_firc_worker_invocation(
            "/opt/bin/awgm-core",
            &s(&["run", "-C", "/opt/etc/awg-manager/singbox/config.d"])
        ));
    }

    #[test]
    fn direct_warpscout_dispatch_matches_symlink_basenames() {
        assert!(is_direct_warpscout_invocation("/opt/sbin/awgm-warpscout"));
        assert!(is_direct_warpscout_invocation("awgm-warpscout.exe"));
        assert!(is_direct_warpscout_invocation("warpscout"));
        assert!(!is_direct_warpscout_invocation("/opt/bin/awgm-core"));
        assert!(!is_direct_warpscout_invocation("/opt/sbin/tunvless"));
    }

    #[test]
    fn merges_top_level_http_clients_by_concatenation() {
        let mut base = Map::new();
        merge_config_object(
            &mut base,
            serde_json::from_str(r#"{"http_clients":[{"tag":"c1"}]}"#).unwrap(),
        );
        merge_config_object(
            &mut base,
            serde_json::from_str(r#"{"http_clients":[{"tag":"c2"}]}"#).unwrap(),
        );
        let arr = base.get("http_clients").and_then(Value::as_array).unwrap();
        assert_eq!(arr.len(), 2);
    }
}
