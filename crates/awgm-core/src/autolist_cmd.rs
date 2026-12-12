use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};

use awgm_outbound::direct::{DialOptions, dial_tcp_with_opts, resolve_target_with_opts};
use awgm_proto::TargetAddr;
use awgm_router::autolist::{
    AutolistConfig, AutolistEngine, DpiFailureKind, FailureOutcome, SuccessOutcome, is_bogon_ip,
    normalize_and_validate_domain, unwrap_v4_mapped,
};

const DEFAULT_LISTEN: &str = "127.0.0.1:2226";
const DEFAULT_PROBE_PORT: u16 = 443;
const DEFAULT_PROBE_TIMEOUT_MS: u64 = 5_000;
const MIN_PROBE_TIMEOUT_MS: u64 = 200;
const MAX_PROBE_TIMEOUT_MS: u64 = 30_000;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_HTTP_CONNS: usize = 64;
const DEFAULT_LIST_LIMIT: usize = 128;
const MAX_BATCH_IDS: usize = 256;
const MAX_RECHECK_IDS: usize = 32;
const RECHECK_CONCURRENCY: usize = 8;
const RECHECK_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

static ATOMIC_SAVE_SEQ: AtomicUsize = AtomicUsize::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeVerdict {
    Ok,
    TlsAlert,
    TcpRstAfterClientHello,
    TlsTimeoutOrStall,
    IspHttpRedirect,
    DnsPoisoning,
    DnsError,
    ConnectRefused,
    ConnectTimeout,
    ConnectError,
    PeerClosed,
    Timeout,
    InvalidTarget,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpiProbeReport {
    pub domain: String,
    pub port: u16,
    pub verdict: ProbeVerdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpi_failure: Option<DpiFailureKind>,
    pub reachable: bool,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_ips: Vec<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub port: u16,
    pub timeout: Duration,
    pub bind_interface: Option<String>,
    pub routing_mark: Option<u32>,
    pub early_rst_max_ms: u64,
    pub tls_stall_min_ms: u64,
    pub extra_poison_cidrs: Vec<IpNet>,
    pub allow_private_ips: bool,
    pub connect_override: Option<SocketAddr>,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            port: DEFAULT_PROBE_PORT,
            timeout: Duration::from_millis(DEFAULT_PROBE_TIMEOUT_MS),
            bind_interface: None,
            routing_mark: None,
            early_rst_max_ms: 5_000,
            tls_stall_min_ms: 1_500,
            extra_poison_cidrs: Vec::new(),
            allow_private_ips: false,
            connect_override: None,
        }
    }
}

fn parse_extra_poison_cidrs(raw: &[String]) -> Vec<IpNet> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let t = s.trim();
        if let Ok(net) = t.parse::<IpNet>() {
            match net {
                IpNet::V6(v6net) if v6net.prefix_len() >= 96 => {
                    if let Some(v4) = v6net.network().to_ipv4_mapped()
                        && let Ok(v4net) = ipnet::Ipv4Net::new(v4, v6net.prefix_len() - 96)
                    {
                        out.push(IpNet::V4(v4net));
                        continue;
                    }
                    out.push(IpNet::V6(v6net));
                }
                other => out.push(other),
            }
        } else if let Ok(ip) = t.parse::<IpAddr>() {
            out.push(IpNet::from(unwrap_v4_mapped(ip)));
        }
    }
    out
}

/// Entrypoint for `awgm-core autolist <serve|probe|check>`.
pub async fn run_autolist_cmd(args: &[String], version: &str) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    match sub {
        "serve" | "run" => cmd_serve(rest, version).await,
        "probe" => cmd_probe(rest).await,
        "check" => cmd_check(rest),
        "" | "-h" | "--help" | "help" => {
            print_autolist_usage();
            Ok(())
        }
        other => {
            print_autolist_usage();
            bail!("unknown autolist subcommand '{other}'");
        }
    }
}

fn print_autolist_usage() {
    println!(
        "USAGE:\n\
         \tawgm-core autolist serve [--listen 127.0.0.1:2226] [--config <autolist.json>] [--state <state.json>]\n\
         \tawgm-core autolist probe <domain> [--port 443] [--timeout 5000ms] [--bind-interface <dev>] [--mark <fwmark>] [--json]\n\
         \tawgm-core autolist check -c <autolist.json>"
    );
}

/// Validates that the autolist HTTP listener binds strictly to a loopback address
/// (`127.0.0.1`, `[::1]`, or `localhost`) on a non-zero port.
pub fn validate_loopback_listen(raw: &str) -> Result<SocketAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("autolist --listen address cannot be empty");
    }
    let normalized = if let Some((host, port_str)) = trimmed.split_once(':')
        && host.eq_ignore_ascii_case("localhost")
    {
        format!("127.0.0.1:{port_str}")
    } else {
        trimmed.to_string()
    };
    let addr: SocketAddr = normalized
        .parse()
        .with_context(|| format!("invalid autolist --listen socket address '{trimmed}'"))?;
    if !addr.ip().is_loopback() {
        bail!(
            "refusing to bind autolist API to non-loopback address '{}' (use 127.0.0.1:<port> or [::1]:<port>)",
            addr.ip()
        );
    }
    if addr.port() == 0 {
        bail!("autolist --listen port must be non-zero");
    }
    Ok(addr)
}

fn parse_duration_ms(raw: &str) -> Result<Duration> {
    let t = raw.trim();
    if t.is_empty() {
        bail!("duration cannot be empty");
    }
    let ms = if let Some(s) = t.strip_suffix("ms") {
        s.trim()
            .parse::<u64>()
            .with_context(|| format!("invalid milliseconds duration '{raw}'"))?
    } else if let Some(s) = t.strip_suffix('s') {
        let secs = s
            .trim()
            .parse::<u64>()
            .with_context(|| format!("invalid seconds duration '{raw}'"))?;
        secs.saturating_mul(1000)
    } else {
        t.parse::<u64>()
            .with_context(|| format!("invalid duration '{raw}' (use e.g. 5000ms or 5s)"))?
    };
    Ok(Duration::from_millis(
        ms.clamp(MIN_PROBE_TIMEOUT_MS, MAX_PROBE_TIMEOUT_MS),
    ))
}

fn parse_fwmark(raw: &str) -> Result<u32> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).with_context(|| format!("invalid hex fwmark '{raw}'"))
    } else {
        t.parse::<u32>()
            .with_context(|| format!("invalid fwmark '{raw}'"))
    }
}

const MAX_CONFIG_FILE_BYTES: u64 = 256 * 1024;
const MAX_STATE_FILE_BYTES: u64 = awgm_router::autolist::MAX_AUTOLIST_SNAPSHOT_BYTES as u64;

fn read_file_to_string_bounded(path: &Path, max_bytes: u64) -> Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        bail!(
            "file '{}' exceeds maximum size of {} bytes",
            path.display(),
            max_bytes
        );
    }
    String::from_utf8(buf).with_context(|| format!("file '{}' is not valid UTF-8", path.display()))
}

fn parse_autolist_config_file(path: &Path) -> Result<AutolistConfig> {
    let raw = read_file_to_string_bounded(path, MAX_CONFIG_FILE_BYTES)
        .with_context(|| format!("read autolist config '{}'", path.display()))?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let cfg: AutolistConfig = serde_json::from_str(trimmed)
        .with_context(|| format!("parse autolist config '{}'", path.display()))?;
    // Validate via AutolistEngine::try_new so all bounds/CIDRs/suffixes are verified.
    let _ = AutolistEngine::try_new(cfg.clone())
        .with_context(|| format!("validate autolist config '{}'", path.display()))?;
    Ok(cfg)
}

fn cmd_check(args: &[String]) -> Result<()> {
    let mut cfg_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--config" => {
                let Some(v) = args.get(i + 1) else {
                    bail!("flag '{}' requires a file path", args[i]);
                };
                cfg_path = Some(PathBuf::from(v));
                i += 2;
            }
            s if s.starts_with("--config=") => {
                cfg_path = Some(PathBuf::from(&s["--config=".len()..]));
                i += 1;
            }
            other => bail!("autolist check: unknown argument '{other}'"),
        }
    }
    let Some(path) = cfg_path else {
        bail!("usage: awgm-core autolist check -c <autolist.json>");
    };
    let cfg = parse_autolist_config_file(&path)?;
    println!(
        "OK: autolist enabled={} target_outbound={} failure_threshold={} auto_ttl_secs={}",
        cfg.enabled, cfg.target_outbound, cfg.failure_threshold, cfg.auto_ttl_secs
    );
    Ok(())
}

/// Builds a minimal RFC 8446 / RFC 5246 TLS 1.3 + 1.2 ClientHello with SNI, ALPN `http/1.1`,
/// and an X25519 key share for zero-dependency active DPI probing.
pub fn build_probe_tls_client_hello(sni: &str) -> Result<Vec<u8>> {
    let domain = normalize_and_validate_domain(sni)?;
    let sni_bytes = domain.as_bytes();
    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut key_share_pub = [0u8; 32];
    awgm_crypto::random_bytes(&mut random)?;
    awgm_crypto::random_bytes(&mut session_id)?;
    awgm_crypto::random_bytes(&mut key_share_pub)?;
    // Clamp X25519 high bit so the random bytes look like a valid u-coordinate.
    key_share_pub[31] &= 0x7f;

    let mut exts = Vec::with_capacity(128 + sni_bytes.len());

    // 1. server_name (0x0000)
    let sni_list_len = 3 + sni_bytes.len();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((sni_list_len + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // 2. supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    // 3. ec_point_formats (0x000b): uncompressed (0)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // 4. application_layer_protocol_negotiation (0x0010): "http/1.1"
    let alpn = b"http/1.1";
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&((alpn.len() + 3) as u16).to_be_bytes());
    exts.extend_from_slice(&((alpn.len() + 1) as u16).to_be_bytes());
    exts.push(alpn.len() as u8);
    exts.extend_from_slice(alpn);

    // 5. signature_algorithms (0x000d)
    let sigalgs: &[u8] = &[
        0x04, 0x03, // ecdsa_secp256r1_sha256
        0x08, 0x04, // rsa_pss_rsae_sha256
        0x04, 0x01, // rsa_pkcs1_sha256
        0x05, 0x03, // ecdsa_secp384r1_sha384
        0x08, 0x05, // rsa_pss_rsae_sha384
        0x05, 0x01, // rsa_pkcs1_sha384
        0x08, 0x06, // rsa_pss_rsae_sha512
        0x06, 0x01, // rsa_pkcs1_sha512
    ];
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&((sigalgs.len() + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&(sigalgs.len() as u16).to_be_bytes());
    exts.extend_from_slice(sigalgs);

    // 6. supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    // 7. key_share (0x0033): x25519 (0x001d) + 32-byte key
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&38u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(&key_share_pub);

    let ciphers: &[u8] = &[
        0x13, 0x01, // TLS_AES_128_GCM_SHA256
        0x13, 0x02, // TLS_AES_256_GCM_SHA384
        0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xcc, 0xa9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xcc, 0xa8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    ];

    let mut body = Vec::with_capacity(96 + ciphers.len() + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(&session_id);
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(ciphers);
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut record = Vec::with_capacity(5 + rec_len);
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]); // record legacy version TLS 1.0
    record.extend_from_slice(&(rec_len as u16).to_be_bytes());
    record.push(0x01); // ClientHello
    record.push(((hs_len >> 16) & 0xff) as u8);
    record.push(((hs_len >> 8) & 0xff) as u8);
    record.push((hs_len & 0xff) as u8);
    record.extend_from_slice(&body);
    Ok(record)
}

fn format_tls_record_version(major: u8, minor: u8) -> String {
    match (major, minor) {
        (3, 1) => "TLS1.0".to_string(),
        (3, 2) => "TLS1.1".to_string(),
        (3, 3) => "TLS1.2/1.3".to_string(),
        (3, 4) => "TLS1.3".to_string(),
        _ => format!("0x{major:02x}{minor:02x}"),
    }
}

fn is_rst_io_error(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
    )
}

/// Performs an active pure-Rust DNS + TCP + TLS ClientHello DPI probe against `domain:port`.
/// Classifies ISP DNS poisoning, post-ClientHello TCP RST/EOF, blackhole TLS stalls, and HTTP
/// redirects on TLS ports with zero external binary (`curl`) dependencies.
pub async fn probe_domain_dpi(domain: &str, opts: &ProbeOptions) -> DpiProbeReport {
    let started = Instant::now();
    let norm = match normalize_and_validate_domain(domain) {
        Ok(d) => d,
        Err(e) => {
            return DpiProbeReport {
                domain: domain.trim().to_string(),
                port: opts.port,
                verdict: ProbeVerdict::InvalidTarget,
                dpi_failure: None,
                reachable: false,
                latency_ms: 0,
                resolved_ips: Vec::new(),
                connected_ip: None,
                tls_version: None,
                detail: Some(e.to_string()),
            };
        }
    };

    let mut dial_opts = DialOptions {
        bind_interface: opts.bind_interface.clone(),
        routing_mark: opts.routing_mark,
        connect_timeout: opts.timeout,
        ..Default::default()
    };

    let (resolved_ips, connect_target) = if let Some(sa) = opts.connect_override {
        let ip = unwrap_v4_mapped(sa.ip());
        if !opts.allow_private_ips && is_bogon_ip(ip) {
            return DpiProbeReport {
                domain: norm,
                port: opts.port,
                verdict: ProbeVerdict::InvalidTarget,
                dpi_failure: None,
                reachable: false,
                latency_ms: started.elapsed().as_millis() as u64,
                resolved_ips: vec![ip],
                connected_ip: None,
                tls_version: None,
                detail: Some(format!("refusing to probe private/loopback IP '{ip}'")),
            };
        }
        (vec![ip], sa)
    } else {
        let target = TargetAddr::Domain(norm.clone(), opts.port);
        let addrs = match resolve_target_with_opts(&target, &dial_opts).await {
            Ok(a) if !a.is_empty() => a,
            Ok(_) => {
                return DpiProbeReport {
                    domain: norm,
                    port: opts.port,
                    verdict: ProbeVerdict::DnsError,
                    dpi_failure: None,
                    reachable: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    resolved_ips: Vec::new(),
                    connected_ip: None,
                    tls_version: None,
                    detail: Some("DNS returned no addresses".to_string()),
                };
            }
            Err(e) => {
                return DpiProbeReport {
                    domain: norm,
                    port: opts.port,
                    verdict: ProbeVerdict::DnsError,
                    dpi_failure: None,
                    reachable: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    resolved_ips: Vec::new(),
                    connected_ip: None,
                    tls_version: None,
                    detail: Some(format!("{e:#}")),
                };
            }
        };
        let ips: Vec<IpAddr> = addrs.iter().map(|a| unwrap_v4_mapped(a.ip())).collect();
        let poisoned = ips.iter().any(|ip| {
            (!opts.allow_private_ips && is_bogon_ip(*ip))
                || opts.extra_poison_cidrs.iter().any(|net| net.contains(ip))
        });
        if poisoned {
            return DpiProbeReport {
                domain: norm,
                port: opts.port,
                verdict: ProbeVerdict::DnsPoisoning,
                dpi_failure: Some(DpiFailureKind::DnsPoisoning),
                reachable: false,
                latency_ms: started.elapsed().as_millis() as u64,
                resolved_ips: ips,
                connected_ip: None,
                tls_version: None,
                detail: Some("DNS resolved public domain to bogon/private/stub IP".to_string()),
            };
        }
        (ips, addrs[0])
    };

    let connected_ip = unwrap_v4_mapped(connect_target.ip());
    let Some(tcp_rem) = opts
        .timeout
        .checked_sub(started.elapsed())
        .filter(|d| !d.is_zero())
    else {
        return DpiProbeReport {
            domain: norm,
            port: opts.port,
            verdict: ProbeVerdict::ConnectTimeout,
            dpi_failure: None,
            reachable: false,
            latency_ms: started.elapsed().as_millis() as u64,
            resolved_ips,
            connected_ip: Some(connected_ip),
            tls_version: None,
            detail: Some("probe timeout budget exhausted during DNS resolution".to_string()),
        };
    };
    dial_opts.connect_timeout = tcp_rem;

    let mut stream: TcpStream =
        match dial_tcp_with_opts(&TargetAddr::Ip(connect_target), &dial_opts).await {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("{e:#}");
                let verdict = if msg.to_ascii_lowercase().contains("timed out")
                    || msg.to_ascii_lowercase().contains("timeout")
                {
                    ProbeVerdict::ConnectTimeout
                } else if msg.to_ascii_lowercase().contains("refused") {
                    ProbeVerdict::ConnectRefused
                } else {
                    ProbeVerdict::ConnectError
                };
                return DpiProbeReport {
                    domain: norm,
                    port: opts.port,
                    verdict,
                    dpi_failure: None,
                    reachable: false,
                    latency_ms: started.elapsed().as_millis() as u64,
                    resolved_ips,
                    connected_ip: Some(connected_ip),
                    tls_version: None,
                    detail: Some(msg),
                };
            }
        };

    let ch = match build_probe_tls_client_hello(&norm) {
        Ok(c) => c,
        Err(e) => {
            return DpiProbeReport {
                domain: norm,
                port: opts.port,
                verdict: ProbeVerdict::InvalidTarget,
                dpi_failure: None,
                reachable: false,
                latency_ms: started.elapsed().as_millis() as u64,
                resolved_ips,
                connected_ip: Some(connected_ip),
                tls_version: None,
                detail: Some(e.to_string()),
            };
        }
    };

    let tls_start = Instant::now();
    let remaining = opts
        .timeout
        .checked_sub(started.elapsed())
        .unwrap_or(Duration::from_millis(200))
        .max(Duration::from_millis(200));

    match tokio::time::timeout(remaining, stream.write_all(&ch)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let elapsed_ms = tls_start.elapsed().as_millis() as u64;
            let (verdict, dpi_failure) =
                if is_rst_io_error(e.kind()) && elapsed_ms <= opts.early_rst_max_ms {
                    (
                        ProbeVerdict::TcpRstAfterClientHello,
                        Some(DpiFailureKind::TcpRstAfterClientHello),
                    )
                } else {
                    (ProbeVerdict::PeerClosed, None)
                };
            return DpiProbeReport {
                domain: norm,
                port: opts.port,
                verdict,
                dpi_failure,
                reachable: false,
                latency_ms: started.elapsed().as_millis() as u64,
                resolved_ips,
                connected_ip: Some(connected_ip),
                tls_version: None,
                detail: Some(format!(
                    "write ClientHello failed after {elapsed_ms}ms: {e}"
                )),
            };
        }
        Err(_) => {
            let elapsed_ms = tls_start.elapsed().as_millis() as u64;
            let (verdict, dpi_failure) = if elapsed_ms >= opts.tls_stall_min_ms {
                (
                    ProbeVerdict::TlsTimeoutOrStall,
                    Some(DpiFailureKind::TlsTimeoutOrStall),
                )
            } else {
                (ProbeVerdict::Timeout, None)
            };
            return DpiProbeReport {
                domain: norm,
                port: opts.port,
                verdict,
                dpi_failure,
                reachable: false,
                latency_ms: started.elapsed().as_millis() as u64,
                resolved_ips,
                connected_ip: Some(connected_ip),
                tls_version: None,
                detail: Some(format!("write ClientHello timed out after {elapsed_ms}ms")),
            };
        }
    }

    let read_rem = opts
        .timeout
        .checked_sub(started.elapsed())
        .unwrap_or(Duration::from_millis(200))
        .max(Duration::from_millis(200));
    let read_deadline = tokio::time::Instant::now() + read_rem;

    // Loop reads up to the 5-byte TLS record header so small-MSS or fragmented responses
    // (1..4 bytes in the first TCP segment) are never misclassified as non-TLS.
    let mut hdr = [0u8; 7];
    let mut filled = 0usize;
    let mut read_err: Option<std::io::Error> = None;
    let mut timed_out = false;
    while filled < 5 {
        match tokio::time::timeout_at(read_deadline, stream.read(&mut hdr[filled..])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                filled += n;
            }
            Ok(Err(e)) => {
                read_err = Some(e);
                break;
            }
            Err(_) => {
                timed_out = true;
                break;
            }
        }
    }

    // For TLS Alert records (0x15, version 0x0300..=0x0304), opportunistically read the 2-byte
    // alert level/description if it did not arrive in the first read.
    let is_valid_tls_ver = filled >= 5 && hdr[1] == 0x03 && hdr[2] <= 0x04;
    if is_valid_tls_ver && hdr[0] == 0x15 && filled < 7 {
        let alert_deadline =
            read_deadline.min(tokio::time::Instant::now() + Duration::from_millis(50));
        while filled < 7 {
            match tokio::time::timeout_at(alert_deadline, stream.read(&mut hdr[filled..])).await {
                Ok(Ok(n)) if n > 0 => filled += n,
                _ => break,
            }
        }
    }

    if filled >= 5 {
        if is_valid_tls_ver && hdr[0] == 0x16 {
            return DpiProbeReport {
                domain: norm,
                port: opts.port,
                verdict: ProbeVerdict::Ok,
                dpi_failure: None,
                reachable: true,
                latency_ms: started.elapsed().as_millis() as u64,
                resolved_ips,
                connected_ip: Some(connected_ip),
                tls_version: Some(format_tls_record_version(hdr[1], hdr[2])),
                detail: None,
            };
        }
        if is_valid_tls_ver && hdr[0] == 0x15 {
            let alert_detail = if filled >= 7 {
                format!("TLS alert level={} desc={}", hdr[5], hdr[6])
            } else {
                "TLS alert".to_string()
            };
            return DpiProbeReport {
                domain: norm,
                port: opts.port,
                verdict: ProbeVerdict::TlsAlert,
                dpi_failure: None,
                reachable: true,
                latency_ms: started.elapsed().as_millis() as u64,
                resolved_ips,
                connected_ip: Some(connected_ip),
                tls_version: Some(format_tls_record_version(hdr[1], hdr[2])),
                detail: Some(alert_detail),
            };
        }
        if hdr[..5].eq_ignore_ascii_case(b"HTTP/") {
            return DpiProbeReport {
                domain: norm,
                port: opts.port,
                verdict: ProbeVerdict::IspHttpRedirect,
                dpi_failure: Some(DpiFailureKind::TcpRstAfterClientHello),
                reachable: false,
                latency_ms: started.elapsed().as_millis() as u64,
                resolved_ips,
                connected_ip: Some(connected_ip),
                tls_version: None,
                detail: Some(
                    "plaintext HTTP response received on TLS port (ISP redirect)".to_string(),
                ),
            };
        }
        return DpiProbeReport {
            domain: norm,
            port: opts.port,
            verdict: ProbeVerdict::PeerClosed,
            dpi_failure: None,
            reachable: false,
            latency_ms: started.elapsed().as_millis() as u64,
            resolved_ips,
            connected_ip: Some(connected_ip),
            tls_version: None,
            detail: Some(format!("unexpected non-TLS response ({filled} bytes)")),
        };
    }

    let elapsed_ms = tls_start.elapsed().as_millis() as u64;
    if timed_out {
        let (verdict, dpi_failure) = if filled == 0 && elapsed_ms >= opts.tls_stall_min_ms {
            (
                ProbeVerdict::TlsTimeoutOrStall,
                Some(DpiFailureKind::TlsTimeoutOrStall),
            )
        } else {
            (ProbeVerdict::Timeout, None)
        };
        return DpiProbeReport {
            domain: norm,
            port: opts.port,
            verdict,
            dpi_failure,
            reachable: false,
            latency_ms: started.elapsed().as_millis() as u64,
            resolved_ips,
            connected_ip: Some(connected_ip),
            tls_version: None,
            detail: Some(format!(
                "no TLS ServerHello within {elapsed_ms}ms after ClientHello"
            )),
        };
    }

    if let Some(e) = read_err {
        let (verdict, dpi_failure) =
            if filled == 0 && is_rst_io_error(e.kind()) && elapsed_ms <= opts.early_rst_max_ms {
                (
                    ProbeVerdict::TcpRstAfterClientHello,
                    Some(DpiFailureKind::TcpRstAfterClientHello),
                )
            } else {
                (ProbeVerdict::PeerClosed, None)
            };
        return DpiProbeReport {
            domain: norm,
            port: opts.port,
            verdict,
            dpi_failure,
            reachable: false,
            latency_ms: started.elapsed().as_millis() as u64,
            resolved_ips,
            connected_ip: Some(connected_ip),
            tls_version: None,
            detail: Some(format!(
                "read after ClientHello failed after {elapsed_ms}ms: {e}"
            )),
        };
    }

    if filled == 0 {
        let (verdict, dpi_failure) = if elapsed_ms <= opts.early_rst_max_ms {
            (
                ProbeVerdict::TcpRstAfterClientHello,
                Some(DpiFailureKind::TcpRstAfterClientHello),
            )
        } else {
            (ProbeVerdict::PeerClosed, None)
        };
        return DpiProbeReport {
            domain: norm,
            port: opts.port,
            verdict,
            dpi_failure,
            reachable: false,
            latency_ms: started.elapsed().as_millis() as u64,
            resolved_ips,
            connected_ip: Some(connected_ip),
            tls_version: None,
            detail: Some(format!(
                "peer closed connection with 0 bytes after ClientHello ({elapsed_ms}ms)"
            )),
        };
    }

    DpiProbeReport {
        domain: norm,
        port: opts.port,
        verdict: ProbeVerdict::PeerClosed,
        dpi_failure: None,
        reachable: false,
        latency_ms: started.elapsed().as_millis() as u64,
        resolved_ips,
        connected_ip: Some(connected_ip),
        tls_version: None,
        detail: Some(format!("truncated non-TLS response ({filled} bytes)")),
    }
}

async fn cmd_probe(args: &[String]) -> Result<()> {
    let mut domain: Option<String> = None;
    let mut opts = ProbeOptions::default();
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--port" | "-p" => {
                let Some(v) = args.get(i + 1) else {
                    bail!("flag '{}' requires a port", args[i]);
                };
                opts.port = v
                    .parse::<u16>()
                    .with_context(|| format!("invalid port '{v}'"))?;
                if opts.port == 0 {
                    bail!("port must be 1..=65535");
                }
                i += 2;
            }
            "--timeout" | "-t" => {
                let Some(v) = args.get(i + 1) else {
                    bail!("flag '{}' requires a duration", args[i]);
                };
                opts.timeout = parse_duration_ms(v)?;
                i += 2;
            }
            "--bind-interface" | "-I" => {
                let Some(v) = args.get(i + 1) else {
                    bail!("flag '{}' requires an interface name", args[i]);
                };
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    bail!("--bind-interface cannot be empty");
                }
                opts.bind_interface = Some(trimmed.to_string());
                i += 2;
            }
            "--mark" | "-m" => {
                let Some(v) = args.get(i + 1) else {
                    bail!("flag '{}' requires a fwmark", args[i]);
                };
                opts.routing_mark = Some(parse_fwmark(v)?);
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            other if other.starts_with('-') => bail!("autolist probe: unknown flag '{other}'"),
            val => {
                if domain.is_some() {
                    bail!("autolist probe: unexpected extra argument '{val}'");
                }
                domain = Some(val.to_string());
                i += 1;
            }
        }
    }
    let Some(dom) = domain else {
        bail!(
            "usage: awgm-core autolist probe <domain> [--port 443] [--timeout 5000ms] [--bind-interface <dev>] [--mark <fwmark>] [--json]"
        );
    };
    let report = probe_domain_dpi(&dom, &opts).await;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{}:{} verdict={:?} reachable={} latency={}ms dpi={:?} detail={}",
            report.domain,
            report.port,
            report.verdict,
            report.reachable,
            report.latency_ms,
            report.dpi_failure,
            report.detail.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

fn save_file_atomic(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent dir '{}'", parent.display()))?;
    }
    let seq = ATOMIC_SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("autolist");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> Result<()> {
        let mut f = std::fs::File::create(&tmp_path)
            .with_context(|| format!("create temp file '{}'", tmp_path.display()))?;
        std::io::Write::write_all(&mut f, content)
            .with_context(|| format!("write temp file '{}'", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("fsync temp file '{}'", tmp_path.display()))?;
        drop(f);
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("rename '{}' -> '{}'", tmp_path.display(), path.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

struct DaemonState {
    engine: StdRwLock<Arc<AutolistEngine>>,
    config: Mutex<AutolistConfig>,
    config_path: Option<PathBuf>,
    state_path: Option<PathBuf>,
    io_lock: Mutex<()>,
    version: String,
    probe_base: ProbeOptions,
}

fn migrate_snapshot_target_outbound(
    snap: &mut awgm_router::autolist::AutolistSnapshot,
    new_target_outbound: &str,
) {
    if snap.status.target_outbound == new_target_outbound {
        return;
    }
    let prev_def = snap.status.target_outbound.as_str();
    for d in &mut snap.domains {
        if d.outbound == prev_def {
            d.outbound = new_target_outbound.to_string();
        }
    }
    for ip in &mut snap.ips {
        if ip.outbound == prev_def {
            ip.outbound = new_target_outbound.to_string();
        }
    }
}

impl DaemonState {
    /// Holds the `engine` read lock across synchronous `AutolistEngine` operations (never held
    /// across `.await`) so live `POST /config` swaps cannot race with concurrent mutations.
    fn with_engine<R>(&self, f: impl FnOnce(&AutolistEngine) -> R) -> R {
        let guard = self.engine.read().unwrap_or_else(|e| e.into_inner());
        f(&guard)
    }

    async fn current_probe_options(&self) -> ProbeOptions {
        let cfg = self.config.lock().await;
        let mut opts = self.probe_base.clone();
        opts.early_rst_max_ms = cfg.early_rst_max_ms;
        opts.tls_stall_min_ms = cfg.tls_stall_min_ms;
        opts.extra_poison_cidrs = parse_extra_poison_cidrs(&cfg.extra_poison_cidrs);
        opts
    }

    async fn persist_state(&self) -> Result<()> {
        let Some(path) = self.state_path.as_ref() else {
            return Ok(());
        };
        let _guard = self.io_lock.lock().await;
        let json = self.with_engine(|eng| eng.export_snapshot_json())?;
        let path_owned = path.clone();
        tokio::task::spawn_blocking(move || save_file_atomic(&path_owned, json.as_bytes()))
            .await
            .context("persist state task panicked")??;
        Ok(())
    }

    async fn persist_config(&self, cfg: &AutolistConfig) -> Result<()> {
        let Some(path) = self.config_path.as_ref() else {
            return Ok(());
        };
        let _guard = self.io_lock.lock().await;
        let json = serde_json::to_string_pretty(cfg)?;
        let path_owned = path.clone();
        tokio::task::spawn_blocking(move || save_file_atomic(&path_owned, json.as_bytes()))
            .await
            .context("persist config task panicked")??;
        Ok(())
    }
}

async fn cmd_serve(args: &[String], version: &str) -> Result<()> {
    let mut listen_str = DEFAULT_LISTEN.to_string();
    let mut config_path: Option<PathBuf> = None;
    let mut state_path: Option<PathBuf> = None;
    let mut bind_interface: Option<String> = None;
    let mut routing_mark: Option<u32> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" | "-listen" => {
                let Some(v) = args.get(i + 1) else {
                    bail!("flag '{}' requires a listen address", args[i]);
                };
                listen_str = v.clone();
                i += 2;
            }
            s if s.starts_with("--listen=") => {
                listen_str = s["--listen=".len()..].to_string();
                i += 1;
            }
            "--config" | "-config" | "-c" => {
                let Some(v) = args.get(i + 1) else {
                    bail!("flag '{}' requires a config path", args[i]);
                };
                config_path = Some(PathBuf::from(v));
                i += 2;
            }
            s if s.starts_with("--config=") => {
                config_path = Some(PathBuf::from(&s["--config=".len()..]));
                i += 1;
            }
            "--state" | "-state" => {
                let Some(v) = args.get(i + 1) else {
                    bail!("flag '{}' requires a state path", args[i]);
                };
                state_path = Some(PathBuf::from(v));
                i += 2;
            }
            s if s.starts_with("--state=") => {
                state_path = Some(PathBuf::from(&s["--state=".len()..]));
                i += 1;
            }
            "--bind-interface" | "-I" => {
                let Some(v) = args.get(i + 1) else {
                    bail!("flag '{}' requires an interface name", args[i]);
                };
                if !v.trim().is_empty() {
                    bind_interface = Some(v.trim().to_string());
                }
                i += 2;
            }
            "--mark" | "-m" => {
                let Some(v) = args.get(i + 1) else {
                    bail!("flag '{}' requires a fwmark", args[i]);
                };
                routing_mark = Some(parse_fwmark(v)?);
                i += 2;
            }
            other => bail!("autolist serve: unknown argument '{other}'"),
        }
    }

    let listen_addr = validate_loopback_listen(&listen_str)?;
    if state_path.is_none()
        && let Some(cfg_p) = config_path.as_ref()
    {
        state_path = Some(default_state_path_for(cfg_p));
    }

    let cfg = if let Some(p) = config_path.as_ref()
        && p.exists()
    {
        parse_autolist_config_file(p)?
    } else {
        AutolistConfig::default()
    };

    let engine = Arc::new(AutolistEngine::try_new(cfg.clone())?);
    if let Some(sp) = state_path.as_ref()
        && sp.exists()
    {
        match read_file_to_string_bounded(sp, MAX_STATE_FILE_BYTES) {
            Ok(raw) => {
                let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
                match serde_json::from_str::<awgm_router::autolist::AutolistSnapshot>(trimmed) {
                    Ok(mut snap) => {
                        migrate_snapshot_target_outbound(&mut snap, &cfg.target_outbound);
                        match engine.import_snapshot(&snap, true) {
                            Ok(rep) => log::info!(
                                "autolist loaded state from '{}': {} domains, {} ips (skipped_expired={})",
                                sp.display(),
                                rep.imported_domains,
                                rep.imported_ips,
                                rep.skipped_expired
                            ),
                            Err(e) => {
                                log::warn!("autolist failed to import '{}': {e:#}", sp.display())
                            }
                        }
                    }
                    Err(e) => log::warn!("autolist failed to parse '{}': {e:#}", sp.display()),
                }
            }
            Err(e) => log::warn!("autolist failed to read '{}': {e}", sp.display()),
        }
    }

    let state = Arc::new(DaemonState {
        engine: StdRwLock::new(engine),
        config: Mutex::new(cfg.clone()),
        config_path,
        state_path,
        io_lock: Mutex::new(()),
        version: version.to_string(),
        probe_base: ProbeOptions {
            bind_interface,
            routing_mark,
            ..Default::default()
        },
    });

    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("bind autolist API on {listen_addr}"))?;
    log::info!(
        "awgm-core autolist operational API listening on http://{listen_addr}/status (native: /v1/autolist)"
    );

    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNS));
    let mut sweep_tick = tokio::time::interval(Duration::from_secs(60));
    sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                log::info!("autolist shutting down, persisting state...");
                if let Err(e) = state.persist_state().await {
                    log::warn!("autolist shutdown state save failed: {e:#}");
                }
                break;
            }
            _ = sweep_tick.tick() => {
                state.with_engine(|eng| eng.purge_expired());
            }
            accept_res = listener.accept() => {
                let (stream, _peer) = match accept_res {
                    Ok(v) => v,
                    Err(e) => {
                        log::warn!("autolist accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_http_conn(stream, st).await;
                });
            }
        }
    }
    Ok(())
}

fn default_state_path_for(config_path: &Path) -> PathBuf {
    if config_path.file_name().and_then(|s| s.to_str()) == Some("config.json") {
        config_path.with_file_name("state.json")
    } else {
        let stem = config_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("autolist")
            .trim_end_matches(".json");
        config_path.with_file_name(format!("{stem}-state.json"))
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<(String, String, Vec<u8>)>> {
    let deadline = tokio::time::Instant::now() + HTTP_READ_TIMEOUT;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            bail!("HTTP headers exceed limit ({MAX_HTTP_HEADER_BYTES} bytes)");
        }
        let max_read = (MAX_HTTP_HEADER_BYTES - buf.len()).min(chunk.len());
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk[..max_read]))
            .await
            .context("HTTP header read timeout")??;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            if end > MAX_HTTP_HEADER_BYTES {
                bail!("HTTP headers exceed limit ({MAX_HTTP_HEADER_BYTES} bytes)");
            }
            break end;
        }
    };

    let head_str = std::str::from_utf8(&buf[..header_end - 4]).context("invalid UTF-8 headers")?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or_else(|| anyhow!("empty request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP method"))?
        .to_ascii_uppercase();
    let raw_target = parts.next().ok_or_else(|| anyhow!("missing HTTP target"))?;
    let path = raw_target
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(raw_target)
        .to_string();

    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("transfer-encoding") {
                bail!("Transfer-Encoding request headers are not supported");
            }
            if key.eq_ignore_ascii_case("content-length") {
                if content_len.is_some() {
                    bail!("duplicate Content-Length headers are not allowed");
                }
                let val = v.trim();
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    bail!("invalid Content-Length");
                }
                let cl = val.parse::<usize>().context("invalid Content-Length")?;
                if cl > MAX_HTTP_BODY_BYTES {
                    bail!("request body exceeds {MAX_HTTP_BODY_BYTES} bytes");
                }
                content_len = Some(cl);
            }
        }
    }
    let content_len = content_len.unwrap_or(0);

    let mut body = Vec::with_capacity(content_len);
    if buf.len() > header_end {
        let take = (buf.len() - header_end).min(content_len);
        body.extend_from_slice(&buf[header_end..header_end + take]);
    }
    while body.len() < content_len {
        let want = (content_len - body.len()).min(chunk.len());
        let n = tokio::time::timeout_at(deadline, stream.read(&mut chunk[..want]))
            .await
            .context("HTTP body read timeout")??;
        if n == 0 {
            bail!("unexpected EOF reading HTTP body");
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(Some((method, path, body)))
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    body: &serde_json::Value,
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let payload = serde_json::to_vec(body)?;
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    tokio::time::timeout(HTTP_WRITE_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.write_all(&payload).await?;
        stream.flush().await
    })
    .await
    .context("HTTP response write timeout")??;
    Ok(())
}

fn percent_decode_segment(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                bail!("truncated percent-encoding");
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| anyhow!("invalid hex escape"))?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| anyhow!("invalid hex escape"))?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("invalid UTF-8 path segment")
}

#[derive(Debug, Deserialize)]
struct NativeAddReq {
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    ip: Option<IpAddr>,
    #[serde(default, alias = "ttl")]
    ttl_secs: Option<u64>,
    #[serde(default)]
    outbound: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProbeApiReq {
    domain: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    record: bool,
}

#[derive(Debug, Deserialize)]
struct BatchActionReq {
    #[serde(default)]
    id: String,
    #[serde(default)]
    ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ListApiReq {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    limit: usize,
}

fn collect_batch_ids(req: BatchActionReq, max_ids: usize) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(req.ids.len().min(max_ids));
    for id in req.ids {
        let t = id.trim();
        if !t.is_empty() && !out.iter().any(|x| x == t) {
            if out.len() >= max_ids {
                bail!("too many ids (max {max_ids})");
            }
            out.push(t.to_string());
        }
    }
    let single = req.id.trim();
    if !single.is_empty() && !out.iter().any(|x| x == single) {
        if out.len() >= max_ids {
            bail!("too many ids (max {max_ids})");
        }
        out.push(single.to_string());
    }
    if out.is_empty() {
        bail!("id or ids is required");
    }
    Ok(out)
}

fn add_target_str(
    engine: &AutolistEngine,
    target: &str,
    ttl_secs: Option<u64>,
    outbound: Option<&str>,
) -> Result<serde_json::Value> {
    let trimmed = target.trim();
    if let Ok(ip) = parse_ip_target(trimmed) {
        let entry = engine.add_ip(ip, ttl_secs, outbound)?;
        return Ok(serde_json::json!({ "added": true, "ip_entry": entry }));
    }
    let entry = engine.add_domain(trimmed, ttl_secs, outbound)?;
    Ok(serde_json::json!({ "added": true, "entry": entry }))
}

fn remove_target_str(engine: &AutolistEngine, target: &str) -> Result<(u16, serde_json::Value)> {
    let trimmed = target.trim();
    if let Ok(ip) = parse_ip_target(trimmed) {
        let norm = unwrap_v4_mapped(ip);
        let removed = engine.remove_ip(norm);
        let code = if removed { 200 } else { 404 };
        return Ok((code, serde_json::json!({ "removed": removed, "ip": norm })));
    }
    let norm = normalize_and_validate_domain(trimmed)?;
    let removed = engine.remove_domain(&norm)?;
    let code = if removed { 200 } else { 404 };
    Ok((
        code,
        serde_json::json!({ "removed": removed, "domain": norm }),
    ))
}

fn parse_ip_target(trimmed: &str) -> Result<IpAddr> {
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .parse::<std::net::Ipv6Addr>()
            .map(IpAddr::V6)
            .map_err(|e| anyhow!("{e}"));
    }
    trimmed.parse::<IpAddr>().map_err(|e| anyhow!("{e}"))
}

async fn handle_http_conn(mut stream: TcpStream, state: Arc<DaemonState>) -> Result<()> {
    let (method, path, body) = match read_http_request(&mut stream).await {
        Ok(Some(v)) => v,
        Ok(None) => return Ok(()),
        Err(e) => {
            let _ = write_json_response(
                &mut stream,
                400,
                &serde_json::json!({ "error": format!("{e:#}") }),
            )
            .await;
            return Ok(());
        }
    };

    let (status, resp) = dispatch_request(&state, &method, &path, &body).await;
    write_json_response(&mut stream, status, &resp).await
}

async fn dispatch_request(
    state: &DaemonState,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, serde_json::Value) {
    let body_slice = body.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(body);

    match (method, path) {
        ("GET", "/v1/autolist") => {
            let snap = state.with_engine(|eng| eng.snapshot());
            (200, serde_json::to_value(snap).unwrap_or_default())
        }
        ("GET", "/status") => {
            let snap = state.with_engine(|eng| eng.snapshot());
            (
                200,
                serde_json::json!({
                    "version": state.version,
                    "enabled": snap.status.enabled,
                    "targetOutbound": snap.status.target_outbound,
                    "activeDomains": snap.stats.active_domains,
                    "activeIps": snap.stats.active_ips,
                    "trackedSuspects": snap.stats.tracked_suspects,
                    "activeCooldowns": snap.stats.active_cooldowns,
                    "stats": snap.stats,
                }),
            )
        }
        ("GET", "/config") | ("GET", "/v1/autolist/config") => {
            let cfg = state.config.lock().await.clone();
            (200, serde_json::to_value(cfg).unwrap_or_default())
        }
        ("POST", "/config") | ("POST", "/v1/autolist/config") => {
            let patch: serde_json::Value = match serde_json::from_slice(body_slice) {
                Ok(v) => v,
                Err(e) => {
                    return (
                        400,
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                    );
                }
            };
            let Some(patch_obj) = patch.as_object() else {
                return (
                    400,
                    serde_json::json!({ "error": "config patch must be a JSON object" }),
                );
            };
            // Hold `state.config` across read -> patch -> validate -> persist -> live engine swap
            // so concurrent PATCH calls cannot lost-update and disk errors leave memory untouched.
            let mut cur_cfg = state.config.lock().await;
            let mut cur_val =
                serde_json::to_value(&*cur_cfg).unwrap_or_else(|_| serde_json::json!({}));
            if let Some(base_obj) = cur_val.as_object_mut() {
                for (k, v) in patch_obj {
                    base_obj.insert(k.clone(), v.clone());
                }
            }
            let updated: AutolistConfig = match serde_json::from_value(cur_val) {
                Ok(c) => c,
                Err(e) => {
                    return (
                        400,
                        serde_json::json!({ "error": format!("invalid config: {e}") }),
                    );
                }
            };
            let new_engine = match AutolistEngine::try_new(updated.clone()) {
                Ok(e) => e,
                Err(e) => return (400, serde_json::json!({ "error": format!("{e:#}") })),
            };
            if let Err(e) = state.persist_config(&updated).await {
                return (500, serde_json::json!({ "error": format!("{e:#}") }));
            }
            // Hold write lock across snapshot -> default-outbound migration -> import -> swap
            // so concurrent mutations (which hold the read lock via `with_engine`) cannot be lost.
            let outbound_changed = cur_cfg.target_outbound != updated.target_outbound;
            {
                let mut eng_guard = state.engine.write().unwrap_or_else(|e| e.into_inner());
                let mut old_snap = eng_guard.snapshot();
                migrate_snapshot_target_outbound(&mut old_snap, &updated.target_outbound);
                if let Err(e) = new_engine.import_snapshot(&old_snap, true) {
                    log::warn!("autolist reconfigure snapshot migration warning: {e:#}");
                }
                *eng_guard = Arc::new(new_engine);
            }
            *cur_cfg = updated.clone();
            if outbound_changed && let Err(e) = state.persist_state().await {
                log::warn!("autolist persist state after target_outbound change failed: {e:#}");
            }
            (200, serde_json::to_value(updated).unwrap_or_default())
        }
        ("POST", "/v1/autolist/add") => {
            let req: NativeAddReq = match serde_json::from_slice(body_slice) {
                Ok(r) => r,
                Err(e) => {
                    return (
                        400,
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                    );
                }
            };
            let ob = req
                .outbound
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let res = state.with_engine(|engine| match (req.domain.as_deref(), req.ip) {
                (Some(d), None) => engine
                    .add_domain(d, req.ttl_secs, ob)
                    .map(|entry| serde_json::json!({ "added": true, "entry": entry })),
                (None, Some(ip)) => engine
                    .add_ip(ip, req.ttl_secs, ob)
                    .map(|ip_entry| serde_json::json!({ "added": true, "ip_entry": ip_entry })),
                (None, None) => Err(anyhow!("either 'domain' or 'ip' is required")),
                (Some(_), Some(_)) => Err(anyhow!("specify only one of 'domain' or 'ip'")),
            });
            match res {
                Ok(val) => {
                    if let Err(e) = state.persist_state().await {
                        log::warn!("autolist persist after add failed: {e:#}");
                    }
                    (200, val)
                }
                Err(e) => (400, serde_json::json!({ "error": format!("{e:#}") })),
            }
        }
        ("POST", "/v1/autolist/clear") | ("POST", "/history/clear") => {
            let res = state.with_engine(|eng| eng.clear());
            if let Err(e) = state.persist_state().await {
                log::warn!("autolist persist after clear failed: {e:#}");
            }
            (
                200,
                serde_json::json!({
                    "cleared": true,
                    "cleared_domains": res.cleared_domains,
                    "cleared_ips": res.cleared_ips,
                    "cleared_suspects": res.cleared_suspects,
                    "cleared_cooldowns": res.cleared_cooldowns,
                }),
            )
        }
        ("POST", "/v1/autolist/probe") => {
            let req: ProbeApiReq = match serde_json::from_slice(body_slice) {
                Ok(r) => r,
                Err(e) => {
                    return (
                        400,
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                    );
                }
            };
            let mut popts = state.current_probe_options().await;
            if let Some(p) = req.port {
                if p == 0 {
                    return (
                        400,
                        serde_json::json!({ "error": "port must be 1..=65535" }),
                    );
                }
                popts.port = p;
            }
            if let Some(ms) = req.timeout_ms {
                popts.timeout =
                    Duration::from_millis(ms.clamp(MIN_PROBE_TIMEOUT_MS, MAX_PROBE_TIMEOUT_MS));
            }
            let report = probe_domain_dpi(&req.domain, &popts).await;
            let mut recorded_outcome: Option<String> = None;
            let mut need_persist = false;
            if req.record {
                state.with_engine(|engine| {
                    if let Some(kind) = report.dpi_failure {
                        let out =
                            engine.record_failure(Some(&report.domain), report.connected_ip, kind);
                        if matches!(out, FailureOutcome::Promoted { .. }) {
                            need_persist = true;
                        }
                        recorded_outcome = Some(format!("{out:?}"));
                    } else if report.reachable {
                        let out = engine.record_success(Some(&report.domain), report.connected_ip);
                        if matches!(out, SuccessOutcome::Demoted) {
                            need_persist = true;
                        }
                        recorded_outcome = Some(format!("{out:?}"));
                    }
                });
                if need_persist {
                    let _ = state.persist_state().await;
                }
            }
            (
                200,
                serde_json::json!({
                    "probe": report,
                    "recorded": recorded_outcome,
                }),
            )
        }
        ("POST", "/add") => {
            let req: BatchActionReq = match serde_json::from_slice(body_slice) {
                Ok(r) => r,
                Err(e) => {
                    return (
                        400,
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                    );
                }
            };
            let ids = match collect_batch_ids(req, MAX_BATCH_IDS) {
                Ok(v) => v,
                Err(e) => return (400, serde_json::json!({ "error": e.to_string() })),
            };
            let (results, changed) = state.with_engine(|engine| {
                let mut results = serde_json::Map::new();
                let mut changed = false;
                for id in ids {
                    match add_target_str(engine, &id, None, None) {
                        Ok(_) => {
                            results.insert(id, serde_json::Value::Null);
                            changed = true;
                        }
                        Err(e) => {
                            results.insert(id, serde_json::Value::String(e.to_string()));
                        }
                    }
                }
                (results, changed)
            });
            if changed {
                let _ = state.persist_state().await;
            }
            (200, serde_json::json!({ "results": results }))
        }
        ("POST", "/remove") | ("POST", "/dismiss") => {
            let is_dismiss = path == "/dismiss";
            let req: BatchActionReq = match serde_json::from_slice(body_slice) {
                Ok(r) => r,
                Err(e) => {
                    return (
                        400,
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                    );
                }
            };
            let ids = match collect_batch_ids(req, MAX_BATCH_IDS) {
                Ok(v) => v,
                Err(e) => return (400, serde_json::json!({ "error": e.to_string() })),
            };
            let (results, changed) = state.with_engine(|engine| {
                let mut suspect_targets: std::collections::HashSet<String> = if is_dismiss {
                    engine
                        .snapshot()
                        .suspects
                        .into_iter()
                        .map(|s| s.target)
                        .collect()
                } else {
                    std::collections::HashSet::new()
                };
                let mut results = serde_json::Map::new();
                let mut changed = false;
                for id in ids {
                    let norm_key = if let Ok(ip) = parse_ip_target(id.trim()) {
                        Some(unwrap_v4_mapped(ip).to_string())
                    } else {
                        normalize_and_validate_domain(id.trim()).ok()
                    };
                    let was_suspect = is_dismiss
                        && norm_key
                            .as_deref()
                            .is_some_and(|k| suspect_targets.remove(k));
                    match remove_target_str(engine, &id) {
                        Ok((200, _)) => {
                            results.insert(id, serde_json::Value::Null);
                            changed = true;
                        }
                        Ok((_, _)) if was_suspect => {
                            results.insert(id, serde_json::Value::Null);
                        }
                        Ok((_, _)) => {
                            results.insert(
                                id,
                                serde_json::Value::String(
                                    "entry not found in autolist".to_string(),
                                ),
                            );
                        }
                        Err(e) => {
                            results.insert(id, serde_json::Value::String(e.to_string()));
                        }
                    }
                }
                (results, changed)
            });
            if changed {
                let _ = state.persist_state().await;
            }
            (200, serde_json::json!({ "results": results }))
        }
        ("POST", "/recheck") => {
            let req: BatchActionReq = match serde_json::from_slice(body_slice) {
                Ok(r) => r,
                Err(e) => {
                    return (
                        400,
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                    );
                }
            };
            let ids = match collect_batch_ids(req, MAX_RECHECK_IDS) {
                Ok(v) => v,
                Err(e) => return (400, serde_json::json!({ "error": e.to_string() })),
            };
            let popts = state.current_probe_options().await;
            let sem = Arc::new(Semaphore::new(RECHECK_CONCURRENCY));
            let mut set = tokio::task::JoinSet::new();
            for id in ids.clone() {
                let permit_sem = Arc::clone(&sem);
                let opts_c = popts.clone();
                set.spawn(async move {
                    let _p = permit_sem.acquire_owned().await.ok();
                    let rep = probe_domain_dpi(&id, &opts_c).await;
                    (id, rep)
                });
            }

            let mut results = serde_json::Map::new();
            let mut changed = false;
            let deadline = tokio::time::Instant::now() + RECHECK_TOTAL_TIMEOUT;
            loop {
                match tokio::time::timeout_at(deadline, set.join_next()).await {
                    Ok(Some(Ok((id, report)))) => {
                        state.with_engine(|engine| {
                            if let Some(kind) = report.dpi_failure {
                                let out = engine.record_failure(
                                    Some(&report.domain),
                                    report.connected_ip,
                                    kind,
                                );
                                if matches!(out, FailureOutcome::Promoted { .. }) {
                                    changed = true;
                                }
                            } else if report.reachable {
                                let out = engine
                                    .record_success(Some(&report.domain), report.connected_ip);
                                if matches!(out, SuccessOutcome::Demoted) {
                                    changed = true;
                                }
                            }
                        });
                        results.insert(id, serde_json::to_value(&report).unwrap_or_default());
                    }
                    Ok(Some(Err(_))) => {}
                    Ok(None) => break,
                    Err(_) => {
                        set.abort_all();
                        for id in &ids {
                            if !results.contains_key(id) {
                                results.insert(
                                    id.clone(),
                                    serde_json::Value::String(
                                        "recheck budget exceeded".to_string(),
                                    ),
                                );
                            }
                        }
                        break;
                    }
                }
            }
            if changed {
                let _ = state.persist_state().await;
            }
            (200, serde_json::json!({ "results": results }))
        }
        ("POST", "/list") => {
            let req: ListApiReq = match serde_json::from_slice(body_slice) {
                Ok(r) => r,
                Err(e) => {
                    return (
                        400,
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }),
                    );
                }
            };
            let limit = if req.limit == 0 {
                DEFAULT_LIST_LIMIT
            } else {
                req.limit.min(DEFAULT_LIST_LIMIT)
            };
            let q = req.q.trim().to_ascii_lowercase();
            let snap = state.with_engine(|eng| eng.snapshot());
            match req.kind.as_str() {
                "candidates" | "suspects" => {
                    let items: Vec<_> = snap
                        .suspects
                        .into_iter()
                        .filter(|s| q.is_empty() || s.target.to_ascii_lowercase().contains(&q))
                        .take(limit)
                        .collect();
                    (
                        200,
                        serde_json::json!({ "items": items, "total": items.len() }),
                    )
                }
                "active" | "history" => {
                    let domains: Vec<_> = snap
                        .domains
                        .into_iter()
                        .filter(|d| q.is_empty() || d.domain.to_ascii_lowercase().contains(&q))
                        .take(limit)
                        .collect();
                    let rem = limit.saturating_sub(domains.len());
                    let ips: Vec<_> = snap
                        .ips
                        .into_iter()
                        .filter(|i| q.is_empty() || i.ip.to_string().contains(&q))
                        .take(rem)
                        .collect();
                    (200, serde_json::json!({ "domains": domains, "ips": ips }))
                }
                _ => (
                    400,
                    serde_json::json!({ "error": "kind must be candidates, active, or history" }),
                ),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/autolist/") => {
            let raw_target = &p["/v1/autolist/".len()..];
            let target = match percent_decode_segment(raw_target) {
                Ok(t) if !t.trim().is_empty() => t,
                Ok(_) => {
                    return (
                        400,
                        serde_json::json!({ "error": "autolist target cannot be empty" }),
                    );
                }
                Err(e) => {
                    return (
                        400,
                        serde_json::json!({ "error": format!("invalid target encoding: {e}") }),
                    );
                }
            };
            let rm_res = state.with_engine(|engine| remove_target_str(engine, &target));
            match rm_res {
                Ok((code, val)) => {
                    if code == 200 {
                        let _ = state.persist_state().await;
                    }
                    (code, val)
                }
                Err(e) => (400, serde_json::json!({ "error": format!("{e:#}") })),
            }
        }
        _ => (404, serde_json::json!({ "error": "not found" })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_loopback_listen_addresses_strictly() {
        assert_eq!(
            validate_loopback_listen("127.0.0.1:2226").unwrap(),
            "127.0.0.1:2226".parse().unwrap()
        );
        assert_eq!(
            validate_loopback_listen("localhost:2226").unwrap(),
            "127.0.0.1:2226".parse().unwrap()
        );
        assert_eq!(
            validate_loopback_listen("[::1]:2226").unwrap(),
            "[::1]:2226".parse().unwrap()
        );
        assert!(validate_loopback_listen("0.0.0.0:2226").is_err());
        assert!(validate_loopback_listen("192.168.1.1:2226").is_err());
        assert!(validate_loopback_listen("127.0.0.1:0").is_err());
        assert!(validate_loopback_listen("").is_err());
    }

    #[test]
    fn builds_valid_tls_client_hello_with_sni_and_rejects_bad_domain() {
        let ch = build_probe_tls_client_hello("Example.COM.").unwrap();
        assert_eq!(ch[0], 0x16);
        assert_eq!(ch[5], 0x01);
        let rec_len = u16::from_be_bytes([ch[3], ch[4]]) as usize;
        assert_eq!(ch.len(), 5 + rec_len);
        assert!(
            ch.windows(b"example.com".len())
                .any(|w| w == b"example.com")
        );
        assert!(build_probe_tls_client_hello("bad host\r\n").is_err());
        assert!(build_probe_tls_client_hello("127.0.0.1").is_err());
    }

    #[tokio::test]
    async fn active_dpi_probe_classifies_ok_fragmented_early_rst_redirect_and_stall() {
        // 1. Healthy TLS ServerHello delivered 1 byte at a time (regression for H3 fragmented reads)
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let ok_srv = tokio::spawn(async move {
            let (mut s, _) = ok_listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let sh = [0x16u8, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
            for b in sh {
                let _ = s.write_all(&[b]).await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let rep_ok = probe_domain_dpi(
            "ok.example.com",
            &ProbeOptions {
                port: ok_addr.port(),
                timeout: Duration::from_secs(2),
                allow_private_ips: true,
                connect_override: Some(ok_addr),
                ..Default::default()
            },
        )
        .await;
        ok_srv.await.unwrap();
        assert_eq!(rep_ok.verdict, ProbeVerdict::Ok);
        assert!(rep_ok.reachable);
        assert!(rep_ok.dpi_failure.is_none());

        // 2. DPI immediate EOF/RST right after ClientHello
        let rst_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rst_addr = rst_listener.local_addr().unwrap();
        let rst_srv = tokio::spawn(async move {
            let (mut s, _) = rst_listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            drop(s);
        });
        let rep_rst = probe_domain_dpi(
            "blocked-rst.example.com",
            &ProbeOptions {
                port: rst_addr.port(),
                timeout: Duration::from_secs(2),
                allow_private_ips: true,
                connect_override: Some(rst_addr),
                ..Default::default()
            },
        )
        .await;
        rst_srv.await.unwrap();
        assert_eq!(rep_rst.verdict, ProbeVerdict::TcpRstAfterClientHello);
        assert!(!rep_rst.reachable);
        assert_eq!(
            rep_rst.dpi_failure,
            Some(DpiFailureKind::TcpRstAfterClientHello)
        );

        // 3. ISP plaintext HTTP 302 blockpage on TLS port
        let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        let redir_srv = tokio::spawn(async move {
            let (mut s, _) = redir_listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://block.isp/\r\n\r\n")
                .await;
        });
        let rep_redir = probe_domain_dpi(
            "redir.example.com",
            &ProbeOptions {
                port: redir_addr.port(),
                timeout: Duration::from_secs(2),
                allow_private_ips: true,
                connect_override: Some(redir_addr),
                ..Default::default()
            },
        )
        .await;
        redir_srv.await.unwrap();
        assert_eq!(rep_redir.verdict, ProbeVerdict::IspHttpRedirect);
        assert_eq!(
            rep_redir.dpi_failure,
            Some(DpiFailureKind::TcpRstAfterClientHello)
        );

        // 4. DPI blackhole stall (accepts TCP, drops ClientHello silently)
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        let stall_srv = tokio::spawn(async move {
            let (_s, _) = stall_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(700)).await;
        });
        let rep_stall = probe_domain_dpi(
            "stall.example.com",
            &ProbeOptions {
                port: stall_addr.port(),
                timeout: Duration::from_millis(350),
                tls_stall_min_ms: 200,
                allow_private_ips: true,
                connect_override: Some(stall_addr),
                ..Default::default()
            },
        )
        .await;
        stall_srv.await.unwrap();
        assert_eq!(rep_stall.verdict, ProbeVerdict::TlsTimeoutOrStall);
        assert_eq!(
            rep_stall.dpi_failure,
            Some(DpiFailureKind::TlsTimeoutOrStall)
        );

        // 5. SSRF guard rejects private IP when allow_private_ips == false
        let rep_ssrf = probe_domain_dpi(
            "ssrf.example.com",
            &ProbeOptions {
                port: ok_addr.port(),
                timeout: Duration::from_secs(1),
                allow_private_ips: false,
                connect_override: Some(ok_addr),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(rep_ssrf.verdict, ProbeVerdict::InvalidTarget);
    }

    #[tokio::test]
    async fn daemon_api_reconfigures_live_engine_and_persists_demotion() {
        let dir = std::env::temp_dir().join(format!(
            "awgm-autolist-cmd-test-{}-{}",
            std::process::id(),
            ATOMIC_SAVE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg_path = dir.join("config.json");
        let state_path = dir.join("state.json");

        // Start a mock healthy TLS server so POST /v1/autolist/probe can trigger demotion
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let ok_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = ok_listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00])
                    .await;
            }
        });

        let cfg = AutolistConfig {
            failure_threshold: 1,
            antiflap_cooldown_secs: 0,
            success_demote_threshold: 1,
            ..AutolistConfig::default()
        };
        let state = Arc::new(DaemonState {
            engine: StdRwLock::new(Arc::new(AutolistEngine::try_new(cfg.clone()).unwrap())),
            config: Mutex::new(cfg),
            config_path: Some(cfg_path.clone()),
            state_path: Some(state_path.clone()),
            io_lock: Mutex::new(()),
            version: "0.1.0-test".to_string(),
            probe_base: ProbeOptions {
                port: ok_addr.port(),
                allow_private_ips: true,
                connect_override: Some(ok_addr),
                ..Default::default()
            },
        });

        // 1. Add manual domain + verify persistence
        let (code, body) = dispatch_request(
            &state,
            "POST",
            "/v1/autolist/add",
            br#"{"domain":"blocked.example.org","ttl_secs":3600}"#,
        )
        .await;
        assert_eq!(code, 200, "unexpected body: {body}");
        assert!(state_path.exists());

        // 2. Patch config live -> must update live engine targetOutbound & probe thresholds while
        // migrating existing default-outbound entries to the new target_outbound (H1 + M2)
        let (code, patched) = dispatch_request(
            &state,
            "POST",
            "/config",
            br#"{"target_outbound":"awg-fast","early_rst_max_ms":1234,"tls_stall_min_ms":777,"extra_poison_cidrs":["::ffff:198.51.100.0/120"]}"#,
        )
        .await;
        assert_eq!(code, 200, "patch failed: {patched}");
        let (code, status) = dispatch_request(&state, "GET", "/status", &[]).await;
        assert_eq!(code, 200);
        assert_eq!(status["targetOutbound"], "awg-fast");
        assert_eq!(status["activeDomains"], 1);
        let snap_after = state.with_engine(|eng| eng.snapshot());
        assert_eq!(snap_after.domains[0].outbound, "awg-fast");
        // Verify state.json was persisted immediately after target_outbound migration (M2)
        let saved_after_cfg = std::fs::read_to_string(&state_path).unwrap();
        let snap_disk: awgm_router::autolist::AutolistSnapshot =
            serde_json::from_str(&saved_after_cfg).unwrap();
        assert_eq!(snap_disk.domains[0].outbound, "awg-fast");
        let live_popts = state.current_probe_options().await;
        assert_eq!(live_popts.early_rst_max_ms, 1234);
        assert_eq!(live_popts.tls_stall_min_ms, 777);
        assert!(
            live_popts
                .extra_poison_cidrs
                .iter()
                .any(|n| n.contains(&"198.51.100.42".parse::<IpAddr>().unwrap()))
        );

        // 3. Auto-promote a domain then demote via live /v1/autolist/probe -> must persist demotion to disk (M3)
        let out = state.with_engine(|eng| {
            eng.record_failure(
                Some("flaky.example.org"),
                None,
                DpiFailureKind::TcpRstAfterClientHello,
            )
        });
        assert!(matches!(out, FailureOutcome::Promoted { .. }));
        state.persist_state().await.unwrap();
        assert!(state.with_engine(|eng| eng.contains_domain("flaky.example.org")));

        let (code, probe_resp) = dispatch_request(
            &state,
            "POST",
            "/v1/autolist/probe",
            br#"{"domain":"flaky.example.org","record":true}"#,
        )
        .await;
        assert_eq!(code, 200, "probe failed: {probe_resp}");
        assert_eq!(probe_resp["recorded"], "Demoted");
        assert!(!state.with_engine(|eng| eng.contains_domain("flaky.example.org")));

        // Reload persisted state from disk: blocked.example.org survives, demoted flaky.example.org is gone
        let reloaded = AutolistEngine::try_new(AutolistConfig::default()).unwrap();
        let raw_saved = std::fs::read_to_string(&state_path).unwrap();
        reloaded.import_snapshot_json(&raw_saved, true).unwrap();
        assert!(reloaded.contains_domain("blocked.example.org"));
        assert!(!reloaded.contains_domain("flaky.example.org"));

        // 4. Reject > MAX_RECHECK_IDS in /recheck (M4)
        let too_many: Vec<String> = (0..=MAX_RECHECK_IDS)
            .map(|i| format!("d{i}.example.org"))
            .collect();
        let too_many_body = serde_json::to_vec(&serde_json::json!({ "ids": too_many })).unwrap();
        let (code, _) = dispatch_request(&state, "POST", "/recheck", &too_many_body).await;
        assert_eq!(code, 400);

        // 5. Dismiss a pending suspect candidate returns null (success) rather than not-found (R4 L3)
        let _ = dispatch_request(&state, "POST", "/config", br#"{"failure_threshold":3}"#).await;
        let _ = state.with_engine(|eng| {
            eng.record_failure(
                Some("pending.example.org"),
                None,
                DpiFailureKind::TcpRstAfterClientHello,
            )
        });
        assert_eq!(state.with_engine(|eng| eng.snapshot().suspects.len()), 1);
        let (code, dismiss_resp) = dispatch_request(
            &state,
            "POST",
            "/dismiss",
            br#"{"id":"pending.example.org"}"#,
        )
        .await;
        assert_eq!(code, 200);
        assert!(dismiss_resp["results"]["pending.example.org"].is_null());
        assert!(state.with_engine(|eng| eng.snapshot().suspects.is_empty()));

        // 6. Delete via REST path
        let (code, _) =
            dispatch_request(&state, "DELETE", "/v1/autolist/blocked.example.org", &[]).await;
        assert_eq!(code, 200);
        assert!(!state.with_engine(|eng| eng.contains_domain("blocked.example.org")));

        ok_srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
