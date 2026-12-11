use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use base64::Engine;

use crate::config::{
    DesyncAdaptiveConfig, ObfsConfig, OutboundConfig, RealityConfig, StringOrVec, TlsConfig,
    TransportConfig, TransportField, UtlsConfig, parse_port_spec_item,
    validate_finiteproto_v2_fields,
};

/// A single proxy node parsed from a share link (`vless://`, `hy2://`, `tt://`, `trojan://`,
/// `ss://`, `anytls://`, `tuic://`, `naive://`, `socks5://`, `http://`, or TrustTunnel connect URL).
#[derive(Debug, Clone)]
pub struct ParsedLink {
    pub name: String,
    pub outbound: OutboundConfig,
}

/// Parses a share link into one or more `OutboundConfig` entries (multi-address `tt://` links
/// expand to one entry per endpoint address, matching `awg-manager/internal/singbox/vlink`).
pub fn parse_proxy_link(raw: &str, default_fp: Option<&str>) -> Result<Vec<ParsedLink>> {
    let link = raw.trim();
    if link.is_empty() {
        bail!("empty proxy link");
    }
    let Some((scheme_raw, rest)) = link.split_once("://") else {
        bail!("missing URI scheme in proxy link");
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    match scheme.as_str() {
        "vless" => Ok(vec![parse_vless_link(rest, default_fp)?]),
        "fp" | "finiteproto" => Ok(vec![parse_finiteproto_direct_link(rest, default_fp)?]),
        "vmess" => Ok(vec![parse_vmess_link(rest, default_fp)?]),
        "hysteria2" | "hy2" => Ok(vec![parse_hysteria2_link(rest)?]),
        "tt" => parse_trusttunnel_link(rest),
        "trojan" => Ok(vec![parse_trojan_link(rest, default_fp)?]),
        "ss" => Ok(vec![parse_ss_link(rest)?]),
        "anytls" => Ok(vec![parse_anytls_link(rest)?]),
        "tuic" => Ok(vec![parse_tuic_link(rest)?]),
        "naive" | "naive+https" | "naive+quic" => Ok(vec![parse_naive_link(&scheme, rest)?]),
        "mierus" => parse_mierus_link(rest),
        "socks" | "socks5" => Ok(vec![parse_socks_link(rest)?]),
        "desync" => Ok(vec![parse_desync_link(rest)?]),
        "http" | "https" => {
            if is_trusttunnel_connect_url(rest) {
                parse_trusttunnel_connect_url(rest)
            } else {
                Ok(vec![parse_http_link(&scheme, rest)?])
            }
        }
        other => bail!("unsupported proxy link scheme '{other}'"),
    }
}

/// Returns `true` if `s` starts with any supported proxy URI scheme.
pub fn is_supported_link_scheme(s: &str) -> bool {
    let trimmed = s.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    match scheme_lower.as_str() {
        "vless" | "fp" | "finiteproto" | "vmess" | "hysteria2" | "hy2" | "tt" | "trojan" | "ss"
        | "anytls" | "tuic" | "naive" | "naive+https" | "naive+quic" | "mierus" | "socks"
        | "socks5" => true,
        "desync" => !rest.trim().is_empty() && parse_desync_link(rest).is_ok(),
        "http" | "https" => {
            is_trusttunnel_connect_url(rest) || parse_http_link(&scheme_lower, rest).is_ok()
        }
        _ => false,
    }
}

struct SplitUri<'a> {
    userinfo: &'a str,
    host: String,
    port: u16,
    path: Option<&'a str>,
    params: HashMap<String, String>,
    fragment: String,
}

fn has_explicit_port(hp: &str) -> bool {
    let s = hp.trim();
    if s.contains('@') || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    if let Some(after) = s.strip_prefix('[') {
        let Some((ipv6, tail)) = after.split_once(']') else {
            return false;
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .is_some_and(|p| p > 0);
    }
    let Some((h, p)) = s.rsplit_once(':') else {
        return false;
    };
    !h.is_empty() && !h.contains(':') && p.parse::<u16>().is_ok_and(|port| port > 0)
}

fn split_authority_and_path(before_query: &str, default_port: u16) -> (&str, &str, Option<&str>) {
    let Some(first_slash) = before_query.find('/') else {
        return match before_query.rsplit_once('@') {
            Some((u, hp)) => (u, hp, None),
            None => ("", before_query, None),
        };
    };
    let head = &before_query[..first_slash];
    let tail = &before_query[first_slash..];
    if let Some((u, hp)) = head.rsplit_once('@') {
        return (u, hp, Some(tail));
    }
    // Compatibility fallback for non-RFC-3986 URIs with an unescaped `/` inside
    // userinfo (e.g. Base64 password in `trojan://abc/def@host:443/` or
    // `fp://cid/1:secret@host:443/api`). Never trigger when `head` already has
    // an explicit port or is an IP literal (including bracketed IPv6 `[::1]`),
    // and validate the candidate host:port so `@` inside a real URI path is
    // preserved as part of the path.
    let head_is_ip = head.parse::<std::net::IpAddr>().is_ok()
        || head
            .strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok());
    if !has_explicit_port(head) && !head_is_ip && tail.contains('@') {
        for (rel_idx, _) in tail.match_indices('@') {
            let abs_at = first_slash + rel_idx;
            let after_at = &before_query[abs_at + 1..];
            let (hp, path) = match after_at.find('/') {
                Some(pidx) => (&after_at[..pidx], Some(&after_at[pidx..])),
                None => (after_at, None),
            };
            if hp.is_empty() || hp.contains('@') || parse_host_port(hp, default_port).is_err() {
                continue;
            }
            let explicit = has_explicit_port(hp);
            let prev_is_slash = before_query.as_bytes()[abs_at - 1] == b'/';
            let explicit_ok = explicit && !(prev_is_slash && head.contains('.'));
            let host_only_ok =
                !head.contains('.') && !prev_is_slash && (hp.contains('.') || hp.starts_with('['));
            if explicit_ok || host_only_ok {
                return (&before_query[..abs_at], hp, path);
            }
        }
    }
    ("", head, Some(tail))
}

fn split_uri(rest: &str, default_port: u16) -> Result<SplitUri<'_>> {
    let (before_frag, frag_raw) = match rest.split_once('#') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let (before_query, query_raw) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_frag, ""),
    };
    let (userinfo, hostport, path) = split_authority_and_path(before_query, default_port);
    let (host, port) = parse_host_port(hostport, default_port)?;
    let params = parse_query(query_raw);
    let fragment = percent_decode(frag_raw);
    Ok(SplitUri {
        userinfo,
        host,
        port,
        path,
        params,
        fragment,
    })
}

fn parse_host_port(hp: &str, default_port: u16) -> Result<(String, u16)> {
    let s = hp.trim();
    if s.is_empty() {
        bail!("missing host in URI");
    }
    if s.contains('@') || s.bytes().any(|b| b.is_ascii_whitespace()) {
        bail!("invalid host:port '{hp}'");
    }
    if let Some(after) = s.strip_prefix('[') {
        let Some((ipv6, tail)) = after.split_once(']') else {
            bail!("unterminated IPv6 bracket in '{hp}'");
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("invalid IPv6 literal in '{hp}'");
        }
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .with_context(|| format!("invalid port in '{hp}'"))?
        } else if tail.is_empty() {
            default_port
        } else {
            bail!("invalid host:port '{hp}'");
        };
        if port == 0 {
            bail!("port cannot be 0 in '{hp}'");
        }
        return Ok((ipv6.to_string(), port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if h.contains(':') {
            // Bare IPv6 without port — only accept valid IPv6 literals when a default port exists.
            if s.parse::<std::net::Ipv6Addr>().is_err() {
                bail!("invalid host:port '{hp}'");
            }
            if default_port == 0 {
                bail!("missing port in '{hp}'");
            }
            return Ok((s.to_string(), default_port));
        }
        let port = p
            .parse::<u16>()
            .with_context(|| format!("invalid port in '{hp}'"))?;
        if h.is_empty() || port == 0 {
            bail!("invalid host:port '{hp}'");
        }
        return Ok((h.to_string(), port));
    }
    if default_port == 0 {
        bail!("missing port in '{hp}'");
    }
    Ok((s.to_string(), default_port))
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k).to_ascii_lowercase(), percent_decode(v)),
            None => (percent_decode(pair).to_ascii_lowercase(), String::new()),
        };
        map.insert(k, v);
    }
    map
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn param<'a>(m: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    m.get(key).map(String::as_str).filter(|s| !s.is_empty())
}

fn param_bool(m: &HashMap<String, String>, key: &str) -> bool {
    matches!(
        param(m, key).map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes")
    )
}

fn param_fragment(m: &HashMap<String, String>) -> bool {
    param_bool(m, "record_fragment") || param_bool(m, "anti_dpi") || param_bool(m, "fragment")
}

fn build_transport_from_params(params: &HashMap<String, String>) -> Option<TransportField> {
    let net_type = param(params, "type").unwrap_or("tcp").to_ascii_lowercase();
    match net_type.as_str() {
        "" | "tcp" | "raw" | "none" => None,
        "ws" | "websocket" => {
            let mut headers = HashMap::new();
            if let Some(h) = param(params, "host") {
                headers.insert("Host".to_string(), StringOrVec(vec![h.to_string()]));
            }
            Some(TransportField::Config(Box::new(TransportConfig {
                transport_type: "ws".to_string(),
                path: Some(param(params, "path").unwrap_or("/").to_string()),
                headers,
                ..Default::default()
            })))
        }
        "httpupgrade" => Some(TransportField::Config(Box::new(TransportConfig {
            transport_type: "httpupgrade".to_string(),
            host: param(params, "host")
                .map(|h| StringOrVec(vec![h.to_string()]))
                .unwrap_or_default(),
            path: Some(param(params, "path").unwrap_or("/").to_string()),
            ..Default::default()
        }))),
        "grpc" => Some(TransportField::Config(Box::new(TransportConfig {
            transport_type: "grpc".to_string(),
            host: param(params, "authority")
                .or_else(|| param(params, "host"))
                .map(|h| StringOrVec(vec![h.to_string()]))
                .unwrap_or_default(),
            service_name: Some(
                param(params, "servicename")
                    .or_else(|| param(params, "path"))
                    .unwrap_or("")
                    .trim_start_matches('/')
                    .to_string(),
            ),
            ..Default::default()
        }))),
        "xhttp" | "splithttp" => Some(TransportField::Config(Box::new(TransportConfig {
            transport_type: "xhttp".to_string(),
            host: param(params, "host")
                .map(|h| StringOrVec(vec![h.to_string()]))
                .unwrap_or_default(),
            path: Some(param(params, "path").unwrap_or("/").to_string()),
            mode: param(params, "mode").map(str::to_string),
            ..Default::default()
        }))),
        _ => None,
    }
}

fn parse_alpn(params: &HashMap<String, String>) -> StringOrVec {
    let Some(raw) = param(params, "alpn") else {
        return StringOrVec::default();
    };
    let items: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    StringOrVec(items)
}

fn parse_vless_link(rest: &str, default_fp: Option<&str>) -> Result<ParsedLink> {
    let u = split_uri(rest, 443)?;
    if is_finiteproto_vless_query(&u.params) {
        return parse_vless_finiteproto_link(u, default_fp);
    }
    let uuid = percent_decode(u.userinfo);
    if uuid.is_empty() {
        bail!("vless link missing UUID");
    }
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };
    let security = param(&u.params, "security")
        .unwrap_or("none")
        .to_ascii_lowercase();
    let sni = param(&u.params, "sni")
        .or_else(|| param(&u.params, "servername"))
        .map(str::to_string);
    let insecure = param_bool(&u.params, "allowinsecure") || param_bool(&u.params, "insecure");
    let fragment = param_fragment(&u.params);
    let fp = default_fp
        .or_else(|| param(&u.params, "fp"))
        .unwrap_or("chrome")
        .to_string();

    let tls = match security.as_str() {
        "reality" => {
            let pbk = param(&u.params, "pbk")
                .ok_or_else(|| anyhow::anyhow!("vless reality link missing pbk"))?
                .to_string();
            let sid = param(&u.params, "sid").unwrap_or("").to_string();
            Some(TlsConfig {
                enabled: true,
                server_name: sni,
                // REALITY authenticates via X25519 AuthKey, not X.509; ignore panel `allowInsecure=1`.
                insecure: false,
                fragment,
                alpn: parse_alpn(&u.params),
                utls: Some(UtlsConfig {
                    enabled: true,
                    fingerprint: fp,
                }),
                reality: Some(RealityConfig {
                    enabled: true,
                    public_key: pbk,
                    short_id: sid,
                }),
                ..Default::default()
            })
        }
        "tls" | "xtls" => Some(TlsConfig {
            enabled: true,
            server_name: sni,
            insecure,
            fragment,
            alpn: parse_alpn(&u.params),
            utls: Some(UtlsConfig {
                enabled: true,
                fingerprint: fp,
            }),
            ..Default::default()
        }),
        _ => None,
    };

    let flow = param(&u.params, "flow").map(str::to_string);
    let transport = build_transport_from_params(&u.params);

    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "vless".to_string(),
            tag: name,
            server: Some(u.host),
            server_port: Some(u.port),
            uuid: Some(uuid),
            flow,
            tls,
            transport,
            ..Default::default()
        },
    })
}

fn is_finiteproto_vless_query(params: &HashMap<String, String>) -> bool {
    if param(params, "type").is_some_and(|v| v.eq_ignore_ascii_case("finiteproto"))
        || param(params, "mode").is_some_and(|v| v.eq_ignore_ascii_case("finiteproto"))
        || param(params, "fp_proto").is_some_and(|v| v == "1")
    {
        return true;
    }
    if let Some(extra_raw) = param(params, "extra")
        && let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(extra_raw)
    {
        if map
            .get("transportEngine")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("finiteproto"))
        {
            return true;
        }
        if map.get("finiteproto").and_then(|v| v.as_bool()) == Some(true) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn build_finiteproto_outbound(
    host: String,
    port: u16,
    name: String,
    uuid: Option<String>,
    client_id: String,
    secret_hex: String,
    uri_path: Option<&str>,
    params: &HashMap<String, String>,
    default_tls: bool,
    default_fp: Option<&str>,
) -> Result<ParsedLink> {
    let fp_v = param(params, "fp_v")
        .or_else(|| param(params, "fp_version"))
        .or_else(|| param(params, "v"))
        .unwrap_or("");
    if !fp_v.is_empty() && fp_v != "2" {
        bail!("legacy FiniteProto v1 profile requires migration to v2 credentials");
    }

    let method = param(params, "fp_method")
        .or_else(|| param(params, "method"))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let cid = client_id.trim().to_string();
    let sec = secret_hex.trim().to_ascii_lowercase();
    validate_finiteproto_v2_fields(&name, &cid, &sec, method.as_deref())?;

    let mut path = param(params, "path")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            uri_path
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "/")
        })
        .unwrap_or("/cdn-bridge")
        .to_string();
    if !path.starts_with('/') {
        path.insert(0, '/');
    }

    let http_host = param(params, "host")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| host.clone());

    let sec_mode = param(params, "security")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| {
            if default_tls {
                "tls".to_string()
            } else {
                "none".to_string()
            }
        });
    let sni = param(params, "sni")
        .or_else(|| param(params, "servername"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| Some(http_host.clone()));
    let insecure = param_bool(params, "allowinsecure") || param_bool(params, "insecure");
    let fragment = param_fragment(params);
    let fp = default_fp
        .or_else(|| param(params, "fp"))
        .unwrap_or("chrome")
        .to_string();

    let tls = match sec_mode.as_str() {
        "none" | "off" | "false" | "0" => None,
        _ => {
            // FiniteProto speaks strictly HTTP/1.1; always force HTTP/1.1 ALPN even if link has alpn=h2,http/1.1.
            let alpn = StringOrVec(vec!["http/1.1".to_string()]);
            Some(TlsConfig {
                enabled: true,
                server_name: sni,
                insecure,
                fragment,
                alpn,
                utls: Some(UtlsConfig {
                    enabled: true,
                    fingerprint: fp,
                }),
                ..Default::default()
            })
        }
    };

    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "finiteproto".to_string(),
            tag: name,
            server: Some(host),
            server_port: Some(port),
            uuid,
            client_id: Some(cid),
            secret: Some(sec),
            path: Some(path),
            host: Some(http_host),
            method,
            tls,
            ..Default::default()
        },
    })
}

fn parse_vless_finiteproto_link(u: SplitUri<'_>, default_fp: Option<&str>) -> Result<ParsedLink> {
    let uuid = {
        let from_user = percent_decode(u.userinfo);
        if !from_user.is_empty() {
            Some(from_user)
        } else {
            param(&u.params, "id").map(str::to_string)
        }
    };
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };

    let mut fp_id = param(&u.params, "fp_id")
        .or_else(|| param(&u.params, "fp_client_id"))
        .or_else(|| param(&u.params, "client_id"))
        .unwrap_or("")
        .to_string();
    let mut fp_secret = param(&u.params, "fp_secret")
        .or_else(|| param(&u.params, "fp_secret_hex"))
        .or_else(|| param(&u.params, "secret"))
        .unwrap_or("")
        .to_string();
    if (fp_id.is_empty() || fp_secret.is_empty())
        && let Some(extra_raw) = param(&u.params, "extra")
        && let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(extra_raw)
    {
        if fp_id.is_empty()
            && let Some(v) = map
                .get("fpClientId")
                .or_else(|| map.get("fp_id"))
                .and_then(|v| v.as_str())
        {
            fp_id = v.trim().to_string();
        }
        if fp_secret.is_empty()
            && let Some(v) = map
                .get("fpSecretHex")
                .or_else(|| map.get("fp_secret"))
                .and_then(|v| v.as_str())
        {
            fp_secret = v.trim().to_string();
        }
    }

    build_finiteproto_outbound(
        u.host, u.port, name, uuid, fp_id, fp_secret, None, &u.params, true, default_fp,
    )
}

fn parse_finiteproto_direct_link(rest: &str, default_fp: Option<&str>) -> Result<ParsedLink> {
    let u = split_uri(rest, 443)?;
    let uri_path = u.path.map(percent_decode);
    if u.userinfo.is_empty() {
        bail!("finiteproto link missing client_id credentials (v2 required)");
    }
    let (cid_raw, pwd_raw) = match u.userinfo.split_once(':') {
        Some((c, p)) => (percent_decode(c), percent_decode(p)),
        None => (percent_decode(u.userinfo), String::new()),
    };
    let secret = if !pwd_raw.is_empty() {
        pwd_raw
    } else {
        param(&u.params, "secret")
            .or_else(|| param(&u.params, "fp_secret"))
            .or_else(|| param(&u.params, "fp_secret_hex"))
            .unwrap_or("")
            .to_string()
    };
    let uuid = param(&u.params, "uuid").map(str::to_string);
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };

    build_finiteproto_outbound(
        u.host,
        u.port,
        name,
        uuid,
        cid_raw,
        secret,
        uri_path.as_deref(),
        &u.params,
        true,
        default_fp,
    )
}

fn parse_vmess_uri_link(rest: &str, default_fp: Option<&str>) -> Result<ParsedLink> {
    let u = split_uri(rest, 443)?;
    let userinfo = percent_decode(u.userinfo);
    let (userinfo_scy, uuid_raw) = match userinfo.split_once(':') {
        Some((scy, id)) => (Some(scy.trim()), id.trim()),
        None => (None, userinfo.trim()),
    };
    if uuid::Uuid::parse_str(uuid_raw).is_err() {
        bail!("vmess link has invalid UUID '{uuid_raw}'");
    }
    let uuid = uuid_raw.to_string();
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };
    let scy = param(&u.params, "encryption")
        .or_else(|| param(&u.params, "scy"))
        .or(userinfo_scy)
        .filter(|s| !s.is_empty())
        .unwrap_or("auto")
        .to_ascii_lowercase();
    let aid = match param(&u.params, "aid").or_else(|| param(&u.params, "alterid")) {
        Some(raw) => raw
            .parse::<u16>()
            .with_context(|| format!("invalid VMess alterId '{raw}'"))?,
        None => 0,
    };

    let mut params = u.params;
    if param(&params, "type").is_none()
        && let Some(net) = param(&params, "net").map(str::to_string)
    {
        params.insert("type".to_string(), net);
    }
    let transport = build_transport_from_params(&params);

    let tls_mode = param(&params, "security")
        .or_else(|| param(&params, "tls"))
        .unwrap_or("none")
        .to_ascii_lowercase();
    let tls = if matches!(tls_mode.as_str(), "tls" | "xtls" | "1" | "true") {
        let sni = param(&params, "sni")
            .or_else(|| param(&params, "servername"))
            .or_else(|| param(&params, "host"))
            .map(str::to_string)
            .or_else(|| Some(u.host.clone()));
        let insecure = param_bool(&params, "allowinsecure") || param_bool(&params, "insecure");
        let fragment = param_fragment(&params);
        let fp = default_fp
            .or_else(|| param(&params, "fp"))
            .unwrap_or("chrome")
            .to_string();
        Some(TlsConfig {
            enabled: true,
            server_name: sni,
            insecure,
            fragment,
            alpn: parse_alpn(&params),
            utls: Some(UtlsConfig {
                enabled: true,
                fingerprint: fp,
            }),
            ..Default::default()
        })
    } else {
        None
    };

    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "vmess".to_string(),
            tag: name,
            server: Some(u.host),
            server_port: Some(u.port),
            uuid: Some(uuid),
            security: Some(scy),
            alter_id: Some(aid),
            tls,
            transport,
            ..Default::default()
        },
    })
}

fn parse_vmess_link(rest: &str, default_fp: Option<&str>) -> Result<ParsedLink> {
    // Support both standard V2RayN base64 JSON (`vmess://eyJ...`) and URL-style
    // AEAD/fircd links (`vmess://<uuid>@<host>:<port>?...`).
    let before_frag = rest.split('#').next().unwrap_or(rest);
    let before_query = before_frag.split('?').next().unwrap_or(before_frag);
    if before_query.contains('@') {
        return parse_vmess_uri_link(rest, default_fp);
    }

    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum StrOrNum {
        Num(u64),
        Str(String),
    }
    impl StrOrNum {
        fn to_u16(&self) -> Result<u16> {
            match self {
                StrOrNum::Num(n) => {
                    u16::try_from(*n).context("VMess numeric field out of u16 range")
                }
                StrOrNum::Str(s) => {
                    let t = s.trim();
                    if t.is_empty() {
                        Ok(0)
                    } else {
                        t.parse::<u16>()
                            .with_context(|| format!("invalid VMess numeric field '{s}'"))
                    }
                }
            }
        }
    }
    #[derive(serde::Deserialize)]
    struct VmessJson {
        #[serde(default)]
        ps: Option<String>,
        #[serde(default)]
        add: Option<String>,
        #[serde(default)]
        port: Option<StrOrNum>,
        #[serde(default)]
        id: Option<String>,
        #[serde(default)]
        aid: Option<StrOrNum>,
        #[serde(default)]
        scy: Option<String>,
        #[serde(default)]
        net: Option<String>,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        tls: Option<String>,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Option<String>,
        #[serde(default)]
        fp: Option<String>,
    }

    let b64: String = rest
        .split('#')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if b64.is_empty() {
        bail!("empty vmess:// payload");
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&b64))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&b64))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&b64))
        .context("invalid base64 in vmess:// URI")?;
    let v: VmessJson = serde_json::from_slice(&decoded).context("invalid JSON in vmess:// URI")?;
    let host = v
        .add
        .as_deref()
        .unwrap_or("")
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() {
        bail!("vmess link missing 'add' server host");
    }
    let port = v
        .port
        .as_ref()
        .map(StrOrNum::to_u16)
        .transpose()?
        .unwrap_or(0);
    if port == 0 {
        bail!("vmess link missing valid 'port'");
    }
    let uuid = v.id.as_deref().unwrap_or("").trim().to_string();
    if uuid::Uuid::parse_str(&uuid).is_err() {
        bail!("vmess link has invalid UUID '{uuid}'");
    }
    let aid = v
        .aid
        .as_ref()
        .map(StrOrNum::to_u16)
        .transpose()?
        .unwrap_or(0);
    let scy_s = v.scy.as_deref().unwrap_or("").trim();
    let security = if scy_s.is_empty() {
        "auto".to_string()
    } else {
        scy_s.to_ascii_lowercase()
    };
    let ps_s = v.ps.as_deref().unwrap_or("").trim();
    let name = if ps_s.is_empty() {
        format!("{host}:{port}")
    } else {
        ps_s.to_string()
    };

    let net_s = v.net.as_deref().unwrap_or("").trim();
    let host_hdr_s = v.host.as_deref().unwrap_or("").trim();
    let path_s = v.path.as_deref().unwrap_or("").trim();
    let alpn_s = v.alpn.as_deref().unwrap_or("").trim();
    let tls_s = v.tls.as_deref().unwrap_or("").trim();
    let sni_s = v.sni.as_deref().unwrap_or("").trim();
    let fp_s = v.fp.as_deref().unwrap_or("").trim();

    let mut params = HashMap::new();
    if !net_s.is_empty() {
        params.insert("type".to_string(), net_s.to_ascii_lowercase());
    }
    if !host_hdr_s.is_empty() {
        params.insert("host".to_string(), host_hdr_s.to_string());
    }
    if !path_s.is_empty() {
        params.insert("path".to_string(), path_s.to_string());
    }
    if !alpn_s.is_empty() {
        params.insert("alpn".to_string(), alpn_s.to_string());
    }
    let transport = build_transport_from_params(&params);

    let tls = if tls_s.eq_ignore_ascii_case("tls") {
        let sni = if !sni_s.is_empty() {
            Some(sni_s.to_string())
        } else if !host_hdr_s.is_empty() {
            Some(host_hdr_s.to_string())
        } else {
            Some(host.clone())
        };
        let fp = default_fp
            .or_else(|| (!fp_s.is_empty()).then_some(fp_s))
            .unwrap_or("chrome")
            .to_string();
        Some(TlsConfig {
            enabled: true,
            server_name: sni,
            alpn: parse_alpn(&params),
            utls: Some(UtlsConfig {
                enabled: true,
                fingerprint: fp,
            }),
            ..Default::default()
        })
    } else {
        None
    };

    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "vmess".to_string(),
            tag: name,
            server: Some(host),
            server_port: Some(port),
            uuid: Some(uuid),
            security: Some(security),
            alter_id: Some(aid),
            tls,
            transport,
            ..Default::default()
        },
    })
}

fn parse_hysteria2_link(rest: &str) -> Result<ParsedLink> {
    let u = split_uri(rest, 443)?;
    let password = percent_decode(u.userinfo);
    if password.is_empty() {
        bail!("hysteria2 link missing auth password");
    }
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };
    let sni = param(&u.params, "sni").map(str::to_string);
    let insecure = param_bool(&u.params, "insecure") || param_bool(&u.params, "allowinsecure");
    let obfs = param(&u.params, "obfs").map(|t| ObfsConfig {
        obfs_type: t.to_string(),
        password: param(&u.params, "obfs-password").unwrap_or("").to_string(),
    });
    let up_mbps = param(&u.params, "upmbps").and_then(|v| v.parse::<u64>().ok());
    let down_mbps = param(&u.params, "downmbps").and_then(|v| v.parse::<u64>().ok());

    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "hysteria2".to_string(),
            tag: name,
            server: Some(u.host),
            server_port: Some(u.port),
            password: Some(password),
            obfs,
            up_mbps,
            down_mbps,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: sni,
                insecure,
                fragment: param_fragment(&u.params),
                alpn: parse_alpn(&u.params),
                ..Default::default()
            }),
            ..Default::default()
        },
    })
}

fn parse_trojan_link(rest: &str, default_fp: Option<&str>) -> Result<ParsedLink> {
    let u = split_uri(rest, 443)?;
    let password = percent_decode(u.userinfo);
    if password.is_empty() {
        bail!("trojan link missing password");
    }
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };
    let security = param(&u.params, "security")
        .unwrap_or("tls")
        .to_ascii_lowercase();
    let sni = param(&u.params, "sni")
        .or_else(|| param(&u.params, "peer"))
        .map(str::to_string);
    let insecure = param_bool(&u.params, "allowinsecure") || param_bool(&u.params, "insecure");
    let fp = default_fp
        .or_else(|| param(&u.params, "fp"))
        .unwrap_or("chrome")
        .to_string();
    let transport = build_transport_from_params(&u.params);
    let tls = match security.as_str() {
        "none" => None,
        "reality" => {
            let pbk = param(&u.params, "pbk")
                .ok_or_else(|| anyhow::anyhow!("trojan reality link missing pbk"))?
                .to_string();
            let sid = param(&u.params, "sid").unwrap_or("").to_string();
            Some(TlsConfig {
                enabled: true,
                server_name: sni,
                insecure,
                fragment: param_fragment(&u.params),
                alpn: parse_alpn(&u.params),
                utls: Some(UtlsConfig {
                    enabled: true,
                    fingerprint: fp,
                }),
                reality: Some(RealityConfig {
                    enabled: true,
                    public_key: pbk,
                    short_id: sid,
                }),
                ..Default::default()
            })
        }
        _ => Some(TlsConfig {
            enabled: true,
            server_name: sni,
            insecure,
            fragment: param_fragment(&u.params),
            alpn: parse_alpn(&u.params),
            utls: Some(UtlsConfig {
                enabled: true,
                fingerprint: fp,
            }),
            ..Default::default()
        }),
    };

    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "trojan".to_string(),
            tag: name,
            server: Some(u.host),
            server_port: Some(u.port),
            password: Some(password),
            tls,
            transport,
            ..Default::default()
        },
    })
}

fn decode_b64_flexible(s: &str) -> Result<Vec<u8>> {
    let trimmed = s.trim();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .context("invalid base64 payload")
}

fn parse_ss_link(rest: &str) -> Result<ParsedLink> {
    let (before_frag, frag_raw) = match rest.split_once('#') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let (body, _query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_frag, ""),
    };
    let body = body.trim_end_matches('/');

    let (method, password, host, port) = if let Some((user_raw, hp)) = body.rsplit_once('@') {
        let user_dec = percent_decode(user_raw);
        let (m, p) = if let Some((m_dec, p_dec)) = user_dec.split_once(':') {
            (m_dec.to_string(), p_dec.to_string())
        } else {
            let decoded = String::from_utf8(decode_b64_flexible(&user_dec)?)
                .context("SS userinfo not UTF-8")?;
            let (m, p) = decoded
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("SS userinfo missing ':'"))?;
            (m.to_string(), p.to_string())
        };
        let (h, port) = parse_host_port(hp, 0)?;
        (m, p, h, port)
    } else {
        let decoded =
            String::from_utf8(decode_b64_flexible(body)?).context("legacy SS link not UTF-8")?;
        let (mp, hp) = decoded
            .rsplit_once('@')
            .ok_or_else(|| anyhow::anyhow!("legacy SS link missing '@'"))?;
        let (m, p) = mp
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("legacy SS link missing ':'"))?;
        let (h, port) = parse_host_port(hp, 0)?;
        (m.to_string(), p.to_string(), h, port)
    };

    let frag = percent_decode(frag_raw);
    let name = if frag.is_empty() {
        format!("{host}:{port}")
    } else {
        frag
    };
    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "shadowsocks".to_string(),
            tag: name,
            server: Some(host),
            server_port: Some(port),
            method: Some(method),
            password: Some(password),
            ..Default::default()
        },
    })
}

fn parse_anytls_link(rest: &str) -> Result<ParsedLink> {
    let u = split_uri(rest, 443)?;
    let password = percent_decode(u.userinfo);
    if password.is_empty() {
        bail!("anytls link missing password");
    }
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };
    let sni = param(&u.params, "sni").map(str::to_string);
    let insecure = param_bool(&u.params, "insecure") || param_bool(&u.params, "allowinsecure");
    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "anytls".to_string(),
            tag: name,
            server: Some(u.host),
            server_port: Some(u.port),
            password: Some(password),
            tls: Some(TlsConfig {
                enabled: true,
                server_name: sni,
                insecure,
                fragment: param_fragment(&u.params),
                alpn: parse_alpn(&u.params),
                ..Default::default()
            }),
            ..Default::default()
        },
    })
}

fn split_userinfo_pair(raw: &str) -> (Option<String>, Option<String>) {
    if raw.is_empty() {
        return (None, None);
    }
    match raw.split_once(':') {
        Some((us, pw)) => (Some(percent_decode(us)), Some(percent_decode(pw))),
        None => (Some(percent_decode(raw)), None),
    }
}

fn parse_tuic_link(rest: &str) -> Result<ParsedLink> {
    let u = split_uri(rest, 443)?;
    let (uuid_raw, pass_raw) = u
        .userinfo
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("tuic link missing uuid:password"))?;
    let uuid = percent_decode(uuid_raw);
    let password = percent_decode(pass_raw);
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };
    let sni = param(&u.params, "sni").map(str::to_string);
    let insecure = param_bool(&u.params, "allow_insecure")
        || param_bool(&u.params, "insecure")
        || param_bool(&u.params, "allowinsecure");
    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "tuic".to_string(),
            tag: name,
            server: Some(u.host),
            server_port: Some(u.port),
            uuid: Some(uuid),
            password: Some(password),
            congestion_control: param(&u.params, "congestion_control").map(str::to_string),
            udp_relay_mode: param(&u.params, "udp_relay_mode").map(str::to_string),
            tls: Some(TlsConfig {
                enabled: true,
                server_name: sni,
                insecure,
                fragment: param_fragment(&u.params),
                alpn: parse_alpn(&u.params),
                ..Default::default()
            }),
            ..Default::default()
        },
    })
}

fn parse_naive_link(scheme: &str, rest: &str) -> Result<ParsedLink> {
    let u = split_uri(rest, 443)?;
    let (username, password) = split_userinfo_pair(u.userinfo);
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };
    let quic = scheme == "naive+quic" || param_bool(&u.params, "quic");
    let sni = param(&u.params, "sni").map(str::to_string);
    let insecure = param_bool(&u.params, "insecure") || param_bool(&u.params, "allowinsecure");
    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "naive".to_string(),
            tag: name,
            server: Some(u.host),
            server_port: Some(u.port),
            username,
            password,
            quic,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: sni,
                insecure,
                fragment: param_fragment(&u.params),
                ..Default::default()
            }),
            ..Default::default()
        },
    })
}

fn parse_socks_link(rest: &str) -> Result<ParsedLink> {
    let u = split_uri(rest, 1080)?;
    let (username, password) = split_userinfo_pair(u.userinfo);
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };
    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "socks".to_string(),
            tag: name,
            server: Some(u.host),
            server_port: Some(u.port),
            username,
            password,
            ..Default::default()
        },
    })
}

fn parse_mierus_link(rest: &str) -> Result<Vec<ParsedLink>> {
    let (before_frag, frag_raw) = match rest.split_once('#') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let (before_query, query_raw) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_frag, ""),
    };
    let authority = match before_query.find('/') {
        Some(idx) => &before_query[..idx],
        None => before_query,
    };
    let Some((userinfo, raw_host)) = authority.rsplit_once('@') else {
        bail!("mierus link missing user:password@host");
    };
    let (username_opt, password_opt) = split_userinfo_pair(userinfo);
    let username = username_opt
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("mierus link missing username"))?;
    let password = password_opt
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("mierus link missing password"))?;
    if username.len() > 64 {
        bail!("mierus link username exceeds 64 bytes");
    }

    let host_trimmed = raw_host.trim();
    let host = if let Some(after_open) = host_trimmed.strip_prefix('[') {
        let Some((ip6, tail)) = after_open.split_once(']') else {
            bail!("mierus link has unterminated IPv6 bracket");
        };
        if ip6.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("mierus link has invalid IPv6 host '{ip6}'");
        }
        if !tail.is_empty() {
            let Some(port_str) = tail.strip_prefix(':') else {
                bail!("mierus link has invalid host '{host_trimmed}'");
            };
            if !matches!(port_str.parse::<u16>(), Ok(1..=65535)) {
                bail!("mierus link has invalid host '{host_trimmed}'");
            }
        }
        ip6.to_string()
    } else if host_trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        host_trimmed.to_string()
    } else if let Some((h, p)) = host_trimmed.rsplit_once(':') {
        if h.contains(':') || h.is_empty() || !matches!(p.parse::<u16>(), Ok(1..=65535)) {
            bail!("mierus link has invalid host '{host_trimmed}'");
        }
        h.to_string()
    } else {
        host_trimmed.to_string()
    };
    if host.is_empty() {
        bail!("mierus link missing server host");
    }

    let mut ports: Vec<String> = Vec::new();
    let mut protocols: Vec<String> = Vec::new();
    let mut profile: Option<String> = None;
    let mut multiplexing: Option<String> = None;
    let mut mtu: Option<u32> = None;

    for pair in query_raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k).to_ascii_lowercase(), percent_decode(v)),
            None => (percent_decode(pair).to_ascii_lowercase(), String::new()),
        };
        let v_trimmed = v.trim().to_string();
        if v_trimmed.is_empty() {
            continue;
        }
        match k.as_str() {
            "port" => ports.push(v_trimmed),
            "protocol" => protocols.push(v_trimmed.to_ascii_uppercase()),
            "profile" => profile = Some(v_trimmed),
            "multiplexing" => multiplexing = Some(v_trimmed),
            "mtu" => {
                mtu = Some(
                    v_trimmed
                        .parse::<u32>()
                        .with_context(|| format!("mierus link has invalid mtu '{v_trimmed}'"))?,
                );
            }
            _ => {}
        }
    }

    if ports.is_empty() {
        bail!("mierus link missing port parameter");
    }
    if protocols.is_empty() {
        bail!("mierus link missing protocol parameter");
    }
    if protocols.len() == 1 && ports.len() > 1 {
        let proto = protocols[0].clone();
        protocols.resize(ports.len(), proto);
    }
    if ports.len() != protocols.len() {
        bail!("mierus link has mismatched port and protocol parameter counts");
    }

    let mut tcp_specs: Vec<String> = Vec::new();
    let mut udp_specs: Vec<String> = Vec::new();
    for (p, proto) in ports.into_iter().zip(protocols) {
        parse_port_spec_item(&p).with_context(|| format!("mierus link invalid port '{p}'"))?;
        match proto.as_str() {
            "TCP" => tcp_specs.push(p),
            "UDP" => udp_specs.push(p),
            other => bail!("mierus link unsupported protocol '{other}' (expected TCP or UDP)"),
        }
    }

    let fragment = percent_decode(frag_raw);
    let base_name = if !fragment.is_empty() {
        fragment
    } else if let Some(prof) = profile {
        prof
    } else {
        let first = tcp_specs
            .first()
            .or_else(|| udp_specs.first())
            .map(String::as_str)
            .unwrap_or("0");
        format!("{host}:{first}")
    };

    let multi_transport = !tcp_specs.is_empty() && !udp_specs.is_empty();
    let mut out = Vec::new();
    for (transport_name, specs) in [("TCP", tcp_specs), ("UDP", udp_specs)] {
        if specs.is_empty() {
            continue;
        }
        let name = if multi_transport {
            format!("{base_name}-{transport_name}")
        } else {
            base_name.clone()
        };
        let (server_port, server_ports) = if specs.len() == 1
            && !specs[0].contains('-')
            && !specs[0].contains(':')
            && let Ok(single) = specs[0].parse::<u16>()
        {
            (Some(single), StringOrVec::default())
        } else {
            (None, StringOrVec(specs))
        };
        out.push(ParsedLink {
            name: name.clone(),
            outbound: OutboundConfig {
                outbound_type: "mieru".to_string(),
                tag: name,
                server: Some(host.clone()),
                server_port,
                server_ports,
                username: Some(username.clone()),
                password: Some(password.clone()),
                transport: Some(TransportField::Name(transport_name.to_string())),
                multiplexing: multiplexing.clone(),
                mtu,
                ..Default::default()
            },
        });
    }
    Ok(out)
}

fn parse_http_link(scheme: &str, rest: &str) -> Result<ParsedLink> {
    let default_port = if scheme == "https" { 443 } else { 8080 };
    let u = split_uri(rest, default_port)?;
    let (username, password) = split_userinfo_pair(u.userinfo);
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };
    let tls = if scheme == "https" {
        Some(TlsConfig {
            enabled: true,
            server_name: param(&u.params, "sni").map(str::to_string),
            insecure: param_bool(&u.params, "insecure") || param_bool(&u.params, "allowinsecure"),
            fragment: param_fragment(&u.params),
            ..Default::default()
        })
    } else {
        None
    };
    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "http".to_string(),
            tag: name,
            server: Some(u.host),
            server_port: Some(u.port),
            username,
            password,
            tls,
            ..Default::default()
        },
    })
}

// --- TrustTunnel deep-link (`tt://?<TLV>` and `https://.../?d=<TLV>`) ---

const TT_MAX_VERSION: u64 = 1;
const TT_TAG_VERSION: u64 = 0x00;
const TT_TAG_HOSTNAME: u64 = 0x01;
const TT_TAG_ADDRESSES: u64 = 0x02;
const TT_TAG_CUSTOM_SNI: u64 = 0x03;
const TT_TAG_USERNAME: u64 = 0x05;
const TT_TAG_PASSWORD: u64 = 0x06;
const TT_TAG_SKIP_VERIFY: u64 = 0x07;
const TT_TAG_CERTIFICATE: u64 = 0x08;
const TT_TAG_ANTI_DPI: u64 = 0x0A;
const TT_TAG_NAME: u64 = 0x0C;

fn is_trusttunnel_connect_url(rest: &str) -> bool {
    let before_frag = rest.split('#').next().unwrap_or(rest);
    let Some((_, q)) = before_frag.split_once('?') else {
        return false;
    };
    let params = parse_query(q);
    param(&params, "d").is_some()
}

fn parse_trusttunnel_link(rest: &str) -> Result<Vec<ParsedLink>> {
    let before_frag = rest.split('#').next().unwrap_or(rest);
    let before_query = before_frag.split('?').next().unwrap_or(before_frag);
    if before_query.contains('@') {
        return Ok(vec![parse_trusttunnel_uri_link(rest)?]);
    }
    let payload = before_frag.strip_prefix('?').unwrap_or(before_frag).trim();
    decode_tt_payload(payload, "")
}

/// Parses `fircd`'s canonical TrustTunnel URI format (`vlink.c:354-410` / `sub.c:539-553`):
/// `tt://<user>:<pass>@<host>:<port>?type=tcp&security=tls&sni=<sni>[&record_fragment=1][&allowInsecure=1]#<name>`
fn parse_trusttunnel_uri_link(rest: &str) -> Result<ParsedLink> {
    let u = split_uri(rest, 443)?;
    let (username_opt, password_opt) = split_userinfo_pair(u.userinfo);
    let username = username_opt
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("trusttunnel URI missing username"))?;
    let password = password_opt
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("trusttunnel URI missing password"))?;
    let name = if u.fragment.is_empty() {
        format!("{}:{}", u.host, u.port)
    } else {
        u.fragment
    };
    let sni = param(&u.params, "sni")
        .or_else(|| param(&u.params, "servername"))
        .unwrap_or(&u.host)
        .to_string();
    let insecure = param_bool(&u.params, "allowinsecure")
        || param_bool(&u.params, "allow_insecure")
        || param_bool(&u.params, "insecure");
    let fragment = param_fragment(&u.params);
    let mut alpn = parse_alpn(&u.params);
    if alpn.0.is_empty() {
        alpn = StringOrVec(vec!["h2".to_string()]);
    }
    Ok(ParsedLink {
        name: name.clone(),
        outbound: OutboundConfig {
            outbound_type: "trusttunnel".to_string(),
            tag: name,
            server: Some(u.host),
            server_port: Some(u.port),
            username: Some(username),
            password: Some(password),
            quic: false,
            tls: Some(TlsConfig {
                enabled: true,
                server_name: Some(sni),
                insecure,
                alpn,
                fragment,
                ..Default::default()
            }),
            ..Default::default()
        },
    })
}

fn parse_trusttunnel_connect_url(rest: &str) -> Result<Vec<ParsedLink>> {
    let before_frag = rest.split('#').next().unwrap_or(rest);
    let (_, q) = before_frag
        .split_once('?')
        .ok_or_else(|| anyhow::anyhow!("trusttunnel connect-url missing query"))?;
    let params = parse_query(q);
    let payload = param(&params, "d")
        .ok_or_else(|| anyhow::anyhow!("trusttunnel connect-url missing 'd' param"))?;
    let label = param(&params, "name").unwrap_or("");
    decode_tt_payload(payload, label)
}

fn read_rfc9000_varint(b: &[u8]) -> Result<(u64, usize)> {
    if b.is_empty() {
        bail!("trusttunnel: truncated TLV varint");
    }
    let n = 1usize << (b[0] >> 6);
    if b.len() < n {
        bail!("trusttunnel: truncated varint ({n} bytes needed)");
    }
    let mut v = (b[0] & 0x3f) as u64;
    for &byte in &b[1..n] {
        v = (v << 8) | (byte as u64);
    }
    Ok((v, n))
}

/// Converts concatenated ASN.1 DER X.509 certificate(s) into PEM blocks without external x509 crates.
fn der_chain_to_pem(mut der: &[u8]) -> Result<String> {
    if der.is_empty() {
        bail!("trusttunnel: empty DER certificate");
    }
    let mut pem = String::new();
    while !der.is_empty() {
        if der.len() < 2 || der[0] != 0x30 {
            bail!("trusttunnel: invalid ASN.1 DER certificate sequence");
        }
        let (hdr_len, body_len) = if (der[1] & 0x80) == 0 {
            (2usize, der[1] as usize)
        } else {
            let count = (der[1] & 0x7f) as usize;
            if count == 0 || count > 4 || der.len() < 2 + count {
                bail!("trusttunnel: invalid ASN.1 DER length");
            }
            let mut l = 0usize;
            for &byte in &der[2..2 + count] {
                l = (l << 8) | (byte as usize);
            }
            (2 + count, l)
        };
        let total = hdr_len
            .checked_add(body_len)
            .ok_or_else(|| anyhow::anyhow!("trusttunnel: DER length overflow"))?;
        if der.len() < total {
            bail!("trusttunnel: truncated ASN.1 DER certificate");
        }
        let cert_der = &der[..total];
        der = &der[total..];
        let b64 = base64::engine::general_purpose::STANDARD.encode(cert_der);
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    Ok(pem)
}

fn decode_tt_payload(b64: &str, label_override: &str) -> Result<Vec<ParsedLink>> {
    if b64.is_empty() {
        bail!("trusttunnel: empty payload");
    }
    let raw = decode_b64_flexible(b64).context("trusttunnel: base64url decode")?;
    let mut data = raw.as_slice();

    let mut hostname = String::new();
    let mut addresses: Vec<String> = Vec::new();
    let mut custom_sni = String::new();
    let mut username = String::new();
    let mut password = String::new();
    let mut skip_verify = false;
    let mut certificate = String::new();
    let mut anti_dpi = false;
    let mut ep_name = String::new();

    while !data.is_empty() {
        let (tag, tn) = read_rfc9000_varint(data)?;
        data = &data[tn..];
        let (len_u64, ln) = read_rfc9000_varint(data)?;
        data = &data[ln..];
        let len = usize::try_from(len_u64).context("trusttunnel: TLV length overflow")?;
        if data.len() < len {
            bail!("trusttunnel: truncated TLV value");
        }
        let val = &data[..len];
        data = &data[len..];

        match tag {
            TT_TAG_VERSION => {
                let (v, _) = read_rfc9000_varint(val)?;
                if v > TT_MAX_VERSION {
                    bail!("trusttunnel: unsupported deep-link version {v}");
                }
            }
            TT_TAG_HOSTNAME => hostname = String::from_utf8_lossy(val).into_owned(),
            TT_TAG_ADDRESSES => addresses.push(String::from_utf8_lossy(val).into_owned()),
            TT_TAG_CUSTOM_SNI => custom_sni = String::from_utf8_lossy(val).into_owned(),
            TT_TAG_USERNAME => username = String::from_utf8_lossy(val).into_owned(),
            TT_TAG_PASSWORD => password = String::from_utf8_lossy(val).into_owned(),
            TT_TAG_SKIP_VERIFY => skip_verify = val == [1],
            TT_TAG_CERTIFICATE => certificate = der_chain_to_pem(val)?,
            TT_TAG_ANTI_DPI => anti_dpi = val == [1],
            TT_TAG_NAME => ep_name = String::from_utf8_lossy(val).into_owned(),
            _ => {}
        }
    }

    if hostname.is_empty() {
        bail!("trusttunnel: missing hostname");
    }
    if addresses.is_empty() {
        bail!("trusttunnel: missing addresses");
    }
    if username.is_empty() || password.is_empty() {
        bail!("trusttunnel: missing username or password");
    }

    let base_label = if !label_override.is_empty() {
        label_override.to_string()
    } else if !ep_name.is_empty() {
        ep_name
    } else {
        hostname.clone()
    };
    let sni = if custom_sni.is_empty() {
        hostname
    } else {
        custom_sni
    };
    let multi = addresses.len() > 1;
    let mut out = Vec::with_capacity(addresses.len());
    for (i, addr) in addresses.iter().enumerate() {
        let (host, port) = parse_host_port(addr, 0)?;
        let tag = if multi {
            format!("{base_label}-{}", i + 1)
        } else {
            base_label.clone()
        };
        let tls = TlsConfig {
            enabled: true,
            server_name: Some(sni.clone()),
            insecure: skip_verify,
            alpn: StringOrVec(vec!["h2".to_string()]),
            certificate: if certificate.is_empty() {
                StringOrVec::default()
            } else {
                StringOrVec(vec![certificate.clone()])
            },
            fragment: anti_dpi,
            ..Default::default()
        };
        out.push(ParsedLink {
            name: tag.clone(),
            outbound: OutboundConfig {
                outbound_type: "trusttunnel".to_string(),
                tag,
                server: Some(host),
                server_port: Some(port),
                username: Some(username.clone()),
                password: Some(password.clone()),
                quic: false,
                tls: Some(tls),
                ..Default::default()
            },
        });
    }
    Ok(out)
}

fn parse_bool_param(val: &str, key: &str) -> Result<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => bail!("invalid boolean for '{key}': '{other}'"),
    }
}

fn has_control_char(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

fn parse_desync_link(rest: &str) -> Result<ParsedLink> {
    if has_control_char(rest) {
        bail!("desync link contains control characters");
    }
    let (before_frag, frag_raw) = match rest.split_once('#') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let (before_query, query_raw) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_frag, ""),
    };
    let authority_preset = percent_decode(before_query.trim().trim_matches('/'))
        .trim()
        .to_string();
    let params = parse_query(query_raw);
    let fragment = percent_decode(frag_raw).trim().to_string();

    if has_control_char(&authority_preset) || has_control_char(&fragment) {
        bail!("desync link contains decoded control characters");
    }
    if authority_preset.is_empty() && params.is_empty() {
        bail!("empty desync link: preset or query parameters required");
    }

    let mut ob = OutboundConfig {
        outbound_type: "desync".to_string(),
        ..Default::default()
    };
    if !authority_preset.is_empty() {
        ob.preset = Some(authority_preset.clone());
    }

    let mut adaptive = DesyncAdaptiveConfig::default();
    let mut has_adaptive = false;

    for (raw_k, raw_v) in &params {
        if has_control_char(raw_k) || has_control_char(raw_v) {
            bail!("desync link parameter contains control characters");
        }
        let k = raw_k.trim().to_ascii_lowercase();
        let v = raw_v.trim();
        match k.as_str() {
            "preset" => {
                if !v.is_empty() {
                    ob.preset = Some(v.to_string());
                }
            }
            "mode" => {
                if !v.is_empty() {
                    ob.mode = Some(v.to_string());
                }
            }
            "strategy" => {
                if !v.is_empty() {
                    ob.strategy = Some(v.to_string());
                }
            }
            "split_pos" | "pos" => {
                if !v.is_empty() {
                    ob.split_pos = Some(v.to_string());
                }
            }
            "fake_sni" => {
                if !v.is_empty() {
                    ob.fake_sni = Some(v.to_string());
                }
            }
            "fake_sni_pool" => {
                if !v.is_empty() {
                    ob.fake_sni_pool = v
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                }
            }
            "fake_host" => {
                if !v.is_empty() {
                    ob.fake_host = Some(v.to_string());
                }
            }
            "repeats" => {
                if !v.is_empty() {
                    ob.repeats = Some(
                        v.parse::<u32>()
                            .map_err(|_| anyhow::anyhow!("invalid repeats '{v}'"))?,
                    );
                }
            }
            "ttl" | "fake_ttl" | "ip_ttl" => {
                if !v.is_empty() {
                    ob.ttl = Some(
                        v.parse::<u32>()
                            .map_err(|_| anyhow::anyhow!("invalid ttl '{v}'"))?,
                    );
                }
            }
            "fooling" => {
                if !v.is_empty() {
                    ob.fooling = Some(v.to_string());
                }
            }
            "autottl" => {
                if !v.is_empty() {
                    ob.autottl = Some(parse_bool_param(v, "autottl")?);
                }
            }
            "tlsrec_first" => {
                if !v.is_empty() {
                    ob.tlsrec_first = Some(parse_bool_param(v, "tlsrec_first")?);
                }
            }
            "udp_mode" => {
                if !v.is_empty() {
                    ob.udp_mode = Some(v.to_string());
                }
            }
            "udp_ttl" => {
                if !v.is_empty() {
                    ob.udp_ttl = Some(
                        v.parse::<u32>()
                            .map_err(|_| anyhow::anyhow!("invalid udp_ttl '{v}'"))?,
                    );
                }
            }
            "udp_repeats" => {
                if !v.is_empty() {
                    ob.udp_repeats = Some(
                        v.parse::<u32>()
                            .map_err(|_| anyhow::anyhow!("invalid udp_repeats '{v}'"))?,
                    );
                }
            }
            "auto_tune" => {
                if !v.is_empty() {
                    ob.auto_tune = Some(parse_bool_param(v, "auto_tune")?);
                }
            }
            "tlsrec_pos" => {
                if !v.is_empty() {
                    ob.tlsrec_pos = Some(v.to_string());
                }
            }
            "segment_order" | "order" => {
                if !v.is_empty() {
                    ob.segment_order = Some(v.to_string());
                }
            }
            "fake_placement" => {
                if !v.is_empty() {
                    ob.fake_placement = Some(v.to_string());
                }
            }
            "fake_delay" => {
                if !v.is_empty() {
                    ob.fake_delay = Some(v.to_string());
                }
            }
            "fake_tls_random" => {
                if !v.is_empty() {
                    ob.fake_tls_random = Some(parse_bool_param(v, "fake_tls_random")?);
                }
            }
            "fake_tls_size" => {
                if !v.is_empty() {
                    ob.fake_tls_size = Some(
                        v.parse::<u32>()
                            .map_err(|_| anyhow::anyhow!("invalid fake_tls_size '{v}'"))?,
                    );
                }
            }
            "fake_tls_template" => {
                if !v.is_empty() {
                    ob.fake_tls_template = Some(v.to_string());
                }
            }
            "http_mod" => {
                if !v.is_empty() {
                    ob.http_mod = Some(v.to_string());
                }
            }
            "hostfake_mode" => {
                if !v.is_empty() {
                    ob.hostfake_mode = Some(v.to_string());
                }
            }
            "quic_desync" => {
                if !v.is_empty() {
                    ob.quic_desync = Some(parse_bool_param(v, "quic_desync")?);
                }
            }
            "quic_repeats" => {
                if !v.is_empty() {
                    ob.quic_repeats = Some(
                        v.parse::<u32>()
                            .map_err(|_| anyhow::anyhow!("invalid quic_repeats '{v}'"))?,
                    );
                }
            }
            "quic_split_pos" => {
                if !v.is_empty() {
                    ob.quic_split_pos = Some(v.to_string());
                }
            }
            "quic_order" => {
                if !v.is_empty() {
                    ob.quic_order = Some(v.to_string());
                }
            }
            "bind_interface" => {
                if !v.is_empty() {
                    ob.bind_interface = Some(v.to_string());
                }
            }
            "foreign_interface" => {
                if !v.is_empty() {
                    ob.foreign_interface = Some(v.to_string());
                }
            }
            "desync_fallback" | "fallback" | "fallback_outbound" => {
                if !v.is_empty() {
                    ob.desync_fallback = Some(v.to_string());
                }
            }
            "max_attempts" => {
                if !v.is_empty() {
                    adaptive.max_attempts = Some(
                        v.parse::<usize>()
                            .map_err(|_| anyhow::anyhow!("invalid max_attempts '{v}'"))?,
                    );
                    has_adaptive = true;
                }
            }
            "max_concurrent" => {
                if !v.is_empty() {
                    adaptive.max_concurrent = Some(
                        v.parse::<usize>()
                            .map_err(|_| anyhow::anyhow!("invalid max_concurrent '{v}'"))?,
                    );
                    has_adaptive = true;
                }
            }
            "max_entries" => {
                if !v.is_empty() {
                    adaptive.max_entries = Some(
                        v.parse::<usize>()
                            .map_err(|_| anyhow::anyhow!("invalid max_entries '{v}'"))?,
                    );
                    has_adaptive = true;
                }
            }
            "adaptive_ttl" => {
                if !v.is_empty() {
                    adaptive.ttl = Some(v.to_string());
                    has_adaptive = true;
                }
            }
            "adaptive_timeout" => {
                if !v.is_empty() {
                    adaptive.timeout = Some(v.to_string());
                    has_adaptive = true;
                }
            }
            "max_buffer" => {
                if !v.is_empty() {
                    adaptive.max_buffer = Some(
                        v.parse::<usize>()
                            .map_err(|_| anyhow::anyhow!("invalid max_buffer '{v}'"))?,
                    );
                    has_adaptive = true;
                }
            }
            "network_id" => {
                if !v.is_empty() {
                    adaptive.network_id = Some(v.to_string());
                    has_adaptive = true;
                }
            }
            "fallback_while_learning" => {
                if !v.is_empty() {
                    adaptive.fallback_while_learning =
                        Some(parse_bool_param(v, "fallback_while_learning")?);
                    has_adaptive = true;
                }
            }
            "fallback_target" => {
                if !v.is_empty() {
                    adaptive.fallback_target = Some(v.to_string());
                    has_adaptive = true;
                }
            }
            // Known firc hybrid metadata params (accepted safely even if handled externally)
            "geoip_file" | "geoip_tag" | "dpi_sni" | "chain" => {}
            other => bail!("unsupported desync link parameter '{other}'"),
        }
    }
    if has_adaptive {
        ob.adaptive = Some(adaptive);
    }

    let name = if !fragment.is_empty() {
        fragment
    } else if let Some(p) = ob.preset.as_deref().filter(|s| !s.is_empty()) {
        format!("desync ({p})")
    } else if let Some(m) = ob.mode.as_deref().filter(|s| !s.is_empty()) {
        format!("desync ({m})")
    } else {
        "desync".to_string()
    };
    ob.tag = name.clone();
    Ok(ParsedLink { name, outbound: ob })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_trusttunnel_multi_address_deep_link() {
        // Exact TrustTunnel TLV fixture from awg-manager/internal/api/singbox_test.go
        let link = "tt://?AAEBAQ92cG4uZXhhbXBsZS5jb20CCzEuMi4zLjQ6NDQzAhJbMjAwMTpkYjg6OjFdOjg0NDMDD2Nkbi5leGFtcGxlLm9yZwUHcHJlbWl1bQYKczNjcmV0UGFzcwcBAQkBAgoBAQsNYWFiYmNjL2ZmZmZmZgwFTXVsdGkqBmZ1dHVyZQ0IBzEuMS4xLjE";
        let parsed = parse_proxy_link(link, None).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "Multi-1");
        assert_eq!(parsed[0].outbound.outbound_type, "trusttunnel");
        assert_eq!(parsed[0].outbound.server.as_deref(), Some("1.2.3.4"));
        assert_eq!(parsed[0].outbound.server_port, Some(443));
        assert_eq!(parsed[0].outbound.username.as_deref(), Some("premium"));
        assert_eq!(parsed[0].outbound.password.as_deref(), Some("s3cretPass"));
        let tls = parsed[0].outbound.tls.as_ref().unwrap();
        assert_eq!(tls.server_name.as_deref(), Some("cdn.example.org"));
        assert!(tls.insecure);
        assert!(tls.fragment);

        assert_eq!(parsed[1].name, "Multi-2");
        assert_eq!(parsed[1].outbound.server.as_deref(), Some("2001:db8::1"));
        assert_eq!(parsed[1].outbound.server_port, Some(8443));
    }

    #[test]
    fn parses_vless_hy2_ss_trojan_anytls_tuic_naive_links() {
        let vless = parse_proxy_link(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&pbk=abc&sid=01&sni=vk.com&flow=xtls-rprx-vision#Node1",
            None,
        )
        .unwrap();
        assert_eq!(vless[0].outbound.outbound_type, "vless");
        assert_eq!(vless[0].outbound.flow.as_deref(), Some("xtls-rprx-vision"));
        assert!(
            vless[0]
                .outbound
                .tls
                .as_ref()
                .unwrap()
                .reality
                .as_ref()
                .unwrap()
                .enabled
        );

        let hy2 = parse_proxy_link(
            "hy2://secret@5.6.7.8:8443?sni=hy.test&obfs=salamander&obfs-password=opw#HyNode",
            None,
        )
        .unwrap();
        assert_eq!(hy2[0].outbound.outbound_type, "hysteria2");
        assert_eq!(hy2[0].outbound.obfs.as_ref().unwrap().password, "opw");

        let ss =
            parse_proxy_link("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@9.9.9.9:8388#SSNode", None).unwrap();
        assert_eq!(ss[0].outbound.method.as_deref(), Some("aes-256-gcm"));
        assert_eq!(ss[0].outbound.password.as_deref(), Some("password"));

        let tr = parse_proxy_link("trojan://pw@t.example:443?sni=t.example#Tr", None).unwrap();
        assert_eq!(tr[0].outbound.outbound_type, "trojan");

        let any = parse_proxy_link("anytls://pw@a.example:443?sni=a.example#Any", None).unwrap();
        assert_eq!(any[0].outbound.outbound_type, "anytls");

        let tuic = parse_proxy_link(
            "tuic://11111111-2222-3333-4444-555555555555:pw@u.example:443#Tuic",
            None,
        )
        .unwrap();
        assert_eq!(tuic[0].outbound.outbound_type, "tuic");

        let naive = parse_proxy_link("naive+https://user:pass@n.example:443#Naive", None).unwrap();
        assert_eq!(naive[0].outbound.outbound_type, "naive");
        assert!(!naive[0].outbound.quic);
    }

    #[test]
    fn host_port_rejects_malformed_ipv6_and_percent_encoded_colon_in_userinfo() {
        assert!(parse_host_port("[]:443", 443).is_err());
        assert!(parse_host_port("[bad]:443", 443).is_err());
        assert!(parse_host_port("a:b:c", 443).is_err());
        assert!(parse_host_port("2001:db8::1", 0).is_err());
        assert_eq!(
            parse_host_port("2001:db8::1", 443).unwrap(),
            ("2001:db8::1".to_string(), 443)
        );

        let socks =
            parse_proxy_link("socks5://user%3Aname:pa%3Ass@127.0.0.1:1080#S", None).unwrap();
        assert_eq!(socks[0].outbound.username.as_deref(), Some("user:name"));
        assert_eq!(socks[0].outbound.password.as_deref(), Some("pa:ss"));

        let ss = parse_proxy_link("ss://aes-256-gcm:pa%3Ass@127.0.0.1:8388#SSPlain", None).unwrap();
        assert_eq!(ss[0].outbound.method.as_deref(), Some("aes-256-gcm"));
        assert_eq!(ss[0].outbound.password.as_deref(), Some("pa:ss"));

        assert!(is_supported_link_scheme("http://127.0.0.1:8080"));
        assert!(is_supported_link_scheme("https://proxy.example:443#NoAuth"));
        assert!(!is_supported_link_scheme("http://"));

        // Canonical `fircd` TrustTunnel URI format (IPv4 + bracketed IPv6 + record_fragment)
        let tt_v4 = parse_proxy_link(
            "tt://user%3A1:p%40ss@1.2.3.4:443?type=tcp&security=tls&sni=vpn.example.com&record_fragment=1&allowInsecure=1#FircTT",
            None,
        )
        .unwrap();
        assert_eq!(tt_v4.len(), 1);
        assert_eq!(tt_v4[0].name, "FircTT");
        assert_eq!(tt_v4[0].outbound.outbound_type, "trusttunnel");
        assert_eq!(tt_v4[0].outbound.server.as_deref(), Some("1.2.3.4"));
        assert_eq!(tt_v4[0].outbound.server_port, Some(443));
        assert_eq!(tt_v4[0].outbound.username.as_deref(), Some("user:1"));
        assert_eq!(tt_v4[0].outbound.password.as_deref(), Some("p@ss"));
        let tls = tt_v4[0].outbound.tls.as_ref().unwrap();
        assert_eq!(tls.server_name.as_deref(), Some("vpn.example.com"));
        assert!(tls.fragment);
        assert!(tls.insecure);
        assert_eq!(tls.alpn.0, vec!["h2".to_string()]);

        let tt_v6 = parse_proxy_link(
            "tt://alice:secret@[2001:db8::1]:8443?security=tls&sni=v6.example.com#TTv6",
            None,
        )
        .unwrap();
        assert_eq!(tt_v6[0].outbound.server.as_deref(), Some("2001:db8::1"));
        assert_eq!(tt_v6[0].outbound.server_port, Some(8443));
        assert!(!tt_v6[0].outbound.tls.as_ref().unwrap().fragment);

        let vless_frag = parse_proxy_link(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=ex.com&record_fragment=1#Frag",
            None,
        )
        .unwrap();
        assert!(vless_frag[0].outbound.tls.as_ref().unwrap().fragment);

        // Standard V2RayN base64 JSON `vmess://` URI
        let vmess_json = r#"{"v":"2","ps":"VMessNode","add":"vm.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":0,"scy":"aes-128-gcm","net":"ws","host":"ws.example.com","path":"/vm","tls":"tls","sni":"vm.example.com","fp":"chrome"}"#;
        let vmess_uri = format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(vmess_json)
        );
        assert!(is_supported_link_scheme(&vmess_uri));
        let vm = parse_proxy_link(&vmess_uri, None).unwrap();
        assert_eq!(vm[0].name, "VMessNode");
        assert_eq!(vm[0].outbound.outbound_type, "vmess");
        assert_eq!(vm[0].outbound.server.as_deref(), Some("vm.example.com"));
        assert_eq!(vm[0].outbound.server_port, Some(443));
        assert_eq!(vm[0].outbound.security.as_deref(), Some("aes-128-gcm"));
        assert_eq!(vm[0].outbound.alter_id, Some(0));
        assert_eq!(
            vm[0].outbound.tls.as_ref().unwrap().server_name.as_deref(),
            Some("vm.example.com")
        );
        let tr = vm[0]
            .outbound
            .transport
            .as_ref()
            .unwrap()
            .as_config()
            .unwrap();
        assert_eq!(tr.transport_type, "ws");
        assert_eq!(tr.path.as_deref(), Some("/vm"));

        // Real-world subscription panels often emit explicit JSON `null` for optional fields
        let vmess_nulls = r#"{"v":"2","ps":null,"add":"1.2.3.4","port":8443,"id":"11111111-2222-3333-4444-555555555555","aid":null,"scy":null,"net":null,"host":null,"path":null,"tls":null,"sni":null,"alpn":null,"fp":null}"#;
        let vmess_null_uri = format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(vmess_nulls)
        );
        let vm_null = parse_proxy_link(&vmess_null_uri, None).unwrap();
        assert_eq!(vm_null[0].name, "1.2.3.4:8443");
        assert_eq!(vm_null[0].outbound.security.as_deref(), Some("auto"));
        assert_eq!(vm_null[0].outbound.alter_id, Some(0));

        // Native `desync://` share links (firc / awg-manager format)
        assert!(is_supported_link_scheme("desync://?preset=auto#DPI"));
        let d1 = parse_proxy_link(
            "desync://zapret-21?ttl=3&foreign_interface=nwg3&udp_mode=auto#YouTube",
            None,
        )
        .unwrap();
        assert_eq!(d1[0].name, "YouTube");
        assert_eq!(d1[0].outbound.outbound_type, "desync");
        assert_eq!(d1[0].outbound.preset.as_deref(), Some("zapret-21"));
        assert_eq!(d1[0].outbound.ttl, Some(3));
        assert_eq!(d1[0].outbound.foreign_interface.as_deref(), Some("nwg3"));
        assert_eq!(d1[0].outbound.udp_mode.as_deref(), Some("auto"));

        let d2 = parse_proxy_link("desync://?preset=auto&max_buffer=4096#AutoDPI", None).unwrap();
        assert_eq!(d2[0].outbound.preset.as_deref(), Some("auto"));
        assert_eq!(
            d2[0].outbound.adaptive.as_ref().unwrap().max_buffer,
            Some(4096)
        );

        // R1 L1 regressions: bare desync://, percent-encoded control chars, unknown empty keys rejected
        assert!(!is_supported_link_scheme("desync://"));
        assert!(parse_proxy_link("desync://", None).is_err());
        assert!(parse_proxy_link("desync://split#bad%0aname", None).is_err());
        assert!(parse_proxy_link("desync://split?network_id=a%0db", None).is_err());
        assert!(parse_proxy_link("desync://split?bogus_unknown=", None).is_err());

        // URL-style `vmess://<uuid>@<host>:<port>?...` emitted by `fircd` over `--control`
        let vmess_url = "vmess://11111111-2222-3333-4444-555555555555@203.0.113.10:10042?encryption=auto&type=ws&security=tls&sni=vm.example.com&host=vm.example.com&path=%2Fvmws&fp=chrome#VMess-WS";
        assert!(is_supported_link_scheme(vmess_url));
        let vm_u = parse_proxy_link(vmess_url, None).unwrap();
        assert_eq!(vm_u.len(), 1);
        assert_eq!(vm_u[0].name, "VMess-WS");
        assert_eq!(vm_u[0].outbound.outbound_type, "vmess");
        assert_eq!(vm_u[0].outbound.server.as_deref(), Some("203.0.113.10"));
        assert_eq!(vm_u[0].outbound.server_port, Some(10042));
        assert_eq!(vm_u[0].outbound.security.as_deref(), Some("auto"));
        assert_eq!(
            vm_u[0]
                .outbound
                .tls
                .as_ref()
                .unwrap()
                .server_name
                .as_deref(),
            Some("vm.example.com")
        );
        let vm_u_tr = vm_u[0]
            .outbound
            .transport
            .as_ref()
            .unwrap()
            .as_config()
            .unwrap();
        assert_eq!(vm_u_tr.transport_type, "ws");
        assert_eq!(vm_u_tr.path.as_deref(), Some("/vmws"));

        // Shadowrocket-style `vmess://<scy>:<uuid>@<host>:<port>`
        let vmess_sr = "vmess://chacha20-poly1305:11111111-2222-3333-4444-555555555555@1.2.3.4:10041?type=tcp&security=none#VMess-TCP";
        let vm_sr = parse_proxy_link(vmess_sr, None).unwrap();
        assert_eq!(
            vm_sr[0].outbound.security.as_deref(),
            Some("chacha20-poly1305")
        );
        assert!(vm_sr[0].outbound.tls.is_none());

        // `mierus://` share links (single TCP port, UDP port range, and multi-transport)
        let mierus_tcp = "mierus://alice:p%40ss@203.0.113.10?profile=vps-mieru-tcp&port=10071&protocol=TCP&multiplexing=MULTIPLEXING_LOW#Mieru-TCP";
        assert!(is_supported_link_scheme(mierus_tcp));
        let mt = parse_proxy_link(mierus_tcp, None).unwrap();
        assert_eq!(mt.len(), 1);
        assert_eq!(mt[0].name, "Mieru-TCP");
        assert_eq!(mt[0].outbound.outbound_type, "mieru");
        assert_eq!(mt[0].outbound.server.as_deref(), Some("203.0.113.10"));
        assert_eq!(mt[0].outbound.server_port, Some(10071));
        assert!(mt[0].outbound.server_ports.0.is_empty());
        assert_eq!(mt[0].outbound.username.as_deref(), Some("alice"));
        assert_eq!(mt[0].outbound.password.as_deref(), Some("p@ss"));
        assert_eq!(
            mt[0].outbound.transport.as_ref().and_then(|t| t.as_name()),
            Some("TCP")
        );

        let mierus_udp = "mierus://alice:secret@203.0.113.10?profile=vps-mieru-udp&port=10072-10074&protocol=UDP";
        let mu = parse_proxy_link(mierus_udp, None).unwrap();
        assert_eq!(mu.len(), 1);
        assert_eq!(mu[0].name, "vps-mieru-udp");
        assert_eq!(mu[0].outbound.server_port, None);
        assert_eq!(
            mu[0].outbound.server_ports.0,
            vec!["10072-10074".to_string()]
        );
        assert_eq!(
            mu[0].outbound.transport.as_ref().and_then(|t| t.as_name()),
            Some("UDP")
        );

        let mierus_multi = "mierus://alice:secret@[2001:db8::1]?profile=dual&port=10071&protocol=TCP&port=10072-10074&protocol=UDP";
        let mm = parse_proxy_link(mierus_multi, None).unwrap();
        assert_eq!(mm.len(), 2);
        assert_eq!(mm[0].outbound.server.as_deref(), Some("2001:db8::1"));
        assert_eq!(mm[0].outbound.server_port, Some(10071));
        assert_eq!(
            mm[1].outbound.server_ports.0,
            vec!["10072-10074".to_string()]
        );

        // R1 L15 regressions: empty `type=` falls back to `net=ws`, and invalid IPv6/IPv4 host ports fail
        let vm_empty_type = "vmess://11111111-2222-3333-4444-555555555555@1.2.3.4:10042?type=&net=ws&path=%2Fws#VMess-EmptyType";
        let vm_et = parse_proxy_link(vm_empty_type, None).unwrap();
        assert_eq!(
            vm_et[0]
                .outbound
                .transport
                .as_ref()
                .unwrap()
                .as_config()
                .unwrap()
                .transport_type,
            "ws"
        );
        assert!(
            parse_proxy_link(
                "mierus://alice:secret@[::1]:notaport?port=10071&protocol=TCP",
                None
            )
            .is_err()
        );
        assert!(
            parse_proxy_link(
                "mierus://alice:secret@[::1]:0?port=10071&protocol=TCP",
                None
            )
            .is_err()
        );
        assert!(
            parse_proxy_link(
                "mierus://alice:secret@example.com:0?port=10071&protocol=TCP",
                None
            )
            .is_err()
        );
        assert!(
            parse_proxy_link(
                "mierus://alice:secret@[::1]:10071?port=10071&protocol=TCP",
                None
            )
            .is_ok()
        );
    }

    #[test]
    fn parses_finiteproto_direct_and_vless_v2_links() {
        let sec = "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01";
        assert!(is_supported_link_scheme(&format!(
            "fp://client1:{sec}@cdn.example.com:443?path=%2Fcdn-bridge#FP-Direct"
        )));
        assert!(is_supported_link_scheme(&format!(
            "finiteproto://client1:{sec}@cdn.example.com/custom-fp#FP-Alias"
        )));

        let direct = parse_proxy_link(
            &format!(
                "fp://client1:{sec}@cdn.example.com:8443/alt-path?host=edge.example.com&sni=edge.example.com&fp_method=head_get#FP-CDN"
            ),
            None,
        )
        .unwrap();
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].name, "FP-CDN");
        assert_eq!(direct[0].outbound.outbound_type, "finiteproto");
        assert_eq!(
            direct[0].outbound.server.as_deref(),
            Some("cdn.example.com")
        );
        assert_eq!(direct[0].outbound.server_port, Some(8443));
        assert_eq!(direct[0].outbound.client_id.as_deref(), Some("client1"));
        assert_eq!(direct[0].outbound.secret.as_deref(), Some(sec));
        assert_eq!(direct[0].outbound.path.as_deref(), Some("/alt-path"));
        assert_eq!(direct[0].outbound.host.as_deref(), Some("edge.example.com"));
        assert_eq!(direct[0].outbound.method.as_deref(), Some("head_get"));
        let tls = direct[0].outbound.tls.as_ref().expect("default TLS");
        assert!(tls.enabled);
        assert_eq!(tls.alpn.0, vec!["http/1.1".to_string()]);

        // VLESS-wrapped FiniteProto v2 link with omitted security= defaults to TLS + forced http/1.1 ALPN
        let vless_fp_default_tls = format!(
            "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?type=xhttp&alpn=h2,http/1.1&mode=finiteproto&fp_id=cid3&fp_secret={sec}#VLESS-FP-TLS"
        );
        let parsed_tls = parse_proxy_link(&vless_fp_default_tls, None).unwrap();
        let tls_v = parsed_tls[0]
            .outbound
            .tls
            .as_ref()
            .expect("VLESS FP defaults to TLS");
        assert!(tls_v.enabled);
        assert_eq!(tls_v.alpn.0, vec!["http/1.1".to_string()]);

        // VLESS-wrapped FiniteProto v2 link with explicit security=none stays plaintext
        let vless_fp = format!(
            "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?encryption=none&security=none&type=xhttp&host=cdn.example.com&path=%2Fcdn-bridge&mode=finiteproto&fp_v=2&fp_id=cid2&fp_secret={sec}&fp_method=post#VLESS-FP"
        );
        let parsed = parse_proxy_link(&vless_fp, None).unwrap();
        assert_eq!(parsed[0].outbound.outbound_type, "finiteproto");
        assert_eq!(parsed[0].outbound.client_id.as_deref(), Some("cid2"));
        assert_eq!(parsed[0].outbound.method.as_deref(), Some("post"));
        assert!(parsed[0].outbound.tls.is_none());

        // Legacy v1 or missing secret MUST be rejected
        assert!(
            parse_proxy_link(
                "fp://11111111-2222-3333-4444-555555555555@cdn.example.com:443#Legacy",
                None
            )
            .is_err()
        );
        assert!(
            parse_proxy_link(
                "fp://cid1:0000000000000000000000000000000000000000000000000000000000000000@cdn.example.com:443#Zero",
                None
            )
            .is_err()
        );
        assert!(
            parse_proxy_link(
                &format!("vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?mode=finiteproto&fp_v=1&fp_id=c&fp_secret={sec}"),
                None
            )
            .is_err()
        );
    }

    #[test]
    fn parses_slash_in_password_ss2022_encoded_colon_grpc_and_trojan_security() {
        // 1. Slash in Trojan password before `@` + security=none + gRPC leading `/` & authority
        let tr = parse_proxy_link(
            "trojan://abc/def+123@proxy.example.com:8443/?security=none&type=grpc&serviceName=/my-svc&authority=auth.example.com#TrNone",
            None,
        )
        .unwrap()
        .remove(0);
        assert_eq!(tr.outbound.password.as_deref(), Some("abc/def+123"));
        assert_eq!(tr.outbound.server.as_deref(), Some("proxy.example.com"));
        assert_eq!(tr.outbound.server_port, Some(8443));
        assert!(tr.outbound.tls.is_none());
        let tp = tr.outbound.transport.as_ref().unwrap().as_config().unwrap();
        assert_eq!(tp.service_name.as_deref(), Some("my-svc"));
        assert_eq!(tp.host.0, vec!["auth.example.com"]);

        // 2. Trojan with security=reality
        let tr_r = parse_proxy_link(
            "trojan://secret@1.2.3.4:443?security=reality&sni=example.com&pbk=pub123&sid=abcd#TrReal",
            None,
        )
        .unwrap()
        .remove(0);
        let reality = tr_r
            .outbound
            .tls
            .as_ref()
            .unwrap()
            .reality
            .as_ref()
            .unwrap();
        assert!(reality.enabled);
        assert_eq!(reality.public_key, "pub123");
        assert_eq!(reality.short_id, "abcd");

        // 3. SIP022 SS-2022 with percent-encoded `%3A` between method and base64 key
        let ss = parse_proxy_link(
            "ss://2022-blake3-aes-128-gcm%3A4L4k8pM2nQ9rT1vX3zB5cA%3D%3D@ss.example.com:8388#SS22",
            None,
        )
        .unwrap()
        .remove(0);
        assert_eq!(
            ss.outbound.method.as_deref(),
            Some("2022-blake3-aes-128-gcm")
        );
        assert_eq!(
            ss.outbound.password.as_deref(),
            Some("4L4k8pM2nQ9rT1vX3zB5cA==")
        );
    }

    #[test]
    fn split_uri_handles_at_in_path_and_finiteproto_slash_in_client_id() {
        let http = parse_proxy_link("http://proxy.example.com:8080/@status#HttpAt", None)
            .unwrap()
            .remove(0);
        assert_eq!(http.outbound.server.as_deref(), Some("proxy.example.com"));
        assert_eq!(http.outbound.server_port, Some(8080));
        assert!(http.outbound.username.is_none());
        assert!(http.outbound.password.is_none());

        let http_no_port =
            parse_proxy_link("http://proxy.example.com/user@example.com#HttpAt2", None)
                .unwrap()
                .remove(0);
        assert_eq!(
            http_no_port.outbound.server.as_deref(),
            Some("proxy.example.com")
        );
        assert_eq!(http_no_port.outbound.server_port, Some(8080));
        assert!(http_no_port.outbound.username.is_none());

        let tr = parse_proxy_link("trojan://pw@proxy.example.com:443/a@b#TrPathAt", None)
            .unwrap()
            .remove(0);
        assert_eq!(tr.outbound.password.as_deref(), Some("pw"));
        assert_eq!(tr.outbound.server.as_deref(), Some("proxy.example.com"));
        assert_eq!(tr.outbound.server_port, Some(443));

        let sec = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let fp_at = parse_proxy_link(
            &format!("fp://cid1:{sec}@cdn.example.com:443/api/@v2#FpAt"),
            None,
        )
        .unwrap()
        .remove(0);
        assert_eq!(fp_at.outbound.server.as_deref(), Some("cdn.example.com"));
        assert_eq!(fp_at.outbound.server_port, Some(443));
        assert_eq!(fp_at.outbound.path.as_deref(), Some("/api/@v2"));

        let fp_slash_cid = parse_proxy_link(
            &format!("fp://cid/sub:{sec}@cdn.example.com:443/api/@v2#FpSlashCid"),
            None,
        )
        .unwrap()
        .remove(0);
        assert_eq!(
            fp_slash_cid.outbound.server.as_deref(),
            Some("cdn.example.com")
        );
        assert_eq!(fp_slash_cid.outbound.server_port, Some(443));
        assert_eq!(fp_slash_cid.outbound.client_id.as_deref(), Some("cid/sub"));
        assert_eq!(fp_slash_cid.outbound.path.as_deref(), Some("/api/@v2"));
        assert!(
            !fp_slash_cid
                .outbound
                .path
                .as_deref()
                .unwrap_or("")
                .contains(sec),
            "fp shared secret must never leak into outbound.path"
        );

        // Bracketed IPv6 without explicit port + `@` in path must NOT hijack host.
        let http_v6 = parse_proxy_link("http://[2001:db8::1]/user@example.com#HttpV6At", None)
            .unwrap()
            .remove(0);
        assert_eq!(http_v6.outbound.server.as_deref(), Some("2001:db8::1"));
        assert_eq!(http_v6.outbound.server_port, Some(8080));
        assert!(http_v6.outbound.username.is_none());

        let http_v6_port =
            parse_proxy_link("http://[2001:db8::1]/@evil.example:9090#HttpV6AtPort", None)
                .unwrap()
                .remove(0);
        assert_eq!(http_v6_port.outbound.server.as_deref(), Some("2001:db8::1"));
        assert_eq!(http_v6_port.outbound.server_port, Some(8080));

        // Unescaped `/` AND `@` in userinfo must split at the real authority `@`, not leak secret into host.
        let tr_slash_at = parse_proxy_link(
            "trojan://ab/cd@ef@proxy.example.com:443/path#TrSlashAt",
            None,
        )
        .unwrap()
        .remove(0);
        assert_eq!(tr_slash_at.outbound.password.as_deref(), Some("ab/cd@ef"));
        assert_eq!(
            tr_slash_at.outbound.server.as_deref(),
            Some("proxy.example.com")
        );
        assert_eq!(tr_slash_at.outbound.server_port, Some(443));
    }
}
