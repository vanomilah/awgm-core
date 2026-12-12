use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use regex_lite::{Regex, RegexBuilder};
use serde::Serialize;

use awgm_proto::config::{Config, RouteConfig, RouteRuleConfig};
use awgm_proto::{Network, TargetAddr};

use crate::autolist::{AutolistEngine, AutolistRouteCheck, unwrap_v4_mapped};
use crate::fakeip::FakeIpPool;
use crate::ruleset::{
    RuleSetData, RuleSetMap, matches_strict_subdomain_set, matches_suffix_set, normalize_host,
    normalize_suffix, parse_ip_or_cidr, parse_port_range,
};

#[derive(Debug, Clone)]
pub struct MatchContext {
    pub inbound: String,
    pub network: Network,
    pub source_ip: Option<IpAddr>,
    pub target: TargetAddr,
    pub protocol: Option<String>,
    /// Domain sniffed from TLS SNI / HTTP Host even when `sniff_override_destination` is false.
    pub sniffed_domain: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    Route,
    Reject,
    HijackDns,
}

#[derive(Debug, Clone)]
pub struct RouteDecision {
    pub outbound: String,
    pub action: RouteAction,
    pub rule_name: String,
    pub rule_payload: String,
    /// Resolved domain if destination IP was a FakeIP.
    pub resolved_domain: Option<String>,
    /// True if evaluating sniffed domain/protocol could change the matched rule.
    /// Used by `tun` L3-bypass to ensure domain/protocol rules are never bypassed when `sniff` is enabled.
    pub needs_sniff: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
}

const MAX_LOGICAL_RULE_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogicalMode {
    And,
    Or,
}

enum RulePredicate {
    Simple(Box<SimplePredicate>),
    Logical {
        mode: LogicalMode,
        rules: Vec<CompiledRule>,
    },
}

struct SimplePredicate {
    inbounds: HashSet<String>,
    networks: HashSet<String>,
    protocols: HashSet<String>,
    domains: HashSet<String>,
    domain_suffixes: HashSet<String>,
    /// Strict subdomain-only suffixes (leading `.example.com`, matching `*.example.com`
    /// but not bare `example.com`), aligned with sing-box and `ruleset.rs`.
    domain_subdomains: HashSet<String>,
    domain_keywords: Vec<String>,
    domain_regexes: Vec<Regex>,
    ip_cidrs: Vec<IpNet>,
    source_ip_cidrs: Vec<IpNet>,
    ip_is_private: bool,
    ip_version: Option<u8>,
    ports: HashSet<u16>,
    port_ranges: Vec<(u16, u16)>,
    rule_sets: Vec<String>,
}

struct CompiledRule {
    predicate: RulePredicate,
    invert: bool,
    never_matches: bool,
    action: RouteAction,
    outbound: String,
    summary_type: String,
    summary_payload: String,
}

struct CompiledSniffRule {
    inbounds: HashSet<String>,
    networks: HashSet<String>,
    invert: bool,
    timeout: Duration,
    override_destination: Option<bool>,
}

impl CompiledSniffRule {
    fn matches(&self, inbound: &str, network: Network) -> bool {
        let mut ok = true;
        if !self.inbounds.is_empty() && !self.inbounds.contains(inbound) {
            ok = false;
        }
        if ok && !self.networks.is_empty() && !self.networks.contains(network.as_str()) {
            ok = false;
        }
        if self.invert { !ok } else { ok }
    }
}

const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_secs(3);
const MIN_SNIFF_TIMEOUT: Duration = Duration::from_millis(50);
const MAX_SNIFF_TIMEOUT: Duration = Duration::from_secs(5);

/// Non-matcher metadata/action keys that sing-box configs may attach to route rules
/// without narrowing which connections match.
const KNOWN_ROUTE_NON_MATCHER_KEYS: &[&str] = &[
    "tag",
    "strategy",
    "server",
    "disable_cache",
    "rewrite_ttl",
    "client_subnet",
    "override_address",
    "override_port",
    "network_strategy",
    "fallback_network_type",
    "fallback_delay",
    "udp_disable_domain_unmapping",
    "method",
    "no_drop",
    "tls_fragment",
    "tls_fragment_fallback_delay",
    "tls_record_fragment",
];

fn unsupported_route_matcher_keys(extra: &HashMap<String, serde_json::Value>) -> Vec<&str> {
    let mut keys: Vec<&str> = extra
        .keys()
        .map(String::as_str)
        .filter(|k| !KNOWN_ROUTE_NON_MATCHER_KEYS.contains(k))
        .collect();
    keys.sort_unstable();
    keys
}

fn parse_sniff_timeout(raw: Option<&str>) -> Duration {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_SNIFF_TIMEOUT;
    };
    let parsed = if let Some(v) = s.strip_suffix("ms") {
        v.trim().parse::<u64>().ok().map(Duration::from_millis)
    } else if let Some(v) = s.strip_suffix('s') {
        v.trim()
            .parse::<f64>()
            .ok()
            .and_then(|f| Duration::try_from_secs_f64(f).ok())
    } else if let Some(v) = s.strip_suffix('m') {
        v.trim()
            .parse::<u64>()
            .ok()
            .map(|m| Duration::from_secs(m.saturating_mul(60)))
    } else {
        s.parse::<u64>().ok().map(Duration::from_millis)
    };
    parsed
        .unwrap_or(DEFAULT_SNIFF_TIMEOUT)
        .clamp(MIN_SNIFF_TIMEOUT, MAX_SNIFF_TIMEOUT)
}

fn is_sniff_action(action: Option<&str>) -> bool {
    action
        .map(|s| s.trim().eq_ignore_ascii_case("sniff"))
        .unwrap_or(false)
}

fn is_non_terminating_action(action: Option<&str>) -> bool {
    matches!(
        action.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("sniff" | "route-options" | "resolve")
    )
}

fn is_private_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0
                || o[0] >= 240
                || v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // RFC 6598 CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xFE00) == 0xFC00 // ULA fc00::/7
                || (segs[0] & 0xFFC0) == 0xFE80 // Link-local fe80::/10
        }
    }
}

impl SimplePredicate {
    fn depends_on_sniff(&self, rule_sets: &HashMap<String, RuleSetData>) -> bool {
        if !self.protocols.is_empty()
            || !self.domains.is_empty()
            || !self.domain_suffixes.is_empty()
            || !self.domain_subdomains.is_empty()
            || !self.domain_keywords.is_empty()
            || !self.domain_regexes.is_empty()
        {
            return true;
        }
        self.rule_sets.iter().any(|tag| {
            rule_sets
                .get(tag)
                .is_some_and(RuleSetData::has_domain_rules)
        })
    }

    fn matches_non_sniff(
        &self,
        ctx: &MatchContext,
        route_ip: Option<IpAddr>,
        socket_ip: Option<IpAddr>,
    ) -> bool {
        if !self.inbounds.is_empty() && !self.inbounds.contains(&ctx.inbound) {
            return false;
        }
        if !self.networks.is_empty() && !self.networks.contains(ctx.network.as_str()) {
            return false;
        }
        if !self.ip_cidrs.is_empty() {
            let ip_ok =
                route_ip.is_some_and(|addr| self.ip_cidrs.iter().any(|n| n.contains(&addr)));
            if !ip_ok {
                return false;
            }
        }
        if self.ip_is_private && !route_ip.is_some_and(is_private_ip) {
            return false;
        }
        if let Some(ver) = self.ip_version {
            let ver_ok = matches!(
                (ver, socket_ip),
                (4, Some(IpAddr::V4(_))) | (6, Some(IpAddr::V6(_)))
            );
            if !ver_ok {
                return false;
            }
        }
        if !self.source_ip_cidrs.is_empty() {
            let src_ok = ctx
                .source_ip
                .map(unwrap_v4_mapped)
                .is_some_and(|addr| self.source_ip_cidrs.iter().any(|n| n.contains(&addr)));
            if !src_ok {
                return false;
            }
        }
        if !self.ports.is_empty() || !self.port_ranges.is_empty() {
            let port = ctx.target.port();
            let p_ok = self.ports.contains(&port)
                || self
                    .port_ranges
                    .iter()
                    .any(|&(lo, hi)| port >= lo && port <= hi);
            if !p_ok {
                return false;
            }
        }
        true
    }
}

impl CompiledRule {
    fn depends_on_sniff(&self, rule_sets: &HashMap<String, RuleSetData>) -> bool {
        if self.never_matches {
            return false;
        }
        match &self.predicate {
            RulePredicate::Simple(sp) => sp.depends_on_sniff(rule_sets),
            RulePredicate::Logical { rules, .. } => {
                rules.iter().any(|r| r.depends_on_sniff(rule_sets))
            }
        }
    }

    /// True if this rule (or any nested logical sub-rule / referenced `rule_set`) inverts a
    /// sniff-dependent predicate, so matching with `domain = None` could turn false once sniffed.
    fn has_inverted_sniff_predicate(&self, rule_sets: &HashMap<String, RuleSetData>) -> bool {
        if self.invert && self.depends_on_sniff(rule_sets) {
            return true;
        }
        match &self.predicate {
            RulePredicate::Simple(sp) => sp.rule_sets.iter().any(|tag| {
                rule_sets
                    .get(tag)
                    .is_some_and(RuleSetData::has_inverted_domain_rules)
            }),
            RulePredicate::Logical { rules, .. } => rules
                .iter()
                .any(|r| r.has_inverted_sniff_predicate(rule_sets)),
        }
    }

    /// True if sniffing TLS SNI / HTTP Host on `ctx` could plausibly change whether this rule matches.
    fn could_match_after_sniff(
        &self,
        ctx: &MatchContext,
        domain: Option<&str>,
        route_ip: Option<IpAddr>,
        socket_ip: Option<IpAddr>,
        rule_sets: &HashMap<String, RuleSetData>,
    ) -> bool {
        if self.never_matches {
            return false;
        }
        match &self.predicate {
            RulePredicate::Simple(p) => {
                if !p.depends_on_sniff(rule_sets) {
                    return false;
                }
                // TCP sniffer only identifies `"tls"` and `"http"` (never `"dns"` or `"quic"`).
                if ctx.network == Network::Tcp
                    && !p.protocols.is_empty()
                    && !p.protocols.contains("tls")
                    && !p.protocols.contains("http")
                {
                    return false;
                }
                p.matches_non_sniff(ctx, route_ip, socket_ip)
            }
            RulePredicate::Logical { mode, rules } => match mode {
                LogicalMode::And => {
                    let mut any_sniff = false;
                    for sr in rules {
                        if sr.could_match_after_sniff(ctx, domain, route_ip, socket_ip, rule_sets) {
                            any_sniff = true;
                        } else if !sr.matches(ctx, domain, route_ip, socket_ip, rule_sets) {
                            return false;
                        }
                    }
                    any_sniff
                }
                LogicalMode::Or => {
                    let mut any_sniff = false;
                    for sr in rules {
                        if sr.could_match_after_sniff(ctx, domain, route_ip, socket_ip, rule_sets) {
                            any_sniff = true;
                        } else if sr.matches(ctx, domain, route_ip, socket_ip, rule_sets) {
                            return false;
                        }
                    }
                    any_sniff
                }
            },
        }
    }

    fn compile(r: &RouteRuleConfig, default_outbound: &str, depth: usize) -> Result<Option<Self>> {
        if depth > MAX_LOGICAL_RULE_DEPTH {
            bail!("logical route rule exceeded maximum nesting depth ({MAX_LOGICAL_RULE_DEPTH})");
        }
        // Top-level sing-box 1.11+ modifier actions (`sniff`, `route-options`, `resolve`) do not
        // select an outbound; skipping them prevents short-circuiting subsequent route rules.
        if depth == 0 && is_non_terminating_action(r.action.as_deref()) {
            return Ok(None);
        }

        let rule_type_norm = r
            .rule_type
            .as_deref()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty());
        let is_logical = match rule_type_norm.as_deref() {
            None | Some("default") => false,
            Some("logical") => true,
            Some(other) => {
                bail!("unsupported route rule type '{other}' (expected 'default' or 'logical')")
            }
        };

        let predicate = if is_logical {
            if !r.inbound.0.is_empty()
                || !r.network.0.is_empty()
                || !r.protocol.0.is_empty()
                || !r.domain.0.is_empty()
                || !r.domain_suffix.0.is_empty()
                || !r.domain_keyword.0.is_empty()
                || !r.domain_regex.0.is_empty()
                || !r.ip_cidr.0.is_empty()
                || !r.source_ip_cidr.0.is_empty()
                || r.ip_is_private
                || r.ip_version.is_some()
                || !r.port.0.is_empty()
                || !r.port_range.0.is_empty()
                || !r.rule_set.0.is_empty()
            {
                bail!("logical route rule cannot combine leaf match fields with 'rules'");
            }
            let mode = match r
                .mode
                .as_deref()
                .map(|m| m.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("and") => LogicalMode::And,
                Some("or") => LogicalMode::Or,
                other => bail!(
                    "logical route rule requires mode 'and' or 'or' (got {:?})",
                    other
                ),
            };
            if r.rules.is_empty() {
                bail!("logical route rule must contain at least one sub-rule");
            }
            let mut sub_rules = Vec::with_capacity(r.rules.len());
            for sub in &r.rules {
                if let Some(compiled) = Self::compile(sub, default_outbound, depth + 1)? {
                    sub_rules.push(compiled);
                }
            }
            RulePredicate::Logical {
                mode,
                rules: sub_rules,
            }
        } else {
            if !r.rules.is_empty() || r.mode.as_deref().is_some_and(|m| !m.trim().is_empty()) {
                bail!("route rule sets 'rules' or 'mode' without type='logical'");
            }
            let mut domains = HashSet::new();
            for d in &r.domain.0 {
                let norm = normalize_host(d);
                if norm.is_empty() {
                    bail!("empty domain matcher '{d}' in route rule");
                }
                domains.insert(norm);
            }
            let mut domain_suffixes = HashSet::new();
            let mut domain_subdomains = HashSet::new();
            for s in &r.domain_suffix.0 {
                let trimmed = s.trim();
                if let Some(sub) = trimmed.strip_prefix('.') {
                    let norm = normalize_suffix(sub);
                    if norm.is_empty() {
                        bail!("empty domain_suffix matcher '{s}' in route rule");
                    }
                    domain_subdomains.insert(norm);
                } else {
                    let norm = normalize_suffix(trimmed);
                    if norm.is_empty() {
                        bail!("empty domain_suffix matcher '{s}' in route rule");
                    }
                    domain_suffixes.insert(norm);
                }
            }
            let mut domain_keywords = Vec::with_capacity(r.domain_keyword.0.len());
            for k in &r.domain_keyword.0 {
                let norm = k.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    bail!("empty domain_keyword matcher in route rule");
                }
                domain_keywords.push(norm);
            }
            const MAX_ROUTE_REGEX_SIZE: usize = 256 * 1024;
            let mut domain_regexes = Vec::with_capacity(r.domain_regex.0.len());
            for pat in &r.domain_regex.0 {
                let trimmed = pat.trim();
                if trimmed.is_empty() {
                    bail!("empty domain_regex matcher in route rule");
                }
                let re = RegexBuilder::new(trimmed)
                    .case_insensitive(true)
                    .size_limit(MAX_ROUTE_REGEX_SIZE)
                    .build()
                    .with_context(|| format!("invalid route domain_regex '{pat}'"))?;
                domain_regexes.push(re);
            }

            let mut ip_cidrs = Vec::new();
            for c in &r.ip_cidr.0 {
                ip_cidrs.push(parse_ip_or_cidr(c)?);
            }
            let mut source_ip_cidrs = Vec::new();
            for c in &r.source_ip_cidr.0 {
                source_ip_cidrs.push(parse_ip_or_cidr(c)?);
            }
            if let Some(ver) = r.ip_version
                && ver != 4
                && ver != 6
            {
                bail!("invalid route ip_version {ver} (expected 4 or 6)");
            }

            let ports: HashSet<u16> = r.port.0.iter().copied().collect();
            let mut port_ranges = Vec::new();
            for pr in &r.port_range.0 {
                port_ranges.push(parse_port_range(pr)?);
            }

            let inbounds: HashSet<String> = r.inbound.0.iter().cloned().collect();
            let networks: HashSet<String> =
                r.network.0.iter().map(|s| s.to_ascii_lowercase()).collect();
            let protocols: HashSet<String> = r
                .protocol
                .0
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();

            RulePredicate::Simple(Box::new(SimplePredicate {
                inbounds,
                networks,
                protocols,
                domains,
                domain_suffixes,
                domain_subdomains,
                domain_keywords,
                domain_regexes,
                ip_cidrs,
                source_ip_cidrs,
                ip_is_private: r.ip_is_private,
                ip_version: r.ip_version,
                ports,
                port_ranges,
                rule_sets: r.rule_set.0.clone(),
            }))
        };

        let action = match r
            .action
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("route") => RouteAction::Route,
            Some("reject") => RouteAction::Reject,
            Some("hijack-dns") => RouteAction::HijackDns,
            Some(other) => bail!("unsupported route rule action '{other}'"),
        };
        let outbound = r
            .outbound
            .clone()
            .unwrap_or_else(|| default_outbound.to_string());

        let unknown_keys = unsupported_route_matcher_keys(&r.extra);
        let child_disabled = match &predicate {
            RulePredicate::Logical { rules, .. } => rules.iter().any(Self::has_disabled_rule),
            RulePredicate::Simple(_) => false,
        };
        let never_matches = if !unknown_keys.is_empty() {
            log::warn!(
                "route rule contains unsupported matcher key(s) {:?}; disabling rule to prevent catch-all widening",
                unknown_keys
            );
            true
        } else if r.invert && child_disabled {
            log::warn!(
                "inverted logical route rule contains a disabled sub-rule; disabling parent to prevent catch-all widening"
            );
            true
        } else {
            false
        };

        let (summary_type, summary_payload) = build_rule_summary(r);

        Ok(Some(Self {
            predicate,
            invert: r.invert,
            never_matches,
            action,
            outbound,
            summary_type,
            summary_payload,
        }))
    }

    fn has_disabled_rule(&self) -> bool {
        self.never_matches
            || match &self.predicate {
                RulePredicate::Simple(_) => false,
                RulePredicate::Logical { rules, .. } => rules.iter().any(Self::has_disabled_rule),
            }
    }

    fn matches(
        &self,
        ctx: &MatchContext,
        domain: Option<&str>,
        route_ip: Option<IpAddr>,
        socket_ip: Option<IpAddr>,
        rule_sets: &HashMap<String, RuleSetData>,
    ) -> bool {
        if self.never_matches {
            return false;
        }
        let matched = match &self.predicate {
            RulePredicate::Logical { mode, rules } => match mode {
                LogicalMode::And => rules
                    .iter()
                    .all(|sr| sr.matches(ctx, domain, route_ip, socket_ip, rule_sets)),
                LogicalMode::Or => rules
                    .iter()
                    .any(|sr| sr.matches(ctx, domain, route_ip, socket_ip, rule_sets)),
            },
            RulePredicate::Simple(p) => {
                let mut ok = true;

                if !p.inbounds.is_empty() && !p.inbounds.contains(&ctx.inbound) {
                    ok = false;
                }
                if ok && !p.networks.is_empty() && !p.networks.contains(ctx.network.as_str()) {
                    ok = false;
                }
                if ok && !p.protocols.is_empty() {
                    match ctx.protocol.as_deref() {
                        Some(pr) if p.protocols.contains(pr) => {}
                        _ => ok = false,
                    }
                }

                // Domain criteria (OR across domain, domain_suffix, domain_keyword, domain_regex)
                let has_domain_cond = !p.domains.is_empty()
                    || !p.domain_suffixes.is_empty()
                    || !p.domain_subdomains.is_empty()
                    || !p.domain_keywords.is_empty()
                    || !p.domain_regexes.is_empty();
                if ok && has_domain_cond {
                    let d_ok = match domain {
                        Some(d) => {
                            p.domains.contains(d)
                                || (!p.domain_suffixes.is_empty()
                                    && matches_suffix_set(&p.domain_suffixes, d))
                                || (!p.domain_subdomains.is_empty()
                                    && matches_strict_subdomain_set(&p.domain_subdomains, d))
                                || p.domain_keywords.iter().any(|kw| d.contains(kw.as_str()))
                                || p.domain_regexes.iter().any(|re| re.is_match(d))
                        }
                        None => false,
                    };
                    if !d_ok {
                        ok = false;
                    }
                }

                if ok && !p.ip_cidrs.is_empty() {
                    let ip_ok = match route_ip {
                        Some(addr) => p.ip_cidrs.iter().any(|net| net.contains(&addr)),
                        None => false,
                    };
                    if !ip_ok {
                        ok = false;
                    }
                }

                if ok && p.ip_is_private {
                    let priv_ok = route_ip.is_some_and(is_private_ip);
                    if !priv_ok {
                        ok = false;
                    }
                }

                if ok && let Some(ver) = p.ip_version {
                    let ver_ok = matches!(
                        (ver, socket_ip),
                        (4, Some(IpAddr::V4(_))) | (6, Some(IpAddr::V6(_)))
                    );
                    if !ver_ok {
                        ok = false;
                    }
                }

                if ok && !p.source_ip_cidrs.is_empty() {
                    let src_ok = match ctx.source_ip.map(unwrap_v4_mapped) {
                        Some(addr) => p.source_ip_cidrs.iter().any(|net| net.contains(&addr)),
                        None => false,
                    };
                    if !src_ok {
                        ok = false;
                    }
                }

                let has_port_cond = !p.ports.is_empty() || !p.port_ranges.is_empty();
                if ok && has_port_cond {
                    let port = ctx.target.port();
                    let p_ok = p.ports.contains(&port)
                        || p.port_ranges
                            .iter()
                            .any(|&(lo, hi)| port >= lo && port <= hi);
                    if !p_ok {
                        ok = false;
                    }
                }

                if ok && !p.rule_sets.is_empty() {
                    let rs_ok = p.rule_sets.iter().any(|tag| {
                        rule_sets
                            .get(tag)
                            .map(|rs| rs.matches(domain, route_ip, ctx.target.port()))
                            .unwrap_or(false)
                    });
                    if !rs_ok {
                        ok = false;
                    }
                }

                ok
            }
        };

        if self.invert { !matched } else { matched }
    }
}

fn build_rule_summary(r: &RouteRuleConfig) -> (String, String) {
    if r.rule_type
        .as_deref()
        .map(str::trim)
        .is_some_and(|t| t.eq_ignore_ascii_case("logical"))
    {
        (
            "Logical".to_string(),
            r.mode.clone().unwrap_or_else(|| "or".to_string()),
        )
    } else if !r.domain.0.is_empty() {
        ("Domain".to_string(), r.domain.0.join(","))
    } else if !r.domain_suffix.0.is_empty() {
        ("DomainSuffix".to_string(), r.domain_suffix.0.join(","))
    } else if !r.domain_keyword.0.is_empty() {
        ("DomainKeyword".to_string(), r.domain_keyword.0.join(","))
    } else if !r.domain_regex.0.is_empty() {
        ("DomainRegex".to_string(), r.domain_regex.0.join(","))
    } else if !r.ip_cidr.0.is_empty() {
        ("IPCIDR".to_string(), r.ip_cidr.0.join(","))
    } else if r.ip_is_private {
        ("IPIsPrivate".to_string(), "true".to_string())
    } else if let Some(v) = r.ip_version {
        ("IPVersion".to_string(), v.to_string())
    } else if !r.rule_set.0.is_empty() {
        ("RuleSet".to_string(), r.rule_set.0.join(","))
    } else if !r.port.0.is_empty() {
        (
            "DstPort".to_string(),
            r.port
                .0
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(","),
        )
    } else if !r.inbound.0.is_empty() {
        ("Inbound".to_string(), r.inbound.0.join(","))
    } else {
        ("Match".to_string(), String::new())
    }
}

fn infer_autolist_outbound(cfg: &Config, fallback_outbound: &str) -> String {
    if let Some(ob) = cfg.outbounds.iter().find(|o| {
        matches!(
            o.outbound_type.trim().to_ascii_lowercase().as_str(),
            "selector" | "urltest" | "fallback"
        )
    }) {
        return ob.tag.clone();
    }
    if let Some(ob) = cfg.outbounds.iter().find(|o| {
        !matches!(
            o.outbound_type.trim().to_ascii_lowercase().as_str(),
            "direct" | "block" | "dns"
        )
    }) {
        return ob.tag.clone();
    }
    if let Some(ep) = cfg.endpoints.first() {
        return ep.tag.clone();
    }
    fallback_outbound.to_string()
}

pub struct Router {
    rules: Vec<CompiledRule>,
    sniff_rules: Vec<CompiledSniffRule>,
    rule_sets: RuleSetMap,
    block_outbounds: HashSet<String>,
    final_outbound: String,
    default_mark: Option<u32>,
    default_interface: Option<String>,
    fakeip: Option<Arc<FakeIpPool>>,
    autolist: RwLock<Arc<AutolistEngine>>,
}

impl Router {
    pub fn from_config(cfg: &Config, fakeip: Option<Arc<FakeIpPool>>) -> Result<Self> {
        let fallback_outbound = cfg
            .route
            .as_ref()
            .and_then(|r| r.final_outbound.clone())
            .or_else(|| cfg.outbounds.first().map(|o| o.tag.clone()))
            .or_else(|| cfg.endpoints.first().map(|e| e.tag.clone()))
            .unwrap_or_else(|| "direct".to_string());

        let route_cfg: RouteConfig = cfg.route.clone().unwrap_or_default();
        let mut rule_sets = HashMap::new();
        for rs_cfg in &route_cfg.rule_set {
            let data = RuleSetData::from_config(rs_cfg)?;
            rule_sets.insert(rs_cfg.tag.clone(), data);
        }

        let mut rules = Vec::with_capacity(route_cfg.rules.len());
        let mut sniff_rules = Vec::new();
        for r in &route_cfg.rules {
            if is_sniff_action(r.action.as_deref()) {
                let unknown = unsupported_route_matcher_keys(&r.extra);
                let has_unsupported_known = r
                    .rule_type
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("logical"))
                    || !r.rules.is_empty()
                    || !r.protocol.0.is_empty()
                    || !r.domain.0.is_empty()
                    || !r.domain_suffix.0.is_empty()
                    || !r.domain_keyword.0.is_empty()
                    || !r.domain_regex.0.is_empty()
                    || !r.ip_cidr.0.is_empty()
                    || !r.source_ip_cidr.0.is_empty()
                    || r.ip_is_private
                    || r.ip_version.is_some()
                    || !r.port.0.is_empty()
                    || !r.port_range.0.is_empty()
                    || !r.rule_set.0.is_empty();
                if !unknown.is_empty() || has_unsupported_known {
                    log::warn!(
                        "sniff route rule contains unsupported matcher(s) (extra={:?}); skipping rule to avoid catch-all widening",
                        unknown
                    );
                } else {
                    sniff_rules.push(CompiledSniffRule {
                        inbounds: r.inbound.0.iter().cloned().collect(),
                        networks: r.network.0.iter().map(|s| s.to_ascii_lowercase()).collect(),
                        invert: r.invert,
                        timeout: parse_sniff_timeout(r.timeout.as_deref()),
                        override_destination: r.override_destination,
                    });
                }
                continue;
            }
            if let Some(compiled) = CompiledRule::compile(r, &fallback_outbound, 0)? {
                rules.push(compiled);
            }
        }

        let block_outbounds: HashSet<String> = cfg
            .outbounds
            .iter()
            .filter(|o| o.outbound_type.trim().eq_ignore_ascii_case("block"))
            .map(|o| o.tag.clone())
            .collect();

        let autolist_outbound = infer_autolist_outbound(cfg, &fallback_outbound);
        let autolist = Arc::new(AutolistEngine::with_target_outbound(autolist_outbound));

        Ok(Self {
            rules,
            sniff_rules,
            rule_sets: Arc::new(RwLock::new(rule_sets)),
            block_outbounds,
            final_outbound: fallback_outbound,
            default_mark: route_cfg.default_mark,
            default_interface: route_cfg
                .default_interface
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            fakeip,
            autolist: RwLock::new(autolist),
        })
    }

    /// Builder-style attachment of a custom [`AutolistEngine`] before wrapping `Router` in `Arc`.
    pub fn with_autolist(self, engine: Arc<AutolistEngine>) -> Self {
        *self.autolist.write().unwrap_or_else(|e| e.into_inner()) = engine;
        self
    }

    /// Replaces the runtime [`AutolistEngine`] live (even when `Router` is already shared behind `Arc`).
    pub fn attach_autolist(&self, engine: Arc<AutolistEngine>) {
        *self.autolist.write().unwrap_or_else(|e| e.into_inner()) = engine;
    }

    /// Returns a handle to the active runtime [`AutolistEngine`].
    pub fn autolist(&self) -> Arc<AutolistEngine> {
        Arc::clone(&self.autolist.read().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn default_mark(&self) -> Option<u32> {
        self.default_mark
    }

    pub fn default_interface(&self) -> Option<&str> {
        self.default_interface.as_deref()
    }

    /// Returns `(timeout, override_destination)` if a top-level `action: "sniff"` route rule
    /// matches this inbound and network.
    pub fn sniff_config(
        &self,
        inbound: &str,
        network: Network,
    ) -> Option<(Duration, Option<bool>)> {
        self.sniff_rules
            .iter()
            .find(|r| r.matches(inbound, network))
            .map(|r| (r.timeout, r.override_destination))
    }

    pub fn rule_sets(&self) -> RuleSetMap {
        Arc::clone(&self.rule_sets)
    }

    /// Hot-swaps a compiled rule-set live (used by background remote `rule_set` fetchers).
    pub fn update_rule_set(&self, tag: String, data: RuleSetData) {
        let old = self
            .rule_sets
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tag, data);
        drop(old);
    }

    pub fn fakeip(&self) -> Option<&Arc<FakeIpPool>> {
        self.fakeip.as_ref()
    }

    pub fn final_outbound(&self) -> &str {
        &self.final_outbound
    }

    pub fn route(&self, ctx: &MatchContext) -> RouteDecision {
        self.route_inner(ctx, true)
    }

    /// Evaluates routing rules identically to [`Router::route`] without mutating Autolist hit
    /// counters or LRU recency (intended for speculative L3-bypass probes).
    pub fn route_peek(&self, ctx: &MatchContext) -> RouteDecision {
        self.route_inner(ctx, false)
    }

    fn route_inner(&self, ctx: &MatchContext, record_hit: bool) -> RouteDecision {
        let socket_ip = ctx.target.ip().map(unwrap_v4_mapped);
        let mut resolved_domain: Option<String> = None;
        let domain_owned: Option<String> = match &ctx.target {
            TargetAddr::Domain(d, _) => Some(normalize_host(d)).filter(|s| !s.is_empty()),
            TargetAddr::Ip(_) => {
                if let (Some(pool), Some(raw_ip)) = (&self.fakeip, socket_ip)
                    && let Some(d) = pool.lookup_domain(raw_ip)
                {
                    resolved_domain = Some(d.clone());
                    Some(d)
                } else {
                    ctx.sniffed_domain
                        .as_deref()
                        .map(normalize_host)
                        .filter(|s| !s.is_empty())
                }
            }
        };
        // Synthetic FakeIPs (e.g., `fc00::/18` inside ULA `fc00::/7`) are domain placeholders,
        // NOT real destination IPs; omit them from `ip_is_private` / `ip_cidr` / IP `rule_set`
        // matching even if the LRU entry was evicted or the daemon restarted.
        let is_fakeip = match (&self.fakeip, socket_ip) {
            (Some(pool), Some(ip)) => pool.contains(ip),
            _ => false,
        };
        let route_ip = if is_fakeip { None } else { socket_ip };

        let rs_guard = self.rule_sets.read().unwrap_or_else(|e| e.into_inner());
        let mut skipped_sniff_rule = false;
        let mut static_decision: Option<RouteDecision> = None;
        for rule in &self.rules {
            let could_flip = rule.could_match_after_sniff(
                ctx,
                domain_owned.as_deref(),
                route_ip,
                socket_ip,
                &rs_guard,
            );
            if rule.matches(ctx, domain_owned.as_deref(), route_ip, socket_ip, &rs_guard) {
                let needs_sniff = skipped_sniff_rule
                    || (could_flip && rule.has_inverted_sniff_predicate(&rs_guard));
                if matches!(rule.action, RouteAction::HijackDns | RouteAction::Reject)
                    || self.block_outbounds.contains(&rule.outbound)
                {
                    return RouteDecision {
                        outbound: rule.outbound.clone(),
                        action: rule.action,
                        rule_name: rule.summary_type.clone(),
                        rule_payload: rule.summary_payload.clone(),
                        resolved_domain,
                        needs_sniff,
                    };
                }
                static_decision = Some(RouteDecision {
                    outbound: rule.outbound.clone(),
                    action: rule.action,
                    rule_name: rule.summary_type.clone(),
                    rule_payload: rule.summary_payload.clone(),
                    resolved_domain: resolved_domain.clone(),
                    needs_sniff,
                });
                break;
            }
            if could_flip {
                skipped_sniff_rule = true;
            }
        }
        drop(rs_guard);

        // Dynamic runtime Autolist check (takes effect immediately without restarting the process).
        let fallback_outbound = static_decision
            .as_ref()
            .map(|d| d.outbound.as_str())
            .unwrap_or(&self.final_outbound);
        let autolist = self.autolist();
        let autolist_check = if record_hit {
            autolist.check_route_with_fallback(
                domain_owned.as_deref(),
                route_ip,
                ctx.network,
                Some(fallback_outbound),
            )
        } else {
            autolist.peek_route(
                domain_owned.as_deref(),
                route_ip,
                ctx.network,
                Some(fallback_outbound),
            )
        };

        match autolist_check {
            AutolistRouteCheck::Matched {
                hit,
                needs_sniff: autolist_needs_sniff,
            } => {
                let outbound = if hit.outbound.is_empty() {
                    self.final_outbound.clone()
                } else {
                    hit.outbound
                };
                let needs_sniff = autolist_needs_sniff
                    || static_decision
                        .as_ref()
                        .map(|d| d.needs_sniff)
                        .unwrap_or(skipped_sniff_rule);
                RouteDecision {
                    outbound,
                    action: RouteAction::Route,
                    rule_name: "Autolist".to_string(),
                    rule_payload: hit.matched_key,
                    resolved_domain,
                    needs_sniff,
                }
            }
            AutolistRouteCheck::NotMatched {
                needs_sniff: autolist_needs_sniff,
            } => {
                if let Some(mut dec) = static_decision {
                    dec.needs_sniff |= autolist_needs_sniff;
                    return dec;
                }
                RouteDecision {
                    outbound: self.final_outbound.clone(),
                    action: RouteAction::Route,
                    rule_name: "Match".to_string(),
                    rule_payload: String::new(),
                    resolved_domain,
                    needs_sniff: skipped_sniff_rule || autolist_needs_sniff,
                }
            }
        }
    }

    pub fn rules_info(&self) -> Vec<RuleInfo> {
        let mut out: Vec<RuleInfo> = self
            .rules
            .iter()
            .filter(|r| !r.never_matches)
            .map(|r| {
                let proxy = match r.action {
                    RouteAction::Route => r.outbound.clone(),
                    RouteAction::Reject => "reject".to_string(),
                    RouteAction::HijackDns => "hijack-dns".to_string(),
                };
                RuleInfo {
                    rule_type: r.summary_type.clone(),
                    payload: r.summary_payload.clone(),
                    proxy,
                }
            })
            .collect();
        out.push(RuleInfo {
            rule_type: "Match".to_string(),
            payload: String::new(),
            proxy: self.final_outbound.clone(),
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_proto::config::FakeIpConfig;

    #[test]
    fn routes_domain_suffix_cidr_and_fakeip_reverse() {
        let raw = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}
            ],
            "route": {
                "rules": [
                    {"domain_suffix": ".blocked.org", "outbound": "block"},
                    {"ip_cidr": "10.0.0.0/8", "outbound": "direct"}
                ],
                "final": "direct"
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let router = Router::from_config(&cfg, Some(Arc::clone(&pool))).unwrap();

        let fake_ip = pool.allocate_v4("sub.blocked.org");
        let decision = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port(&fake_ip.to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(decision.outbound, "block");
        assert_eq!(decision.resolved_domain.as_deref(), Some("sub.blocked.org"));

        // M7: sniffed_domain matches domain rules without overriding target when FakeIP wasn't used
        let sniff_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("93.184.216.34", 443),
            protocol: Some("tls".to_string()),
            sniffed_domain: Some("www.blocked.org".to_string()),
        });
        assert_eq!(sniff_dec.outbound, "block");
        assert!(sniff_dec.resolved_domain.is_none());
    }

    #[test]
    fn routes_logical_regex_private_ip_version_and_skips_modifiers() {
        let raw = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "direct", "tag": "lan"},
                {"type": "block", "tag": "block"}
            ],
            "route": {
                "rules": [
                    {"action": "sniff", "inbound": ["in-1"]},
                    {"action": "route-options", "network": "udp"},
                    {
                        "type": "logical",
                        "mode": "or",
                        "rules": [
                            {"protocol": "dns"},
                            {"port": [53]}
                        ],
                        "action": "hijack-dns"
                    },
                    {"action": "reject", "inbound": ["in-1"], "ip_version": 6},
                    {"domain_regex": ["^[^.]+$"], "outbound": "lan"},
                    {"ip_is_private": true, "outbound": "lan"}
                ],
                "final": "direct"
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        let router = Router::from_config(&cfg, None).unwrap();

        // 1. Modifier rules (`sniff`, `route-options`) must NOT short-circuit to `direct`
        let dns_port = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::from_host_port("8.8.8.8", 53),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(dns_port.action, RouteAction::HijackDns);

        // 2. IPv6 rejected by `ip_version: 6`
        let v6_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("2606:4700::1111", 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(v6_dec.action, RouteAction::Reject);

        // 3. Single-label hostname matched by `domain_regex: ["^[^.]+$"]`
        let single_label = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("keenetic", 80),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(single_label.outbound, "lan");

        // 4. Private IPv4 matched by `ip_is_private: true`
        let priv_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("192.168.90.1", 80),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(priv_dec.outbound, "lan");

        // 5. Public IPv4 falls through to `final`
        let pub_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("1.1.1.1", 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(pub_dec.outbound, "direct");

        // 6. IPv4-mapped IPv6 `::ffff:1.1.1.1` must be treated as IPv4 (NOT rejected by ip_version: 6)
        let mapped_dec = router.route(&MatchContext {
            inbound: "in-1".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::from_host_port("::ffff:1.1.1.1", 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(mapped_dec.action, RouteAction::Route);
        assert_eq!(mapped_dec.outbound, "direct");

        // 7. FakeIPv6 (`fc00::/18`) must NOT match `ip_is_private: true` (no VPN bypass),
        // and IPv4-mapped FakeIP (`::ffff:198.18.x.x`) must still reverse-resolve its domain.
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let raw_fip = r#"{
            "outbounds": [
                {"type": "direct", "tag": "lan"},
                {"type": "direct", "tag": "proxy"}
            ],
            "route": {
                "rules": [
                    {"ip_is_private": true, "outbound": "lan"},
                    {"domain_suffix": [".public.test"], "outbound": "proxy"}
                ],
                "final": "lan"
            }
        }"#;
        let fip_router = Router::from_config(
            &Config::from_json_str(raw_fip).unwrap(),
            Some(Arc::clone(&pool)),
        )
        .unwrap();
        let fake_v6 = pool.allocate_v6("app.public.test");
        let fip_v6_dec = fip_router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V6(fake_v6), 443)),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(fip_v6_dec.outbound, "proxy");
        assert_eq!(
            fip_v6_dec.resolved_domain.as_deref(),
            Some("app.public.test")
        );

        let fake_v4 = pool.allocate_v4("v4.public.test");
        let mapped_fake_v4 = fake_v4.to_ipv6_mapped();
        let fip_v4_mapped_dec = fip_router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V6(mapped_fake_v4), 443)),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(fip_v4_mapped_dec.outbound, "proxy");
        assert_eq!(
            fip_v4_mapped_dec.resolved_domain.as_deref(),
            Some("v4.public.test")
        );

        // Stale/evicted FakeIPv6 (`fc00::dead` inside `fc00::/18`) with sniffed domain
        // must STILL bypass `ip_is_private: true` and match domain rules.
        let stale_fake_v6: std::net::Ipv6Addr = "fc00::dead".parse().unwrap();
        let stale_dec = fip_router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V6(stale_fake_v6), 443)),
            protocol: Some("tls".to_string()),
            sniffed_domain: Some("evicted.public.test".to_string()),
        });
        assert_eq!(stale_dec.outbound, "proxy");

        // 8. Reject unknown rule_type, non-logical rule with `rules`, and logical rule with leaf fields
        let bad_type = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logcial","outbound":"direct"}]}}"#,
        )
        .unwrap();
        assert!(Router::from_config(&bad_type, None).is_err());

        let bad_nested = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"mode":"or","rules":[{"port":[53]}],"outbound":"direct"}]}}"#,
        )
        .unwrap();
        assert!(Router::from_config(&bad_nested, None).is_err());

        let bad_logical_leaf = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logical","mode":"and","domain":["a.test"],"rules":[{"port":[443]}],"outbound":"direct"}]}}"#,
        )
        .unwrap();
        assert!(Router::from_config(&bad_logical_leaf, None).is_err());
    }

    #[test]
    fn needs_sniff_ignores_non_tcp_protocol_rules_and_catches_inverted_subrules_and_rulesets() {
        // 1. Typical sing-box config: hijack-dns + UDP QUIC reject at top must NOT disable TCP L3 bypass
        let cfg1 = Config::from_json_str(
            r#"{
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {
                    "rules": [
                        {"protocol": ["dns"], "action": "hijack-dns"},
                        {"network": ["udp"], "protocol": ["quic"], "action": "reject"},
                        {"inbound": ["socks-in"], "domain_suffix": ["example.com"], "outbound": "direct"}
                    ],
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        let r1 = Router::from_config(&cfg1, None).unwrap();
        let d1 = r1.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
            protocol: None,
            sniffed_domain: None,
        });
        assert!(
            !d1.needs_sniff,
            "TCP flow should not require sniffing when earlier rules are dns/udp-quic/other-inbound"
        );

        // 2. Logical AND with inverted domain_suffix sub-rule MUST set needs_sniff=true on port 443,
        //    but NOT on port 80 where port=[443] already fails!
        let cfg2 = Config::from_json_str(
            r#"{
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {
                    "rules": [{
                        "type": "logical",
                        "mode": "and",
                        "rules": [
                            {"port": [443]},
                            {"domain_suffix": ["google.com"], "invert": true}
                        ],
                        "outbound": "direct"
                    }],
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        let r2 = Router::from_config(&cfg2, None).unwrap();
        let d_443 = r2.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("142.250.74.46:443".parse().unwrap()),
            protocol: None,
            sniffed_domain: None,
        });
        assert!(
            d_443.needs_sniff,
            "matched logical rule with inverted domain sub-rule must require sniffing"
        );
        let d_80 = r2.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("142.250.74.46:80".parse().unwrap()),
            protocol: None,
            sniffed_domain: None,
        });
        assert!(
            !d_80.needs_sniff,
            "port 80 cannot satisfy port=[443] so logical rule cannot flip after sniffing"
        );

        // 3. Non-inverted rule referencing inline rule_set with inverted domain rule MUST match
        //    on unsniffed IP traffic AND set needs_sniff=true, then flip to final when domain matches .ru
        let cfg3 = Config::from_json_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "direct", "tag": "proxy"}
                ],
                "route": {
                    "rule_set": [{
                        "tag": "not-ru",
                        "type": "inline",
                        "rules": [{"domain_suffix": ["ru"], "invert": true}]
                    }],
                    "rules": [{"rule_set": ["not-ru"], "outbound": "proxy"}],
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        let r3 = Router::from_config(&cfg3, None).unwrap();
        let d3 = r3.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(d3.outbound, "proxy");
        assert_eq!(d3.rule_name, "RuleSet");
        assert!(
            d3.needs_sniff,
            "matched rule referencing inverted domain rule_set must require sniffing"
        );
        let d3_ru = r3.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
            protocol: None,
            sniffed_domain: Some("ya.ru".to_string()),
        });
        assert_eq!(
            d3_ru.outbound, "direct",
            "inverted inline rule_set must stop matching once sniffed domain is ya.ru"
        );
    }

    #[test]
    fn autolist_runtime_routing_respects_hijack_reject_fakeip_and_needs_sniff() {
        use crate::autolist::{AutolistConfig, DpiFailureKind};

        let raw = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {"type": "selector", "tag": "vpn-main", "outbounds": ["direct"]}
            ],
            "route": {
                "rules": [
                    {"protocol": ["dns"], "action": "hijack-dns"},
                    {"network": ["udp"], "protocol": ["quic"], "action": "reject"},
                    {"domain_suffix": [".ads.blocked.example.com"], "outbound": "block"},
                    {"domain_suffix": [".ru"], "outbound": "direct"}
                ],
                "final": "direct"
            }
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        let pool = Arc::new(
            FakeIpPool::from_config(&FakeIpConfig {
                enabled: true,
                inet4_range: "198.18.0.0/15".to_string(),
                inet6_range: "fc00::/18".to_string(),
            })
            .unwrap(),
        );
        let router = Arc::new(Router::from_config(&cfg, Some(Arc::clone(&pool))).unwrap());
        assert_eq!(router.autolist().target_outbound(), "vpn-main");

        // Before autolist promotion: unsniffed TCP to public IP does NOT need sniff for autolist
        // (note: static `.ru` rule sets needs_sniff=true here, so verify separately below).
        let before = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("blocked.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(before.outbound, "direct");
        assert_eq!(before.rule_name, "Match");

        // Promote via DPI failures -> IMMEDIATELY routes through vpn-main without restart
        let autolist = router.autolist();
        for _ in 0..3 {
            autolist.record_failure(
                Some("blocked.example.com"),
                Some("93.184.216.34".parse().unwrap()),
                DpiFailureKind::TcpRstAfterClientHello,
            );
        }
        let after = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("sub.blocked.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(after.outbound, "vpn-main");
        assert_eq!(after.rule_name, "Autolist");
        assert_eq!(after.rule_payload, "blocked.example.com");

        // FakeIP reverse-resolved domain also hits autolist and preserves resolved_domain
        let fip = pool.allocate_v4("cdn.blocked.example.com");
        let fip_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip(std::net::SocketAddr::new(IpAddr::V4(fip), 443)),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(fip_dec.outbound, "vpn-main");
        assert_eq!(fip_dec.rule_name, "Autolist");
        assert_eq!(
            fip_dec.resolved_domain.as_deref(),
            Some("cdn.blocked.example.com")
        );

        // Static HijackDns & Reject rules STILL take precedence over Autolist!
        let quic_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::Domain("blocked.example.com".to_string(), 443),
            protocol: Some("quic".to_string()),
            sniffed_domain: None,
        });
        assert_eq!(quic_dec.action, RouteAction::Reject);

        let dns_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Udp,
            source_ip: None,
            target: TargetAddr::Domain("blocked.example.com".to_string(), 53),
            protocol: Some("dns".to_string()),
            sniffed_domain: None,
        });
        assert_eq!(dns_dec.action, RouteAction::HijackDns);

        // Explicit static `"type": "block"` outbound rule STILL takes precedence over Autolist!
        let block_sub = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("tracker.ads.blocked.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(block_sub.outbound, "block");
        assert_eq!(block_sub.rule_name, "DomainSuffix");

        // Manual add of a `.ru` domain overrides static direct rule immediately
        autolist.add_domain("special.ru", Some(600), None).unwrap();
        let ru_dec = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("special.ru".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(ru_dec.outbound, "vpn-main");
        assert_eq!(ru_dec.rule_name, "Autolist");

        // `attach_autolist` swaps engine live on Arc<Router>, and `needs_sniff` toggles cleanly
        let minimal_cfg = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"direct","tag":"custom-vpn"}],"route":{"final":"direct"}}"#,
        )
        .unwrap();
        let r_min = Arc::new(Router::from_config(&minimal_cfg, None).unwrap());
        let ip_ctx = MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("93.184.216.34:443".parse().unwrap()),
            protocol: None,
            sniffed_domain: None,
        };
        assert!(!r_min.route(&ip_ctx).needs_sniff);

        let custom = Arc::new(AutolistEngine::new(AutolistConfig {
            target_outbound: "custom-vpn".to_string(),
            ..AutolistConfig::default()
        }));
        custom.add_domain("snifftest.org", None, None).unwrap();
        r_min.attach_autolist(Arc::clone(&custom));
        assert!(
            r_min.route(&ip_ctx).needs_sniff,
            "active domain in autolist must enable TCP sniffing for L3 bypass"
        );
        custom.clear();
        assert!(
            !r_min.route(&ip_ctx).needs_sniff,
            "clearing autolist must restore zero-overhead L3 bypass"
        );

        // Legacy `"type": "dns"` outbound (DirectOutbound) must NOT be chosen over real proxy/endpoint
        let dns_cfg = Config::from_json_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "block", "tag": "block"},
                    {"type": "dns", "tag": "dns-out"}
                ],
                "endpoints": [
                    {"type": "masque", "tag": "warp-h3", "endpoint_v4": "162.159.198.1", "ipv4": "172.16.0.2"}
                ],
                "route": {"final": "direct"}
            }"#,
        )
        .unwrap();
        let r_dns = Router::from_config(&dns_cfg, None).unwrap();
        assert_eq!(r_dns.autolist().target_outbound(), "warp-h3");

        // All-VPN config (`final: "vpn-main"` == `autolist.target_outbound`):
        // default-outbound domains must NOT disable TCP L3-bypass (`needs_sniff == false`),
        // while a domain with a distinct custom outbound DOES enable sniffing (`needs_sniff == true`).
        let all_vpn_cfg = Config::from_json_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "selector", "tag": "vpn-main", "outbounds": ["direct"]},
                    {"type": "selector", "tag": "vpn-alt", "outbounds": ["direct"]}
                ],
                "route": {"final": "vpn-main"}
            }"#,
        )
        .unwrap();
        let r_vpn = Router::from_config(&all_vpn_cfg, None).unwrap();
        r_vpn
            .autolist()
            .add_domain("same-outbound.example.com", None, None)
            .unwrap();
        let peek_same = r_vpn.route_peek(&ip_ctx);
        assert_eq!(peek_same.outbound, "vpn-main");
        assert!(
            !peek_same.needs_sniff,
            "default-outbound autolist domain must not disable L3-bypass when final is already vpn-main"
        );
        r_vpn
            .autolist()
            .add_domain("alt-outbound.example.com", None, Some("vpn-alt"))
            .unwrap();
        assert!(
            r_vpn.route_peek(&ip_ctx).needs_sniff,
            "distinct per-domain outbound override must require TCP sniffing"
        );
        // `route_peek` must not increment Autolist hit counters even on direct domain matches
        let dom_ctx = MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("alt-outbound.example.com".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        };
        let peek_dom = r_vpn.route_peek(&dom_ctx);
        assert_eq!(peek_dom.outbound, "vpn-alt");
        assert_eq!(peek_dom.rule_name, "Autolist");
        assert_eq!(r_vpn.autolist().snapshot().stats.total_route_hits, 0);
    }

    #[test]
    fn sniff_action_rules_and_unknown_matcher_catchall_guard() {
        let cfg: Config = serde_json::from_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "block", "tag": "block"}
                ],
                "route": {
                    "default_interface": "eth2.2",
                    "rules": [
                        {"inbound": "tproxy-in", "action": "sniff", "timeout": "1500ms", "override_destination": true},
                        {"action": "sniff", "port": [443], "override_destination": true},
                        {"source_mac_address": ["aa:bb:cc:dd:ee:ff"], "outbound": "block"},
                        {"type": "logical", "mode": "or", "invert": true, "rules": [{"source_mac_address": ["aa:bb:cc:dd:ee:ff"]}], "outbound": "block"},
                        {"type": "logical", "mode": "or", "invert": true, "rules": [{"type": "logical", "mode": "and", "rules": [{"source_mac_address": ["aa:bb:cc:dd:ee:ff"]}, {"port": [443]}]}], "outbound": "block"},
                        {"domain_suffix": "blocked.test", "outbound": "block"}
                    ],
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        let router = Router::from_config(&cfg, None).unwrap();
        assert_eq!(router.default_interface(), Some("eth2.2"));
        assert_eq!(
            router.sniff_config("tproxy-in", Network::Tcp),
            Some((Duration::from_millis(1500), Some(true)))
        );
        assert_eq!(router.sniff_config("other-in", Network::Tcp), None);

        // Rule with unsupported `source_mac_address` must NOT widen into a catch-all!
        let normal_ctx = MatchContext {
            inbound: "tproxy-in".to_string(),
            network: Network::Tcp,
            source_ip: Some("192.168.1.50".parse().unwrap()),
            target: TargetAddr::Domain("allowed.test".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        };
        assert_eq!(router.route(&normal_ctx).outbound, "direct");

        // Subsequent supported rule still works normally.
        let blocked_ctx = MatchContext {
            target: TargetAddr::Domain("sub.blocked.test".to_string(), 443),
            ..normal_ctx
        };
        assert_eq!(router.route(&blocked_ctx).outbound, "block");
    }

    #[test]
    fn parse_sniff_timeout_handles_overflowing_f64_without_panic() {
        assert_eq!(parse_sniff_timeout(Some("1e30s")), DEFAULT_SNIFF_TIMEOUT);
        assert_eq!(parse_sniff_timeout(Some("-5s")), DEFAULT_SNIFF_TIMEOUT);
        assert_eq!(parse_sniff_timeout(Some("NaNs")), DEFAULT_SNIFF_TIMEOUT);
        assert_eq!(parse_sniff_timeout(Some("infs")), DEFAULT_SNIFF_TIMEOUT);
        assert_eq!(
            parse_sniff_timeout(Some("1.5s")),
            Duration::from_millis(1500)
        );
    }

    #[test]
    fn route_hardening_leading_dot_suffix_network_type_actions_blank_matchers_and_rules_info() {
        // 1. Leading-dot `domain_suffix: ".example.com"` matches subdomains ONLY, not bare apex.
        // 2. `network_type` is an unsupported matcher and must fail closed (never widen to catch-all).
        // 3. `rules_info()` omits disabled `never_matches` rules and reports `reject`/`hijack-dns`.
        let cfg = Config::from_json_str(
            r#"{
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "block", "tag": "block"}
                ],
                "route": {
                    "rules": [
                        {"network_type": ["wifi"], "outbound": "block"},
                        {"protocol": ["dns"], "action": "hijack-dns"},
                        {"port": [9999], "action": "reject"},
                        {"domain_suffix": [".strict.test", "both.test"], "outbound": "block"}
                    ],
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        let router = Router::from_config(&cfg, None).unwrap();

        // Bare apex does NOT match `.strict.test`, subdomain DOES match.
        let apex = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("strict.test".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(apex.outbound, "direct");
        let sub = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("a.strict.test".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(sub.outbound, "block");

        // Non-dotted `both.test` matches both apex and subdomain.
        let both_apex = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("both.test".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(both_apex.outbound, "block");
        let both_sub = router.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Domain("sub.both.test".to_string(), 443),
            protocol: None,
            sniffed_domain: None,
        });
        assert_eq!(both_sub.outbound, "block");

        // `needs_sniff` is true when `.strict.test` is the only domain rule.
        let strict_only = Config::from_json_str(
            r#"{
                "outbounds": [{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}],
                "route": {
                    "rules": [{"domain_suffix": [".onlysub.test"], "outbound": "block"}],
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        let r_strict = Router::from_config(&strict_only, None).unwrap();
        let dec_ip = r_strict.route(&MatchContext {
            inbound: "tun-in".to_string(),
            network: Network::Tcp,
            source_ip: None,
            target: TargetAddr::Ip("93.184.216.34:443".parse().unwrap()),
            protocol: None,
            sniffed_domain: None,
        });
        assert!(dec_ip.needs_sniff);

        // `rules_info()` omits disabled `network_type` rule and reports action names cleanly.
        let info = router.rules_info();
        assert_eq!(info.len(), 4); // hijack-dns, reject, domain_suffix, Match
        assert_eq!(info[0].proxy, "hijack-dns");
        assert_eq!(info[1].proxy, "reject");
        assert_eq!(info[2].proxy, "block");
        assert_eq!(info[3].proxy, "direct");

        // 4. Unrecognized action must be rejected.
        let bad_action = Config::from_json_str(
            r#"{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"port":[443],"action":"bogus-action"}]}}"#,
        )
        .unwrap();
        assert!(Router::from_config(&bad_action, None).is_err());

        // 5. Blank domain / domain_suffix / domain_keyword / domain_regex must be rejected.
        for bad_rule in [
            r#"{"domain":[""],"outbound":"direct"}"#,
            r#"{"domain_suffix":["."],"outbound":"direct"}"#,
            r#"{"domain_keyword":["   "],"outbound":"direct"}"#,
            r#"{"domain_regex":["  "],"outbound":"direct"}"#,
        ] {
            let raw = format!(
                r#"{{"outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"rules":[{bad_rule}]}}}}"#
            );
            let cfg = Config::from_json_str(&raw).unwrap();
            assert!(
                Router::from_config(&cfg, None).is_err(),
                "expected blank matcher rule {bad_rule} to fail"
            );
        }
    }
}
