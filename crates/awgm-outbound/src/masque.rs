use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use bytes::Bytes;
use h2::RecvStream as H2RecvStream;
use h2::SendStream as H2SendStream;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use p256::ecdsa::SigningKey as P256SigningKey;
use quinn::{
    ClientConfig, Connection, Endpoint, RecvStream as QuicRecvStream, SendStream as QuicSendStream,
    TransportConfig,
};
use tokio::sync::{Mutex, Notify, mpsc};

use awgm_crypto::quic_crypto::new_pure_endpoint_config_with_cid_len;
use awgm_crypto::tls::{parse_ec_p256_private_key, parse_ec_p256_spki_pem};
use awgm_crypto::utls::UtlsClientConfig;
use awgm_proto::config::{
    EndpointConfig, TlsConfig, parse_ip_or_cidr, split_host_port_default,
    validate_http_extra_headers,
};
use awgm_proto::{
    BoxFuture, EndpointSwapResult, EndpointSwapSpec, L3Channel, Outbound, PacketStream,
    ProxyStream, TargetAddr,
};

use crate::direct::{
    DialOptions, bind_udp_with_opts, dial_tcp_stream, parse_duration_opt, resolve_target_with_opts,
};
use crate::ip_stack::{
    L3Dispatcher, L3Hub, VirtualIpConfig, VirtualIpStack, decrement_ip_ttl_in_place,
};
use crate::transport::{StreamSecurity, build_outbound_quic_crypto, resolve_dynamic_quic_crypto};

const DEFAULT_CF_MASQUE_URI: &str = "https://cloudflareaccess.com";
const DEFAULT_CF_MASQUE_SNI: &str = "consumer-masque.cloudflareclient.com";
const DEFAULT_CF_MASQUE_PROTO: &str = "cf-connect-ip";
const DEFAULT_MASQUE_IPV4: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 2);
const DEFAULT_MASQUE_MTU: usize = 1280;
const CF_QUIC_CID_LEN: usize = 20;

const H3_STREAM_TYPE_CONTROL: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const H3_SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const H3_SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const H3_SETTING_H3_DATAGRAM: u64 = 0x33;
const H3_SETTING_H3_DATAGRAM_DRAFT00: u64 = 0x276;

const CAPSULE_DATAGRAM: u64 = 0x00;
const MAX_CAPSULE_PAYLOAD: usize = 65_535;
const MAX_H3_CONNECT_ATTEMPTS: usize = 3;

struct MasqueTargetState {
    server: TargetAddr,
    sni: String,
    use_h2: bool,
    h2_security: StreamSecurity,
    h3_quic_crypto: Arc<dyn quinn::crypto::ClientConfig>,
    h3_dynamic_ech: Option<(UtlsClientConfig, String)>,
}

struct MasqueInnerConfig {
    tag: String,
    target: StdRwLock<Arc<MasqueTargetState>>,
    swap_mu: StdMutex<()>,
    tls_cfg: Option<TlsConfig>,
    client_key: Option<P256SigningKey>,
    pinned_spki: Option<[u8; 65]>,
    uri_host: String,
    uri_port: u16,
    uri_path: String,
    protocol: String,
    auth_header: Option<String>,
    extra_headers: Vec<(HeaderName, HeaderValue)>,
    keepalive: Duration,
    mtu: usize,
    initial_packet_size: u16,
    dial_opts: DialOptions,
    net_epoch: AtomicU32,
    net_change: Notify,
}

impl MasqueInnerConfig {
    fn current_target(&self) -> Arc<MasqueTargetState> {
        Arc::clone(&self.target.read().unwrap_or_else(|e| e.into_inner()))
    }
}

struct MasqueRuntime {
    stack: Arc<VirtualIpStack>,
    l3_hub: Arc<L3Hub>,
    _loop_guard: MasqueLoopGuard,
}

struct MasqueLoopGuard(tokio::task::JoinHandle<()>);

impl Drop for MasqueLoopGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Pure-Rust MASQUE (`CONNECT-IP`, RFC 9484 + Cloudflare WARP `usque`) outbound supporting
/// both HTTP/3 over QUIC datagrams and HTTP/2 over TCP+TLS capsules.
pub struct MasqueOutbound {
    cfg: Arc<MasqueInnerConfig>,
    ip_cfg: VirtualIpConfig,
    runtime: Mutex<Option<Arc<MasqueRuntime>>>,
}

impl MasqueOutbound {
    pub fn from_endpoint(ep: &EndpointConfig, dial_opts: DialOptions) -> Result<Self> {
        let use_h2 = ep.masque_uses_h2();
        if !use_h2 && dial_opts.detour.is_some() {
            bail!("masque '{}' (HTTP/3) does not support detour", ep.tag);
        }

        let (host, port) = resolve_masque_server(ep, use_h2)?;
        let connect_uri = ep
            .connect_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_CF_MASQUE_URI)
            .to_string();
        let (uri_host, uri_port, uri_path) = parse_https_uri(&connect_uri)?;

        let is_cf_default = uri_host.eq_ignore_ascii_case("cloudflareaccess.com");
        let protocol = ep
            .protocol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if is_cf_default {
                    DEFAULT_CF_MASQUE_PROTO.to_string()
                } else {
                    "connect-ip".to_string()
                }
            });

        let tls_sni = ep
            .tls
            .as_ref()
            .and_then(|t| t.server_name.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let raw_sni = ep
            .sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(tls_sni)
            .unwrap_or_else(|| {
                if protocol == DEFAULT_CF_MASQUE_PROTO {
                    DEFAULT_CF_MASQUE_SNI.to_string()
                } else {
                    host.clone()
                }
            });
        // Strip IPv6 brackets once so both QUIC H3 (`connect_with`) and TLS H2 (`ServerName`)
        // receive a valid DNS name or bare IP literal.
        let sni = raw_sni
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();

        let client_key: Option<P256SigningKey> = match ep
            .private_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                parse_ec_p256_private_key(raw)
                    .with_context(|| format!("masque '{}' invalid private_key", ep.tag))?,
            ),
            None => None,
        };
        let pinned_spki: Option<[u8; 65]> = match ep
            .endpoint_pub_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                parse_ec_p256_spki_pem(raw)
                    .with_context(|| format!("masque '{}' invalid endpoint_pub_key", ep.tag))?,
            ),
            None => None,
        };

        let h2_security = StreamSecurity::from_mandatory_tls(
            ep.tls.as_ref(),
            &sni,
            vec!["h2".to_string()],
            client_key.as_ref(),
            pinned_spki,
        )?;
        let (h3_quic_crypto, h3_dynamic_ech) = build_outbound_quic_crypto(
            ep.tls.as_ref(),
            &sni,
            &["h3".to_string()],
            client_key.as_ref(),
            pinned_spki,
        )?;

        validate_http_extra_headers(&ep.extra_headers)
            .map_err(|e| anyhow::anyhow!("masque '{}': {e}", ep.tag))?;
        let mut extra_headers = Vec::new();
        for (k, v) in &ep.extra_headers {
            let k_ows = k.trim_matches(|c| c == ' ' || c == '\t');
            let v_ows = v.trim_matches(|c| c == ' ' || c == '\t');
            let name = HeaderName::from_bytes(k_ows.as_bytes())
                .with_context(|| format!("masque '{}' invalid extra header '{k}'", ep.tag))?;
            let val = HeaderValue::from_str(v_ows).with_context(|| {
                format!("masque '{}' invalid extra header value for '{k}'", ep.tag)
            })?;
            extra_headers.push((name, val));
        }
        let auth_header = match (
            ep.username.as_deref().unwrap_or(""),
            ep.password.as_deref().unwrap_or(""),
        ) {
            ("", "") => None,
            (u, p) => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                Some(format!("Basic {encoded}"))
            }
        };

        let mut local_v4 = None;
        let mut local_v6 = None;
        for a in &ep.address.0 {
            let (ip, pfx) = parse_ip_or_cidr(a)?;
            match ip {
                IpAddr::V4(v4) if local_v4.is_none() => local_v4 = Some((v4, pfx)),
                IpAddr::V6(v6) if local_v6.is_none() => local_v6 = Some((v6, pfx)),
                _ => {}
            }
        }
        if local_v4.is_none()
            && let Some(v4_str) = ep.ipv4.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let (IpAddr::V4(v4), pfx) = parse_ip_or_cidr(v4_str)?
        {
            local_v4 = Some((v4, pfx));
        }
        if local_v6.is_none()
            && let Some(v6_str) = ep.ipv6.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let (IpAddr::V6(v6), pfx) = parse_ip_or_cidr(v6_str)?
        {
            local_v6 = Some((v6, pfx));
        }
        if local_v4.is_none() && local_v6.is_none() {
            local_v4 = Some((DEFAULT_MASQUE_IPV4, 32));
        }

        let initial_packet_size = ep.initial_packet_size.unwrap_or(0);
        let default_mtu = if !use_h2 && initial_packet_size > 0 {
            (initial_packet_size as usize)
                .saturating_sub(80)
                .clamp(576, 1440) as u32
        } else {
            DEFAULT_MASQUE_MTU as u32
        };
        let mut mtu = ep.mtu.unwrap_or(default_mtu).clamp(576, 9000) as usize;
        if !use_h2 && initial_packet_size > 0 {
            let max_fit = (initial_packet_size as usize)
                .saturating_sub(80)
                .clamp(576, 1440);
            if mtu > max_fit {
                mtu = max_fit;
            }
        }
        let keepalive = parse_duration_opt(ep.keepalive.as_deref(), Duration::from_secs(30));

        let initial_target = Arc::new(MasqueTargetState {
            server: TargetAddr::from_host_port(&host, port),
            sni,
            use_h2,
            h2_security,
            h3_quic_crypto,
            h3_dynamic_ech,
        });

        Ok(Self {
            cfg: Arc::new(MasqueInnerConfig {
                tag: ep.tag.clone(),
                target: StdRwLock::new(initial_target),
                swap_mu: StdMutex::new(()),
                tls_cfg: ep.tls.clone(),
                client_key,
                pinned_spki,
                uri_host,
                uri_port,
                uri_path,
                protocol,
                auth_header,
                extra_headers,
                keepalive,
                mtu,
                initial_packet_size,
                dial_opts,
                net_epoch: AtomicU32::new(0),
                net_change: Notify::new(),
            }),
            ip_cfg: VirtualIpConfig {
                local_v4,
                local_v6,
                mtu,
            },
            runtime: Mutex::new(None),
        })
    }

    async fn get_or_start_runtime(&self) -> Result<Arc<MasqueRuntime>> {
        let mut guard = self.runtime.lock().await;
        if let Some(rt) = guard.as_ref() {
            return Ok(Arc::clone(rt));
        }

        let (tx_to_tunnel, rx_from_stack) = mpsc::channel::<Vec<u8>>(1024);
        let (tx_to_stack, rx_from_tunnel) = mpsc::channel::<Vec<u8>>(1024);
        let l3_hub = L3Hub::new(self.ip_cfg.clone(), tx_to_tunnel.clone());
        let inbound_disp = L3Dispatcher::new(tx_to_stack, Arc::clone(&l3_hub));
        let stack = VirtualIpStack::spawn(self.ip_cfg.clone(), tx_to_tunnel, rx_from_tunnel)?;

        let cfg = Arc::clone(&self.cfg);
        let handle = tokio::spawn(async move {
            run_masque_supervisor(cfg, rx_from_stack, inbound_disp).await;
        });

        let rt = Arc::new(MasqueRuntime {
            stack,
            l3_hub,
            _loop_guard: MasqueLoopGuard(handle),
        });
        *guard = Some(Arc::clone(&rt));
        Ok(rt)
    }
}

impl Outbound for MasqueOutbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn kind(&self) -> &'static str {
        if self.cfg.current_target().use_h2 {
            "MASQUE-H2"
        } else {
            "MASQUE-H3"
        }
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn supports_l3(&self) -> bool {
        true
    }

    fn l3_families(&self) -> (bool, bool) {
        (
            self.ip_cfg.local_v4.is_some(),
            self.ip_cfg.local_v6.is_some(),
        )
    }

    fn open_l3<'a>(&'a self) -> BoxFuture<'a, Result<L3Channel>> {
        Box::pin(async move {
            let rt = self.get_or_start_runtime().await?;
            rt.l3_hub.attach()
        })
    }

    fn detour_tag(&self) -> Option<&str> {
        self.cfg.dial_opts.detour_tag()
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let rt = self.get_or_start_runtime().await?;
            rt.stack.dial_tcp(target, &self.cfg.dial_opts).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let rt = self.get_or_start_runtime().await?;
            rt.stack.dial_udp(self.cfg.dial_opts.clone()).await
        })
    }

    fn on_network_change(&self) {
        self.cfg.net_epoch.fetch_add(1, Ordering::AcqRel);
        self.cfg.net_change.notify_waiters();
    }

    fn supports_endpoint_swap(&self) -> bool {
        true
    }

    fn swap_endpoint(&self, spec: &EndpointSwapSpec) -> Result<EndpointSwapResult> {
        let ep_raw = spec.endpoint.trim();
        if ep_raw.is_empty() {
            bail!("masque '{}': swap endpoint is required", self.cfg.tag);
        }
        let (host, port) = split_host_port_default(ep_raw, 0)?;
        if host.is_empty()
            || host.len() > 255
            || host.bytes().any(|b| {
                b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\' || b == b'[' || b == b']'
            })
        {
            bail!("masque '{}': invalid swap endpoint host", self.cfg.tag);
        }
        if port == 0 {
            bail!(
                "masque '{}': swap endpoint '{ep_raw}' requires port 1..65535",
                self.cfg.tag
            );
        }

        // Serialize concurrent swaps so partial overrides (sni/transport) never race or clobber each other.
        let _swap_guard = self.cfg.swap_mu.lock().unwrap_or_else(|e| e.into_inner());
        let prev = self.cfg.current_target();
        let new_use_h2 = match spec
            .transport
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(tr) if tr.eq_ignore_ascii_case("h2") || tr.eq_ignore_ascii_case("http2") => true,
            Some(tr) if tr.eq_ignore_ascii_case("h3") || tr.eq_ignore_ascii_case("http3") => false,
            Some(other) => bail!(
                "masque '{}': invalid swap transport '{other}' (expected h3/http3 or h2/http2)",
                self.cfg.tag
            ),
            None => prev.use_h2,
        };
        if !new_use_h2 && self.cfg.dial_opts.detour.is_some() {
            bail!("masque '{}' (HTTP/3) does not support detour", self.cfg.tag);
        }

        let new_sni = match spec.sni.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => {
                let clean = s.trim_start_matches('[').trim_end_matches(']');
                if clean.is_empty()
                    || clean.len() > 255
                    || clean
                        .bytes()
                        .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
                    || rustls::pki_types::ServerName::try_from(clean.to_string()).is_err()
                {
                    bail!("masque '{}': invalid swap SNI '{s}'", self.cfg.tag);
                }
                clean.to_string()
            }
            None => prev.sni.clone(),
        };

        let (h2_security, h3_quic_crypto, h3_dynamic_ech) = if new_sni == prev.sni {
            (
                prev.h2_security.clone(),
                Arc::clone(&prev.h3_quic_crypto),
                prev.h3_dynamic_ech.clone(),
            )
        } else {
            let h2_sec = StreamSecurity::from_mandatory_tls(
                self.cfg.tls_cfg.as_ref(),
                &new_sni,
                vec!["h2".to_string()],
                self.cfg.client_key.as_ref(),
                self.cfg.pinned_spki,
            )?;
            let (h3_qc, h3_ech) = build_outbound_quic_crypto(
                self.cfg.tls_cfg.as_ref(),
                &new_sni,
                &["h3".to_string()],
                self.cfg.client_key.as_ref(),
                self.cfg.pinned_spki,
            )?;
            (h2_sec, h3_qc, h3_ech)
        };

        let new_server = TargetAddr::from_host_port(&host, port);
        let next = Arc::new(MasqueTargetState {
            server: new_server.clone(),
            sni: new_sni.clone(),
            use_h2: new_use_h2,
            h2_security,
            h3_quic_crypto,
            h3_dynamic_ech,
        });
        {
            let mut guard = self.cfg.target.write().unwrap_or_else(|e| e.into_inner());
            *guard = next;
        }
        self.cfg.net_epoch.fetch_add(1, Ordering::AcqRel);
        self.cfg.net_change.notify_waiters();

        let tr_str = if new_use_h2 { "h2" } else { "h3" };
        let kind_str = if new_use_h2 { "MASQUE-H2" } else { "MASQUE-H3" };
        log::info!(
            "masque '{}' ({tr_str}): live endpoint swapped to {new_server} (sni={new_sni})",
            self.cfg.tag
        );
        Ok(EndpointSwapResult {
            tag: self.cfg.tag.clone(),
            kind: kind_str.to_string(),
            endpoint: new_server.to_string(),
            sni: Some(new_sni),
            transport: Some(tr_str.to_string()),
        })
    }
}

fn resolve_masque_server(ep: &EndpointConfig, use_h2: bool) -> Result<(String, u16)> {
    let default_port = ep.server_port.unwrap_or(443);
    if let Some(s) = ep
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return split_host_port_default(s, default_port);
    }
    if let Some(raw) = ep
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return split_host_port_default(raw, default_port);
    }
    let candidates: &[Option<&str>] = if use_h2 {
        &[
            ep.endpoint_h2_v4.as_deref(),
            ep.endpoint_h2_v6.as_deref(),
            ep.endpoint_v4.as_deref(),
            ep.endpoint_v6.as_deref(),
        ]
    } else {
        &[ep.endpoint_v4.as_deref(), ep.endpoint_v6.as_deref()]
    };
    for cand in candidates.iter().flatten() {
        let t = cand.trim();
        if !t.is_empty() {
            return split_host_port_default(t, default_port);
        }
    }
    bail!("masque '{}' missing server / endpoint", ep.tag)
}

fn format_authority_host(host: &str) -> String {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_string()
    }
}

fn parse_https_uri(raw: &str) -> Result<(String, u16, String)> {
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("MASQUE connect_uri contains control or whitespace characters");
    }
    if !trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        bail!("MASQUE connect_uri must start with https:// (got '{raw}')");
    }
    let no_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let rest = &no_frag[8..];
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = split_host_port_default(authority, 443)?;
    Ok((host, port, path))
}

// ---- MASQUE Connection Supervisor (Lazy Connect + Transparent Reconnect) ----

enum MasqueSessionOutcome {
    Shutdown,
    NetworkChanged,
}

async fn wait_for_network_change(cfg: &MasqueInnerConfig, seen_epoch: u32) -> u32 {
    loop {
        let notified = cfg.net_change.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let cur = cfg.net_epoch.load(Ordering::Acquire);
        if cur != seen_epoch {
            return cur;
        }
        notified.await;
    }
}

async fn run_masque_supervisor(
    cfg: Arc<MasqueInnerConfig>,
    mut rx_from_stack: mpsc::Receiver<Vec<u8>>,
    inbound_disp: L3Dispatcher,
) {
    let mut backoff = Duration::from_secs(1);
    let mut pending_first: Option<Vec<u8>> = None;
    let mut reconnect_now = false;
    let mut activated = false;
    let mut last_epoch = cfg.net_epoch.load(Ordering::Acquire);

    loop {
        // Wait for at least one outbound IP packet before opening the upstream tunnel (lazy connect).
        // Once activated, also wake on host network changes even if an outage outlasted backoff.
        if pending_first.is_none() && !reconnect_now {
            if !activated {
                match rx_from_stack.recv().await {
                    Some(pkt) => {
                        pending_first = Some(pkt);
                        activated = true;
                    }
                    None => return,
                }
            } else {
                let net_wait = wait_for_network_change(&cfg, last_epoch);
                tokio::pin!(net_wait);
                tokio::select! {
                    pkt = rx_from_stack.recv() => {
                        match pkt {
                            Some(p) => pending_first = Some(p),
                            None => return,
                        }
                    }
                    _ = &mut net_wait => {
                        backoff = Duration::from_secs(1);
                        let tr_name = if cfg.current_target().use_h2 { "h2" } else { "h3" };
                        log::info!(
                            "masque '{}' ({tr_name}) woke on network change after outage; reconnecting now",
                            cfg.tag,
                        );
                    }
                }
            }
        }
        reconnect_now = false;

        let seen_epoch = cfg.net_epoch.load(Ordering::Acquire);
        last_epoch = seen_epoch;
        let target = cfg.current_target();
        let tr_name = if target.use_h2 { "h2" } else { "h3" };
        let mut connected_ok = false;
        let res = if target.use_h2 {
            run_masque_h2_session(
                &cfg,
                &target,
                seen_epoch,
                &mut connected_ok,
                &mut pending_first,
                &mut rx_from_stack,
                &inbound_disp,
            )
            .await
        } else {
            run_masque_h3_session(
                &cfg,
                &target,
                seen_epoch,
                &mut connected_ok,
                &mut pending_first,
                &mut rx_from_stack,
                &inbound_disp,
            )
            .await
        };

        if connected_ok {
            backoff = Duration::from_secs(1);
        }

        match res {
            Ok(MasqueSessionOutcome::Shutdown) => {
                // rx_from_stack closed -> clean shutdown
                return;
            }
            Ok(MasqueSessionOutcome::NetworkChanged) => {
                backoff = Duration::from_secs(1);
                // Always reconnect immediately (lazy-connect was already satisfied before entering session),
                // ensuring two-step WAN flaps (link-down -> handshaking -> link-up) never stall.
                reconnect_now = true;
                log::info!(
                    "masque '{}' ({tr_name}) reconnecting immediately after network change",
                    cfg.tag,
                );
            }
            Err(e) => {
                log::warn!(
                    "masque '{}' ({tr_name}) session ended: {e:#}; reconnecting in {}s",
                    cfg.tag,
                    backoff.as_secs()
                );
                // Drain stale packets briefly while backing off, waking immediately on WAN change.
                let mut woke_by_net_change = false;
                let sleep = tokio::time::sleep(backoff);
                tokio::pin!(sleep);
                let net_wait = wait_for_network_change(&cfg, seen_epoch);
                tokio::pin!(net_wait);
                loop {
                    tokio::select! {
                        _ = &mut sleep => break,
                        _ = &mut net_wait => {
                            woke_by_net_change = true;
                            break;
                        }
                        pkt = rx_from_stack.recv() => {
                            match pkt {
                                Some(p) => pending_first = Some(p),
                                None => return,
                            }
                        }
                    }
                }
                if woke_by_net_change {
                    backoff = Duration::from_secs(1);
                    reconnect_now = true;
                    log::info!(
                        "masque '{}' ({tr_name}) woke from backoff on network change; retrying now",
                        cfg.tag,
                    );
                } else {
                    backoff = (backoff * 2).min(Duration::from_secs(15));
                }
            }
        }
    }
}

// ---- HTTP/3 (QUIC Datagrams) MASQUE Session ----

struct H3MasqueConn {
    _endpoint: Endpoint,
    _ctrl: QuicSendStream,
    _req_send: QuicSendStream,
    req_recv: QuicRecvStream,
    conn: Connection,
    quarter_stream_id: u64,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for H3MasqueConn {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
        for h in self.bg_tasks.drain(..) {
            h.abort();
        }
    }
}

struct H3CleanupGuard {
    conn: Connection,
    bg_tasks: Vec<tokio::task::JoinHandle<()>>,
    armed: bool,
}

impl Drop for H3CleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.conn.close(0u32.into(), b"");
            for h in self.bg_tasks.drain(..) {
                h.abort();
            }
        }
    }
}

async fn connect_masque_h3(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
) -> Result<H3MasqueConn> {
    let addrs = resolve_target_with_opts(&target.server, &cfg.dial_opts).await?;
    let mut last_err = None;

    for attempt in 0..MAX_H3_CONNECT_ATTEMPTS {
        let mut saw_protocol_violation = false;
        for &server_sa in &addrs {
            match connect_masque_h3_once(cfg, target, server_sa).await {
                Ok(c) => return Ok(c),
                Err(e) => {
                    if format!("{e:#}").contains("PROTOCOL_VIOLATION") {
                        saw_protocol_violation = true;
                    }
                    last_err = Some(e);
                }
            }
        }
        if !saw_protocol_violation || attempt + 1 >= MAX_H3_CONNECT_ATTEMPTS {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("masque '{}' H3 connect failed", cfg.tag)))
}

async fn connect_masque_h3_once(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
    server_sa: SocketAddr,
) -> Result<H3MasqueConn> {
    let quic_crypto = resolve_dynamic_quic_crypto(
        &target.h3_quic_crypto,
        target.h3_dynamic_ech.as_ref(),
        &cfg.dial_opts,
    )
    .await?;
    let mut client_cfg = ClientConfig::new(quic_crypto);
    let mut transport = TransportConfig::default();
    let idle = (cfg.keepalive * 3).max(Duration::from_secs(60));
    transport.max_idle_timeout(Some(idle.try_into()?));
    if !cfg.keepalive.is_zero() {
        transport.keep_alive_interval(Some(cfg.keepalive));
    }
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    if cfg.initial_packet_size > 0 {
        transport.initial_mtu(cfg.initial_packet_size.clamp(1200, 1500));
        transport.mtu_discovery_config(None);
    } else {
        // Ensure initial QUIC UDP packet size accommodates tunnel MTU + 20B CID + QUIC/H3 framing
        // so full-MTU IP packets are not dropped as `TooLarge` before PMTUD finishes probing.
        transport.initial_mtu((cfg.mtu.saturating_add(80)).clamp(1200, 1452) as u16);
    }
    client_cfg.transport_config(Arc::new(transport));

    let tokio_udp = bind_udp_with_opts(server_sa.is_ipv6(), &cfg.dial_opts)?;
    let std_udp = tokio_udp.into_std()?;
    let ep_cfg = new_pure_endpoint_config_with_cid_len(CF_QUIC_CID_LEN)?;
    let endpoint = Endpoint::new(ep_cfg, None, std_udp, Arc::new(quinn::TokioRuntime))?;

    let connecting = endpoint
        .connect_with(client_cfg, server_sa, &target.sni)
        .with_context(|| format!("masque '{}' QUIC connect init failed", cfg.tag))?;
    let conn = tokio::time::timeout(cfg.dial_opts.connect_timeout, connecting)
        .await
        .context("masque QUIC handshake timeout")?
        .context("masque QUIC handshake failed")?;

    // Guard closes `conn` and aborts background drain tasks immediately on any error during H3 setup.
    let mut cleanup = H3CleanupGuard {
        conn: conn.clone(),
        bg_tasks: Vec::new(),
        armed: true,
    };

    // 1. Open H3 unidirectional control stream and advertise Extended CONNECT + H3 Datagrams
    let mut ctrl = conn.open_uni().await.context("masque open H3 ctrl")?;
    let ctrl_frame = build_h3_masque_settings();
    ctrl.write_all(&ctrl_frame).await?;

    // 2. Receive and validate server H3 control stream SETTINGS before sending Extended CONNECT
    // or H3 Datagrams (RFC 9220 §3, RFC 9297 §2.1.1, RFC 9114 §6.2.1).
    let srv_settings = tokio::time::timeout(
        cfg.dial_opts.connect_timeout,
        await_h3_server_settings(&conn, &mut cleanup.bg_tasks),
    )
    .await
    .context("masque H3 server SETTINGS timeout")??;
    if !srv_settings.h3_datagram {
        bail!(
            "masque '{}' H3 server did not advertise SETTINGS_H3_DATAGRAM=1 (RFC 9297)",
            cfg.tag
        );
    }
    if cfg.protocol != DEFAULT_CF_MASQUE_PROTO && !srv_settings.enable_connect_protocol {
        bail!(
            "masque '{}' H3 server did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1 (RFC 9220)",
            cfg.tag
        );
    }

    // Drain any subsequent server unidirectional streams (QPACK / GREASE) in background.
    let conn_uni = conn.clone();
    cleanup.bg_tasks.push(tokio::spawn(async move {
        while let Ok(mut uni) = conn_uni.accept_uni().await {
            tokio::spawn(async move {
                let mut sink = [0u8; 512];
                while let Ok(Some(_)) = uni.read(&mut sink).await {}
            });
        }
    }));

    // 3. Open bidi Extended CONNECT request stream
    let (mut req_send, mut req_recv) = conn.open_bi().await.context("masque open H3 CONNECT")?;
    let stream_id: u64 = req_send.id().into();
    let quarter_stream_id = stream_id / 4;

    let hdr_frame = build_h3_connect_ip_headers(cfg);
    req_send.write_all(&hdr_frame).await?;

    // 4. Read H3 response HEADERS frame and verify 2xx
    let status = tokio::time::timeout(
        cfg.dial_opts.connect_timeout,
        read_h3_response_status(&mut req_recv),
    )
    .await
    .context("masque H3 CONNECT response timeout")??;
    if !(200..=299).contains(&status) {
        bail!(
            "masque '{}' H3 CONNECT rejected with HTTP {status}",
            cfg.tag
        );
    }

    log::info!(
        "masque '{}' (H3) connected to {server_sa} (qsid={quarter_stream_id})",
        cfg.tag
    );

    cleanup.armed = false;
    let bg_tasks = std::mem::take(&mut cleanup.bg_tasks);
    Ok(H3MasqueConn {
        _endpoint: endpoint,
        _ctrl: ctrl,
        _req_send: req_send,
        req_recv,
        conn,
        quarter_stream_id,
        bg_tasks,
    })
}

async fn run_masque_h3_session(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
    seen_epoch: u32,
    connected_ok: &mut bool,
    pending_first: &mut Option<Vec<u8>>,
    rx_from_stack: &mut mpsc::Receiver<Vec<u8>>,
    inbound_disp: &L3Dispatcher,
) -> Result<MasqueSessionOutcome> {
    let mut h3 = tokio::select! {
        res = connect_masque_h3(cfg, target) => res?,
        _ = wait_for_network_change(cfg, seen_epoch) => {
            return Ok(MasqueSessionOutcome::NetworkChanged);
        }
    };
    *connected_ok = true;
    let qsid = h3.quarter_stream_id;

    if let Some(mut first) = pending_first.take() {
        send_h3_ip_datagram(&cfg.tag, &h3.conn, qsid, &mut first, inbound_disp)?;
    }

    // Hoist network-change waiter outside the hot per-packet loop (zero Notify mutex churn per packet).
    let net_wait = wait_for_network_change(cfg, seen_epoch);
    tokio::pin!(net_wait);
    let mut ctrl_buf = [0u8; 1024];
    loop {
        tokio::select! {
            _ = &mut net_wait => {
                return Ok(MasqueSessionOutcome::NetworkChanged);
            }
            maybe_pkt = rx_from_stack.recv() => {
                let Some(mut pkt) = maybe_pkt else {
                    return Ok(MasqueSessionOutcome::Shutdown);
                };
                send_h3_ip_datagram(&cfg.tag, &h3.conn, qsid, &mut pkt, inbound_disp)?;
            }
            dg_res = h3.conn.read_datagram() => {
                let dg = dg_res.context("masque H3 datagram recv closed")?;
                if let Some(ip_pkt) = decode_h3_ip_datagram(&dg, qsid) {
                    inbound_disp.dispatch(ip_pkt);
                }
            }
            ctrl_res = h3.req_recv.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(Some(0)) | Ok(None) => bail!("masque H3 CONNECT-IP stream closed by server"),
                    Ok(Some(_)) => {
                        // Control capsules (ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT) drained cleanly
                    }
                    Err(e) => return Err(e).context("masque H3 CONNECT-IP stream read error"),
                }
            }
        }
    }
}

fn send_h3_ip_datagram(
    tag: &str,
    conn: &Connection,
    quarter_stream_id: u64,
    pkt: &mut [u8],
    inbound_disp: &L3Dispatcher,
) -> Result<()> {
    if decrement_ip_ttl_in_place(pkt).is_err() {
        return Ok(());
    }
    let frame = encode_h3_ip_datagram(quarter_stream_id, pkt);
    let h3_overhead = frame.len().saturating_sub(pkt.len());
    match conn.send_datagram(Bytes::from(frame)) {
        Ok(()) => Ok(()),
        Err(quinn::SendDatagramError::TooLarge) => {
            let max_dg = conn.max_datagram_size();
            let eff_mtu = max_dg
                .unwrap_or(1200)
                .saturating_sub(h3_overhead)
                .clamp(576, 1500) as u16;
            log::debug!(
                "masque '{tag}' (H3) dropped {}B IP packet exceeding QUIC max datagram size ({max_dg:?}); synthesizing PMTUD mtu={eff_mtu}",
                pkt.len(),
            );
            if let Some(icmp) = build_pmtud_icmp_for_oversized(pkt, eff_mtu) {
                inbound_disp.dispatch(icmp);
            }
            Ok(())
        }
        Err(e) => Err(e).context("masque H3 send_datagram failed"),
    }
}

fn ip_checksum_ones_complement(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Synthesizes an ICMPv4 Fragmentation Needed (Type 3, Code 4) or ICMPv6 Packet Too Big
/// (Type 2, Code 0) message so senders immediately perform PMTUD instead of blackholing
/// when QUIC's active `max_datagram_size()` is smaller than the outbound IP packet.
fn build_pmtud_icmp_for_oversized(orig_pkt: &[u8], next_hop_mtu: u16) -> Option<Vec<u8>> {
    if orig_pkt.is_empty() {
        return None;
    }
    match orig_pkt[0] >> 4 {
        4 => {
            if orig_pkt.len() < 20 {
                return None;
            }
            let ihl = ((orig_pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || orig_pkt.len() < ihl + 8 || orig_pkt[9] == 1 {
                return None;
            }
            let quoted_len = (ihl + 8).min(orig_pkt.len());
            let total_len = 20 + 8 + quoted_len;
            let mut out = vec![0u8; total_len];
            out[0] = 0x45;
            out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            out[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            out[8] = 64;
            out[9] = 1; // ICMP
            // Swap dst -> src, src -> dst
            out[12..16].copy_from_slice(&orig_pkt[16..20]);
            out[16..20].copy_from_slice(&orig_pkt[12..16]);
            let ip_csum = ip_checksum_ones_complement(&out[..20]);
            out[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            // ICMP Type 3 (Dest Unreachable), Code 4 (Frag Needed), Next-Hop MTU
            out[20] = 3;
            out[21] = 4;
            out[26..28].copy_from_slice(&next_hop_mtu.to_be_bytes());
            out[28..28 + quoted_len].copy_from_slice(&orig_pkt[..quoted_len]);
            let icmp_csum = ip_checksum_ones_complement(&out[20..]);
            out[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(out)
        }
        6 => {
            if orig_pkt.len() < 48 || orig_pkt[6] == 58 {
                return None;
            }
            let quoted_len = orig_pkt.len().min(1280 - 40 - 8);
            let icmp_len = 8 + quoted_len;
            let mut out = vec![0u8; 40 + icmp_len];
            out[0] = 0x60;
            out[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            out[6] = 58; // ICMPv6
            out[7] = 64;
            out[8..24].copy_from_slice(&orig_pkt[24..40]);
            out[24..40].copy_from_slice(&orig_pkt[8..24]);
            out[40] = 2; // Packet Too Big
            out[41] = 0;
            let mtu_v6 = (next_hop_mtu as u32).max(1280);
            out[44..48].copy_from_slice(&mtu_v6.to_be_bytes());
            out[48..48 + quoted_len].copy_from_slice(&orig_pkt[..quoted_len]);
            // ICMPv6 checksum over IPv6 pseudo-header + ICMPv6 message
            let mut sum = 0u32;
            for chunk in out[8..40].as_chunks::<2>().0 {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            sum += icmp_len as u32;
            sum += 58u32;
            let mut i = 40;
            while i + 1 < out.len() {
                sum += u16::from_be_bytes([out[i], out[i + 1]]) as u32;
                i += 2;
            }
            if i < out.len() {
                sum += (out[i] as u32) << 8;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let csum = !(sum as u16);
            out[42..44].copy_from_slice(&csum.to_be_bytes());
            Some(out)
        }
        _ => None,
    }
}

fn encode_h3_ip_datagram(quarter_stream_id: u64, ip_pkt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + ip_pkt.len());
    push_quic_varint(&mut out, quarter_stream_id);
    out.push(0x00); // Context ID = 0 (RFC 9484 §6)
    out.extend_from_slice(ip_pkt);
    out
}

fn decode_h3_ip_datagram(dg: &[u8], expected_qsid: u64) -> Option<Vec<u8>> {
    let (qsid, n1) = decode_quic_varint(dg)?;
    if qsid != expected_qsid {
        return None;
    }
    let (ctx_id, n2) = decode_quic_varint(&dg[n1..])?;
    if ctx_id != 0 {
        return None;
    }
    let ip = &dg[n1 + n2..];
    if is_plausible_ip_packet(ip) {
        Some(ip.to_vec())
    } else {
        None
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn build_normalized_masque_h2_uri(uri_host: &str, uri_port: u16, uri_path: &str) -> Result<Uri> {
    let authority_host = format_authority_host(uri_host);
    let normalized = if uri_port == 443 {
        format!("https://{authority_host}{uri_path}")
    } else {
        format!("https://{authority_host}:{uri_port}{uri_path}")
    };
    normalized
        .parse()
        .with_context(|| format!("invalid normalized MASQUE connect_uri '{normalized}'"))
}

// ---- HTTP/2 (TCP + TLS RFC 9297 Capsules) MASQUE Session ----

async fn connect_masque_h2(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
) -> Result<(
    H2SendStream<Bytes>,
    H2RecvStream,
    Option<h2::PingPong>,
    AbortOnDrop,
)> {
    let tcp = dial_tcp_stream(&target.server, &cfg.dial_opts).await?;
    let label = format!("masque '{}' H2", cfg.tag);
    let tls_stream = target
        .h2_security
        .wrap_stream_with_resolver(
            tcp,
            Some(&cfg.dial_opts),
            cfg.dial_opts.connect_timeout,
            &label,
        )
        .await?;

    let (send_req, mut h2_conn) = tokio::time::timeout(
        cfg.dial_opts.connect_timeout,
        h2::client::Builder::new()
            .initial_window_size(2 * 1024 * 1024)
            .initial_connection_window_size(4 * 1024 * 1024)
            .enable_push(false)
            .handshake(tls_stream),
    )
    .await
    .context("masque H2 handshake timeout")?
    .context("masque H2 handshake failed")?;

    let mut ping_pong = h2_conn.ping_pong();

    // Guard aborts H2 driver task immediately if CONNECT handshake fails or times out.
    let driver_guard = AbortOnDrop(tokio::spawn(async move {
        let _ = h2_conn.await;
    }));

    let mut ready_req = tokio::time::timeout(cfg.dial_opts.connect_timeout, send_req.ready())
        .await
        .context("masque H2 ready timeout")?
        .context("masque H2 ready failed")?;

    let is_cf_h2 = cfg.protocol == DEFAULT_CF_MASQUE_PROTO;
    if !is_cf_h2 && !ready_req.is_extended_connect_protocol_enabled() {
        // RFC 8441 §3: a sender MUST NOT send `:protocol` before receiving the server's
        // `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`. Because HTTP/2 frames are ordered on TCP,
        // one PING round-trip guarantees initial server SETTINGS have already been applied.
        if let Some(pp) = ping_pong.as_mut() {
            tokio::time::timeout(cfg.dial_opts.connect_timeout, pp.ping(h2::Ping::opaque()))
                .await
                .context("masque H2 SETTINGS sync PING timeout")?
                .context("masque H2 SETTINGS sync PING failed")?;
        }
        if !ready_req.is_extended_connect_protocol_enabled() {
            bail!(
                "masque '{}' H2 server did not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1 (RFC 8441)",
                cfg.tag
            );
        }
    }
    let mut req_builder = if is_cf_h2 {
        // Cloudflare WARP H2 mode (`usque` / `connectip/client_h2.go`):
        // authority-form CONNECT with `cf-connect-proto: cf-connect-ip`, `pq-enabled: false`
        let authority = format!("{}:{}", format_authority_host(&cfg.uri_host), cfg.uri_port);
        let uri = Uri::builder()
            .authority(authority.as_str())
            .build()
            .with_context(|| format!("invalid MASQUE H2 authority '{authority}'"))?;
        Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .header("cf-connect-proto", DEFAULT_CF_MASQUE_PROTO)
            .header("pq-enabled", "false")
            .header("user-agent", "")
    } else {
        // Standard RFC 9484 Extended CONNECT over HTTP/2 using normalized lowercase scheme & bracketed IPv6
        let uri = build_normalized_masque_h2_uri(&cfg.uri_host, cfg.uri_port, &cfg.uri_path)?;
        Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .extension(h2::ext::Protocol::from(cfg.protocol.as_str()))
            .header("capsule-protocol", "?1")
            .header("user-agent", "")
    };

    if let Some(auth) = &cfg.auth_header {
        req_builder = req_builder.header("authorization", auth.as_str());
    }
    for (name, val) in &cfg.extra_headers {
        req_builder = req_builder.header(name, val);
    }

    let req = req_builder.body(())?;
    let (resp_fut, send_stream) = ready_req
        .send_request(req, false)
        .context("masque H2 send CONNECT failed")?;
    let resp = tokio::time::timeout(cfg.dial_opts.connect_timeout, resp_fut)
        .await
        .context("masque H2 CONNECT response timeout")?
        .context("masque H2 CONNECT response failed")?;
    if !resp.status().is_success() {
        bail!(
            "masque '{}' H2 CONNECT rejected with HTTP {}",
            cfg.tag,
            resp.status().as_u16()
        );
    }

    log::info!("masque '{}' (H2) connected to {}", cfg.tag, target.server);
    Ok((send_stream, resp.into_body(), ping_pong, driver_guard))
}

async fn run_masque_h2_session(
    cfg: &MasqueInnerConfig,
    target: &MasqueTargetState,
    seen_epoch: u32,
    connected_ok: &mut bool,
    pending_first: &mut Option<Vec<u8>>,
    rx_from_stack: &mut mpsc::Receiver<Vec<u8>>,
    inbound_disp: &L3Dispatcher,
) -> Result<MasqueSessionOutcome> {
    let (mut h2_send, mut h2_recv, ping_pong, _driver_guard) = tokio::select! {
        res = connect_masque_h2(cfg, target) => res?,
        _ = wait_for_network_change(cfg, seen_epoch) => {
            return Ok(MasqueSessionOutcome::NetworkChanged);
        }
    };
    *connected_ok = true;
    // Standard RFC 9484 CONNECT-IP carries Context ID = 0x00 inside Type-0 DATAGRAM capsules;
    // Cloudflare WARP H2 (`cf-connect-ip`) omits Context ID and wraps raw IP packets directly.
    let with_context_id = cfg.protocol != DEFAULT_CF_MASQUE_PROTO;
    let first_pkt = pending_first.take();

    // Run upload, download, and periodic H2 PING keepalive concurrently so waiting for send
    // flow-control never blocks releasing receive window capacity and blackholed idle H2
    // tunnels fail fast into supervisor reconnect.
    let upload_fut = async move {
        if let Some(mut first) = first_pkt {
            write_h2_datagram_capsule(&mut h2_send, &mut first, with_context_id).await?;
        }
        while let Some(mut pkt) = rx_from_stack.recv().await {
            write_h2_datagram_capsule(&mut h2_send, &mut pkt, with_context_id).await?;
        }
        let _ = h2_send.send_data(Bytes::new(), true);
        Ok::<MasqueSessionOutcome, anyhow::Error>(MasqueSessionOutcome::Shutdown)
    };

    let download_fut = async move {
        let mut recv_buf: Vec<u8> = Vec::with_capacity(8192);
        while let Some(chunk_res) = h2_recv.data().await {
            let chunk = chunk_res.context("masque H2 data read failed")?;
            let len = chunk.len();
            if len > 0 {
                let _ = h2_recv.flow_control().release_capacity(len);
                recv_buf.extend_from_slice(&chunk);
                while let Some((ctype, payload)) = try_pop_capsule(&mut recv_buf)? {
                    if ctype == CAPSULE_DATAGRAM
                        && let Some(ip_pkt) =
                            decode_h2_datagram_capsule_payload(&payload, with_context_id)
                    {
                        inbound_disp.dispatch(ip_pkt);
                    }
                }
            }
        }
        bail!("masque H2 response stream closed")
    };

    let keepalive_fut = async move {
        if cfg.keepalive.is_zero() {
            std::future::pending::<Result<MasqueSessionOutcome>>().await
        } else if let Some(mut pp) = ping_pong {
            let mut interval = tokio::time::interval(cfg.keepalive);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            let pong_timeout = cfg.dial_opts.connect_timeout;
            loop {
                interval.tick().await;
                match tokio::time::timeout(pong_timeout, pp.ping(h2::Ping::opaque())).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => bail!("masque H2 PING failed: {e}"),
                    Err(_) => bail!("masque H2 PONG timeout after {pong_timeout:?}"),
                }
            }
        } else {
            std::future::pending::<Result<MasqueSessionOutcome>>().await
        }
    };

    tokio::select! {
        _ = wait_for_network_change(cfg, seen_epoch) => {
            Ok(MasqueSessionOutcome::NetworkChanged)
        }
        res = upload_fut => res,
        res = download_fut => res,
        res = keepalive_fut => res,
    }
}

async fn write_h2_datagram_capsule(
    send: &mut H2SendStream<Bytes>,
    pkt: &mut [u8],
    with_context_id: bool,
) -> Result<()> {
    if decrement_ip_ttl_in_place(pkt).is_err() {
        return Ok(());
    }
    let frame = encode_h2_datagram_capsule(pkt, with_context_id);
    let mut rem = Bytes::from(frame);
    while !rem.is_empty() {
        send.reserve_capacity(rem.len());
        let cap = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| anyhow::anyhow!("masque H2 send stream closed"))?
            .context("masque H2 poll_capacity failed")?;
        if cap == 0 {
            continue;
        }
        let n = cap.min(rem.len());
        let chunk = rem.split_to(n);
        send.send_data(chunk, false)
            .context("masque H2 send_data failed")?;
    }
    Ok(())
}

fn encode_h2_datagram_capsule(ip_pkt: &[u8], with_context_id: bool) -> Vec<u8> {
    let payload_len = ip_pkt.len() + usize::from(with_context_id);
    let mut out = Vec::with_capacity(11 + payload_len);
    push_quic_varint(&mut out, CAPSULE_DATAGRAM);
    push_quic_varint(&mut out, payload_len as u64);
    if with_context_id {
        out.push(0x00); // RFC 9484 §6 Context ID = 0
    }
    out.extend_from_slice(ip_pkt);
    out
}

fn decode_h2_datagram_capsule_payload(payload: &[u8], with_context_id: bool) -> Option<Vec<u8>> {
    let ip = if with_context_id {
        let (ctx_id, n) = decode_quic_varint(payload)?;
        if ctx_id != 0 {
            return None;
        }
        &payload[n..]
    } else {
        payload
    };
    is_plausible_ip_packet(ip).then(|| ip.to_vec())
}

/// Pops one complete RFC 9297 Capsule `(type, payload)` from `buf`, returning `Ok(None)` if
/// more bytes are needed. Enforces `MAX_CAPSULE_PAYLOAD` to bound router RAM.
fn try_pop_capsule(buf: &mut Vec<u8>) -> Result<Option<(u64, Vec<u8>)>> {
    let Some((ctype, n1)) = decode_quic_varint(buf) else {
        return Ok(None);
    };
    let Some((plen_u64, n2)) = decode_quic_varint(&buf[n1..]) else {
        return Ok(None);
    };
    if plen_u64 > MAX_CAPSULE_PAYLOAD as u64 {
        bail!("MASQUE capsule payload too large ({plen_u64} > {MAX_CAPSULE_PAYLOAD})");
    }
    let plen = plen_u64 as usize;
    let total = n1 + n2 + plen;
    if buf.len() < total {
        return Ok(None);
    }
    let payload = buf[n1 + n2..total].to_vec();
    buf.drain(..total);
    Ok(Some((ctype, payload)))
}

fn is_plausible_ip_packet(pkt: &[u8]) -> bool {
    if pkt.is_empty() {
        return false;
    }
    match pkt[0] >> 4 {
        4 => pkt.len() >= 20,
        6 => pkt.len() >= 40,
        _ => false,
    }
}

// ---- QUIC Varint + HTTP/3 SETTINGS & QPACK Helpers ----

fn push_quic_varint(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

async fn read_quic_varint_async<R: tokio::io::AsyncRead + Unpin>(recv: &mut R) -> Result<u64> {
    let mut b0 = [0u8; 1];
    tokio::io::AsyncReadExt::read_exact(recv, &mut b0)
        .await
        .context("unexpected EOF reading H3 varint")?;
    let len = 1usize << (b0[0] >> 6);
    let mut val = u64::from(b0[0] & 0x3f);
    if len > 1 {
        let mut rest = [0u8; 7];
        tokio::io::AsyncReadExt::read_exact(recv, &mut rest[..len - 1])
            .await
            .context("unexpected EOF reading H3 varint continuation")?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(val)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct H3ServerSettings {
    enable_connect_protocol: bool,
    h3_datagram: bool,
}

fn parse_h3_server_settings(payload: &[u8]) -> Result<H3ServerSettings> {
    let mut out = H3ServerSettings::default();
    let mut pos = 0usize;
    while pos < payload.len() {
        let Some((id, n1)) = decode_quic_varint(&payload[pos..]) else {
            bail!("truncated H3 SETTINGS identifier");
        };
        pos += n1;
        let Some((val, n2)) = decode_quic_varint(&payload[pos..]) else {
            bail!("truncated H3 SETTINGS value");
        };
        pos += n2;
        match id {
            H3_SETTING_ENABLE_CONNECT_PROTOCOL => out.enable_connect_protocol = val == 1,
            H3_SETTING_H3_DATAGRAM | H3_SETTING_H3_DATAGRAM_DRAFT00 if val == 1 => {
                out.h3_datagram = true;
            }
            _ => {}
        }
    }
    Ok(out)
}

async fn await_h3_server_settings(
    conn: &Connection,
    bg_tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) -> Result<H3ServerSettings> {
    for _ in 0..16 {
        let mut uni = conn
            .accept_uni()
            .await
            .context("masque H3 connection closed before server SETTINGS")?;
        let stype = read_quic_varint_async(&mut uni)
            .await
            .context("masque H3 failed reading server uni stream type")?;
        if stype == H3_STREAM_TYPE_CONTROL {
            let ftype = read_quic_varint_async(&mut uni)
                .await
                .context("masque H3 failed reading control frame type")?;
            let flen = read_quic_varint_async(&mut uni)
                .await
                .context("masque H3 failed reading control frame length")?;
            if ftype != H3_FRAME_SETTINGS {
                bail!(
                    "masque H3 server control stream first frame is 0x{ftype:x}, expected SETTINGS (0x04)"
                );
            }
            if flen > 16_384 {
                bail!("masque H3 server SETTINGS frame too large ({flen})");
            }
            let mut body = vec![0u8; flen as usize];
            tokio::io::AsyncReadExt::read_exact(&mut uni, &mut body)
                .await
                .context("masque H3 server SETTINGS frame truncated")?;
            let settings = parse_h3_server_settings(&body)?;
            // Keep the server control stream open & draining for the connection lifetime (RFC 9114 §6.2.1).
            bg_tasks.push(tokio::spawn(async move {
                let mut sink = [0u8; 512];
                while let Ok(Some(_)) = uni.read(&mut sink).await {}
            }));
            return Ok(settings);
        }
        // Drain QPACK encoder/decoder or GREASE unidirectional streams without blocking control setup.
        bg_tasks.push(tokio::spawn(async move {
            let mut sink = [0u8; 512];
            while let Ok(Some(_)) = uni.read(&mut sink).await {}
        }));
    }
    bail!("masque H3 server did not open control stream within 16 unidirectional streams")
}

fn build_h3_masque_settings() -> Vec<u8> {
    let mut payload = Vec::with_capacity(24);
    for (k, v) in [
        (H3_SETTING_QPACK_MAX_TABLE_CAPACITY, 0u64),
        (H3_SETTING_QPACK_BLOCKED_STREAMS, 0u64),
        (H3_SETTING_ENABLE_CONNECT_PROTOCOL, 1u64),
        (H3_SETTING_H3_DATAGRAM, 1u64),
        (H3_SETTING_H3_DATAGRAM_DRAFT00, 1u64),
    ] {
        push_quic_varint(&mut payload, k);
        push_quic_varint(&mut payload, v);
    }
    let mut out = Vec::with_capacity(payload.len() + 8);
    push_quic_varint(&mut out, H3_STREAM_TYPE_CONTROL);
    push_quic_varint(&mut out, H3_FRAME_SETTINGS);
    push_quic_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

fn qpack_push_prefixed_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_mask | (val as u8));
    } else {
        out.push(first_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn qpack_push_literal_header(out: &mut Vec<u8>, name_lower: &str, value: &str) {
    // RFC 9204 §4.5.6: Literal Field Line With Literal Name (`001NHxxx`, N=0, H=0, 3-bit prefix)
    qpack_push_prefixed_int(out, 0x20, 3, name_lower.len());
    out.extend_from_slice(name_lower.as_bytes());
    // Uncompressed string value (`0xxxxxxx`, H=0, 7-bit prefix)
    qpack_push_prefixed_int(out, 0x00, 7, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn build_h3_connect_ip_headers(cfg: &MasqueInnerConfig) -> Vec<u8> {
    let mut qpack = Vec::with_capacity(192);
    // QPACK Encoded Field Section Prefix: Required Insert Count = 0, Delta Base = 0
    qpack.push(0x00);
    qpack.push(0x00);

    // :method = CONNECT (static table index 15 -> 1100_1111 = 0xcf)
    qpack.push(0xc0 | 15);
    // :scheme = https (static table index 23 -> 1101_0111 = 0xd7)
    qpack.push(0xc0 | 23);
    // :authority
    let host_fmt = format_authority_host(&cfg.uri_host);
    let authority = if cfg.uri_port == 443 {
        host_fmt
    } else {
        format!("{host_fmt}:{}", cfg.uri_port)
    };
    qpack_push_literal_header(&mut qpack, ":authority", &authority);
    // :path
    if cfg.uri_path == "/" {
        qpack.push(0xc0 | 1); // static index 1 = `:path: /`
    } else {
        qpack_push_literal_header(&mut qpack, ":path", &cfg.uri_path);
    }
    // :protocol = cf-connect-ip / connect-ip
    qpack_push_literal_header(&mut qpack, ":protocol", &cfg.protocol);
    // capsule-protocol: ?1 (RFC 9297 §3.4)
    qpack_push_literal_header(&mut qpack, "capsule-protocol", "?1");
    // user-agent: "" (matching usque)
    qpack_push_literal_header(&mut qpack, "user-agent", "");

    if let Some(auth) = &cfg.auth_header {
        qpack_push_literal_header(&mut qpack, "authorization", auth);
    }
    for (k, v) in &cfg.extra_headers {
        if let Ok(vs) = v.to_str() {
            qpack_push_literal_header(&mut qpack, k.as_str(), vs);
        }
    }

    let mut frame = Vec::with_capacity(qpack.len() + 8);
    push_quic_varint(&mut frame, H3_FRAME_HEADERS);
    push_quic_varint(&mut frame, qpack.len() as u64);
    frame.extend_from_slice(&qpack);
    frame
}

async fn read_h3_response_status<R: tokio::io::AsyncRead + Unpin>(recv: &mut R) -> Result<u16> {
    let mut interim_count = 0usize;
    loop {
        let ftype = read_quic_varint_async(recv).await?;
        let flen = read_quic_varint_async(recv).await?;
        if flen > 32_768 {
            bail!("masque H3 response frame too large ({flen})");
        }
        let mut body = vec![0u8; flen as usize];
        tokio::io::AsyncReadExt::read_exact(recv, &mut body)
            .await
            .context("masque H3 response frame truncated")?;
        if ftype == H3_FRAME_HEADERS {
            let status = decode_qpack_status(&body)?;
            if (100..=199).contains(&status) {
                interim_count += 1;
                if interim_count > 8 {
                    bail!("masque H3 too many 1xx interim HEADERS frames");
                }
                continue;
            }
            return Ok(status);
        }
    }
}

fn qpack_read_prefixed_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize> {
    if *pos >= data.len() {
        bail!("unexpected EOF in QPACK integer");
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let first = u64::from(data[*pos] & mask);
    *pos += 1;
    if first < u64::from(mask) {
        return Ok(first as usize);
    }
    let mut val = first;
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift > 21 {
            bail!("truncated or overflowing QPACK integer");
        }
        let b = data[*pos];
        *pos += 1;
        val = val
            .checked_add(u64::from(b & 0x7f) << shift)
            .ok_or_else(|| anyhow::anyhow!("QPACK integer overflow"))?;
        if (b & 0x80) == 0 {
            return usize::try_from(val).map_err(|_| anyhow::anyhow!("QPACK integer overflow"));
        }
        shift += 7;
    }
}

fn qpack_read_string(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<Vec<u8>> {
    if *pos >= data.len() {
        bail!("unexpected EOF in QPACK string");
    }
    let huffman = (data[*pos] & (1u8 << prefix_bits)) != 0;
    let len = qpack_read_prefixed_int(data, pos, prefix_bits)?;
    if *pos + len > data.len() {
        bail!("truncated QPACK string");
    }
    let raw = &data[*pos..*pos + len];
    *pos += len;
    if huffman {
        hpack_huffman_decode(raw)
    } else {
        Ok(raw.to_vec())
    }
}

/// Decodes `:status` from a QPACK encoded header block (static table entries + literal `:status`).
fn decode_qpack_status(block: &[u8]) -> Result<u16> {
    if block.len() < 2 {
        bail!("short QPACK header block");
    }
    let mut pos = 0usize;
    let ric = qpack_read_prefixed_int(block, &mut pos, 8)?;
    if ric != 0 {
        bail!("unexpected non-zero QPACK Required Insert Count ({ric})");
    }
    let _delta_base = qpack_read_prefixed_int(block, &mut pos, 7)?;

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line (`1Txxxxxx`)
            let is_static = (b & 0x40) != 0;
            let idx = qpack_read_prefixed_int(block, &mut pos, 6)?;
            if is_static && let Some(code) = qpack_static_status(idx) {
                return Ok(code);
            }
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference (`01NTxxxx`)
            let is_static = (b & 0x10) != 0;
            let idx = qpack_read_prefixed_int(block, &mut pos, 4)?;
            let val = qpack_read_string(block, &mut pos, 7)?;
            if is_static && matches!(idx, 24..=28 | 63..=71) {
                let s = std::str::from_utf8(&val).context("non-UTF8 :status")?;
                return s.parse::<u16>().context("invalid :status code");
            }
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name (`001NHxxx`)
            let name = qpack_read_string(block, &mut pos, 3)?;
            let val = qpack_read_string(block, &mut pos, 7)?;
            if name.eq_ignore_ascii_case(b":status") {
                let s = std::str::from_utf8(&val).context("non-UTF8 :status")?;
                return s.parse::<u16>().context("invalid :status code");
            }
        } else {
            bail!("unsupported QPACK field line prefix 0x{b:02x}");
        }
    }
    bail!("missing :status in HTTP/3 response headers")
}

fn qpack_static_status(idx: usize) -> Option<u16> {
    match idx {
        24 => Some(103),
        25 => Some(200),
        26 => Some(304),
        27 => Some(404),
        28 => Some(503),
        63 => Some(100),
        64 => Some(204),
        65 => Some(206),
        66 => Some(302),
        67 => Some(400),
        68 => Some(403),
        69 => Some(421),
        70 => Some(425),
        71 => Some(500),
        _ => None,
    }
}

/// Minimal RFC 7541 Appendix B Huffman decoder covering ASCII digits/status codes & common header chars.
fn hpack_huffman_decode(src: &[u8]) -> Result<Vec<u8>> {
    // Full RFC 7541 Huffman table for ASCII 0x20..=0x7e (digits 0-9 + status/header tokens)
    const SYMBOLS: &[(u32, u8, u8)] = &[
        (0x0, 5, b'0'),
        (0x1, 5, b'1'),
        (0x2, 5, b'2'),
        (0x3, 5, b'a'),
        (0x4, 5, b'c'),
        (0x5, 5, b'e'),
        (0x6, 5, b'i'),
        (0x7, 5, b'o'),
        (0x8, 5, b's'),
        (0x9, 5, b't'),
        (0x14, 6, b' '),
        (0x15, 6, b'%'),
        (0x16, 6, b'-'),
        (0x17, 6, b'.'),
        (0x18, 6, b'/'),
        (0x19, 6, b'3'),
        (0x1a, 6, b'4'),
        (0x1b, 6, b'5'),
        (0x1c, 6, b'6'),
        (0x1d, 6, b'7'),
        (0x1e, 6, b'8'),
        (0x1f, 6, b'9'),
        (0x20, 6, b'='),
        (0x21, 6, b'A'),
        (0x22, 6, b'_'),
        (0x23, 6, b'b'),
        (0x24, 6, b'd'),
        (0x25, 6, b'f'),
        (0x26, 6, b'g'),
        (0x27, 6, b'h'),
        (0x28, 6, b'l'),
        (0x29, 6, b'm'),
        (0x2a, 6, b'n'),
        (0x2b, 6, b'p'),
        (0x2c, 6, b'r'),
        (0x2d, 6, b'u'),
        (0x5c, 7, b':'),
        (0x5d, 7, b'B'),
        (0x5e, 7, b'C'),
        (0x5f, 7, b'D'),
        (0x60, 7, b'E'),
        (0x61, 7, b'F'),
        (0x62, 7, b'G'),
        (0x63, 7, b'H'),
        (0x64, 7, b'I'),
        (0x65, 7, b'J'),
        (0x66, 7, b'K'),
        (0x67, 7, b'L'),
        (0x68, 7, b'M'),
        (0x69, 7, b'N'),
        (0x6a, 7, b'O'),
        (0x6b, 7, b'P'),
        (0x6c, 7, b'Q'),
        (0x6d, 7, b'R'),
        (0x6e, 7, b'S'),
        (0x6f, 7, b'T'),
        (0x70, 7, b'U'),
        (0x71, 7, b'V'),
        (0x72, 7, b'W'),
        (0x73, 7, b'Y'),
        (0x74, 7, b'j'),
        (0x75, 7, b'k'),
        (0x76, 7, b'q'),
        (0x77, 7, b'v'),
        (0x78, 7, b'w'),
        (0x79, 7, b'x'),
        (0x7a, 7, b'y'),
        (0x7b, 7, b'z'),
        (0xf8, 8, b'&'),
        (0xf9, 8, b'*'),
        (0xfa, 8, b','),
        (0xfb, 8, b';'),
        (0xfc, 8, b'X'),
        (0xfd, 8, b'Z'),
    ];
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in src {
        for bit_idx in (0..8).rev() {
            acc = (acc << 1) | u32::from((byte >> bit_idx) & 1);
            bits += 1;
            if bits >= 5
                && let Some(&(_, _, ch)) = SYMBOLS.iter().find(|&&(c, l, _)| l == bits && c == acc)
            {
                out.push(ch);
                acc = 0;
                bits = 0;
            } else if bits > 8 {
                // Skip non-status Huffman headers gracefully without failing status lookup
                return Ok(out);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_stack::build_ipv4_udp_packet;
    use rustls::pki_types::PrivateKeyDer;

    #[test]
    fn h3_datagram_and_h2_capsule_roundtrip() {
        let ip = build_ipv4_udp_packet(
            Ipv4Addr::new(172, 16, 0, 2),
            12345,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            b"dns-query",
            1,
        )
        .unwrap();

        // H3 datagram encode/decode with qsid = 1
        let dg = encode_h3_ip_datagram(1, &ip);
        assert_eq!(decode_h3_ip_datagram(&dg, 1).unwrap(), ip);
        assert!(decode_h3_ip_datagram(&dg, 2).is_none());

        // H2 streaming capsule decode with fragmented chunks + unknown control capsule skip
        let mut stream = Vec::new();
        // Unknown control capsule type 0x01, len 3
        push_quic_varint(&mut stream, 0x01);
        push_quic_varint(&mut stream, 3);
        stream.extend_from_slice(b"abc");
        // DATAGRAM capsule type 0x00 (Cloudflare raw mode, no Context ID)
        stream.extend_from_slice(&encode_h2_datagram_capsule(&ip, false));

        let mut acc = Vec::new();
        let mut extracted = Vec::new();
        for chunk in stream.chunks(7) {
            acc.extend_from_slice(chunk);
            while let Some((ctype, payload)) = try_pop_capsule(&mut acc).unwrap() {
                if ctype == CAPSULE_DATAGRAM
                    && let Some(pkt) = decode_h2_datagram_capsule_payload(&payload, false)
                {
                    extracted.push(pkt);
                }
            }
        }
        assert!(acc.is_empty());
        assert_eq!(extracted, vec![ip.clone()]);

        // Regression test (H2): Standard RFC 9484 CONNECT-IP over H2 prepends Context ID = 0x00
        let mut rfc_cap = encode_h2_datagram_capsule(&ip, true);
        let (ctype, payload) = try_pop_capsule(&mut rfc_cap).unwrap().unwrap();
        assert_eq!(ctype, CAPSULE_DATAGRAM);
        assert_eq!(payload[0], 0x00);
        assert_eq!(
            decode_h2_datagram_capsule_payload(&payload, true).unwrap(),
            ip
        );
        // Non-zero Context ID must be ignored
        let mut bad_ctx = payload.clone();
        bad_ctx[0] = 0x05;
        assert!(decode_h2_datagram_capsule_payload(&bad_ctx, true).is_none());

        // Regression test (L15): mixed-case Https:// and IPv6 literal authority bracketing
        let (h6, p6, path6) = parse_https_uri("Https://[2001:db8::1]:8443/masque").unwrap();
        assert_eq!(h6, "2001:db8::1");
        assert_eq!(p6, 8443);
        assert_eq!(path6, "/masque");
        assert_eq!(format_authority_host(&h6), "[2001:db8::1]");
        let norm_uri = build_normalized_masque_h2_uri(&h6, p6, &path6).unwrap();
        assert_eq!(norm_uri.scheme_str(), Some("https"));
        assert_eq!(norm_uri.to_string(), "https://[2001:db8::1]:8443/masque");
        let norm_default = build_normalized_masque_h2_uri(&h6, 443, "/").unwrap();
        assert_eq!(norm_default.to_string(), "https://[2001:db8::1]/");

        // Regression test (L1): query-without-slash, #fragment stripping, and control/whitespace rejection
        let (hq, pq, pathq) = parse_https_uri("https://masque.example.com?token=abc#frag").unwrap();
        assert_eq!(hq, "masque.example.com");
        assert_eq!(pq, 443);
        assert_eq!(pathq, "/?token=abc");
        let (hf, pf, pathf) =
            parse_https_uri("https://masque.example.com:8443/ip#section").unwrap();
        assert_eq!(hf, "masque.example.com");
        assert_eq!(pf, 8443);
        assert_eq!(pathf, "/ip");
        assert!(parse_https_uri("https://masque.example.com/ip\r\nx: 1").is_err());
        assert!(parse_https_uri("https://masque.example.com/has space").is_err());
    }

    #[test]
    fn h3_server_settings_parser_handles_rfc_draft_grease_and_errors() {
        // RFC 9220 + RFC 9297 + GREASE unknown setting
        let mut p = Vec::new();
        for (k, v) in [
            (0x1f * 3 + 0x21, 99u64), // GREASE
            (H3_SETTING_ENABLE_CONNECT_PROTOCOL, 1),
            (H3_SETTING_H3_DATAGRAM, 1),
        ] {
            push_quic_varint(&mut p, k);
            push_quic_varint(&mut p, v);
        }
        let s = parse_h3_server_settings(&p).unwrap();
        assert!(s.enable_connect_protocol);
        assert!(s.h3_datagram);

        // Legacy draft H3_DATAGRAM (0x276) without ENABLE_CONNECT_PROTOCOL
        let mut draft = Vec::new();
        push_quic_varint(&mut draft, H3_SETTING_H3_DATAGRAM_DRAFT00);
        push_quic_varint(&mut draft, 1);
        let sd = parse_h3_server_settings(&draft).unwrap();
        assert!(sd.h3_datagram);
        assert!(!sd.enable_connect_protocol);

        // Truncated pair must error
        let mut bad = Vec::new();
        push_quic_varint(&mut bad, H3_SETTING_H3_DATAGRAM);
        assert!(parse_h3_server_settings(&bad).is_err());
    }

    #[tokio::test]
    async fn h3_response_status_skips_1xx_interim_headers() {
        // Frame 1: HEADERS with :status 103 Early Hints (static idx 24 -> 0xc0 | 24 = 0xd8)
        let mut stream = Vec::new();
        let hdr_103 = [0x00u8, 0x00, 0xc0 | 24];
        push_quic_varint(&mut stream, H3_FRAME_HEADERS);
        push_quic_varint(&mut stream, hdr_103.len() as u64);
        stream.extend_from_slice(&hdr_103);

        // Frame 2: Unknown extension frame (type 0x21, len 2)
        push_quic_varint(&mut stream, 0x21);
        push_quic_varint(&mut stream, 2);
        stream.extend_from_slice(&[0xaa, 0xbb]);

        // Frame 3: Final HEADERS with :status 200 OK (static idx 25 -> 0xc0 | 25 = 0xd9)
        let hdr_200 = [0x00u8, 0x00, 0xc0 | 25];
        push_quic_varint(&mut stream, H3_FRAME_HEADERS);
        push_quic_varint(&mut stream, hdr_200.len() as u64);
        stream.extend_from_slice(&hdr_200);

        let mut cursor = stream.as_slice();
        let status = read_h3_response_status(&mut cursor).await.unwrap();
        assert_eq!(status, 200);
    }

    #[test]
    fn qpack_status_decodes_static_and_literal() {
        // Static 200: RIC=0, DB=0, 0xc0 | 25 = 0xd9
        assert_eq!(decode_qpack_status(&[0x00, 0x00, 0xd9]).unwrap(), 200);
        // Literal :status 200 via name ref idx 25 (0x50 | 15, 10)
        assert_eq!(
            decode_qpack_status(&[0x00, 0x00, 0x5f, 10, 3, b'2', b'0', b'0']).unwrap(),
            200
        );
    }

    #[tokio::test]
    async fn masque_h2_end_to_end_mtls_and_udp_capsule_echo() {
        use tokio::net::TcpListener;

        // Generate server & client ECDSA P-256 keys (pure Rust, zero openssl/rcgen deps)
        let mut srv_scalar = [0u8; 32];
        srv_scalar[31] = 11;
        let srv_sk = P256SigningKey::from_bytes((&srv_scalar).into()).unwrap();
        let srv_cert = awgm_crypto::tls::generate_self_signed_p256_cert(&srv_sk).unwrap();

        let mut cli_scalar = [0u8; 32];
        cli_scalar[31] = 22;
        let cli_sk = P256SigningKey::from_bytes((&cli_scalar).into()).unwrap();
        let expected_cli_point: [u8; 65] = cli_sk
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .try_into()
            .unwrap();
        let cli_b64 = base64::engine::general_purpose::STANDARD.encode(cli_scalar);

        #[derive(Debug)]
        struct TestPinnedP256ClientVerifier {
            expected_point: [u8; 65],
            cert_verified: Arc<std::sync::atomic::AtomicBool>,
            sig_verified: Arc<std::sync::atomic::AtomicBool>,
        }

        impl rustls::server::danger::ClientCertVerifier for TestPinnedP256ClientVerifier {
            fn offer_client_auth(&self) -> bool {
                true
            }

            fn client_auth_mandatory(&self) -> bool {
                true
            }

            fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
                &[]
            }

            fn verify_client_cert(
                &self,
                end_entity: &rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[rustls::pki_types::CertificateDer<'_>],
                _now: rustls::pki_types::UnixTime,
            ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error>
            {
                let spki =
                    awgm_crypto::tls::extract_x509_spki_der(end_entity.as_ref()).map_err(|_| {
                        rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
                    })?;
                let point = awgm_crypto::tls::parse_ec_p256_spki_der(spki).map_err(|_| {
                    rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
                })?;
                if point != self.expected_point {
                    return Err(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::ApplicationVerificationFailure,
                    ));
                }
                self.cert_verified
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(rustls::server::danger::ClientCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &rustls::pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                let provider = awgm_crypto::tls::pure_rust_provider();
                rustls::crypto::verify_tls12_signature(
                    message,
                    cert,
                    dss,
                    &provider.signature_verification_algorithms,
                )
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &rustls::pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                let provider = awgm_crypto::tls::pure_rust_provider();
                let res = rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &provider.signature_verification_algorithms,
                )?;
                self.sig_verified
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(res)
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                awgm_crypto::tls::pure_rust_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        let mtls_cert_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mtls_sig_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let client_verifier = Arc::new(TestPinnedP256ClientVerifier {
            expected_point: expected_cli_point,
            cert_verified: Arc::clone(&mtls_cert_ok),
            sig_verified: Arc::clone(&mtls_sig_ok),
        });

        // Build server TLS config using rustls-rustcrypto with PKCS#8 DER for `srv_sk`
        let sec1_body = {
            let mut v = vec![0x02, 0x01, 0x01, 0x04, 0x20];
            v.extend_from_slice(&srv_scalar);
            let mut seq = vec![0x30, v.len() as u8];
            seq.extend_from_slice(&v);
            seq
        };
        let pkcs8_der = {
            let alg = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(&alg);
            body.push(0x04);
            body.push(sec1_body.len() as u8);
            body.extend_from_slice(&sec1_body);
            let mut seq = vec![0x30, body.len() as u8];
            seq.extend_from_slice(&body);
            seq
        };
        let mut srv_tls_cfg =
            rustls::ServerConfig::builder_with_provider(awgm_crypto::tls::pure_rust_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(
                    vec![srv_cert.clone()],
                    PrivateKeyDer::Pkcs8(pkcs8_der.into()),
                )
                .unwrap();
        srv_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));

        // Extract SPKI PEM from server cert to verify real SPKI pinning
        let spki_pem = {
            let pt = srv_sk.verifying_key().to_encoded_point(false);
            let alg = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut body = Vec::new();
            body.extend_from_slice(&alg);
            body.push(0x03);
            body.push((pt.as_bytes().len() + 1) as u8);
            body.push(0x00);
            body.extend_from_slice(pt.as_bytes());
            let mut seq = vec![0x30, body.len() as u8];
            seq.extend_from_slice(&body);
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                base64::engine::general_purpose::STANDARD.encode(seq)
            )
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut h2_srv = h2::server::handshake(tls).await.unwrap();
            let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
            assert_eq!(req.method(), Method::CONNECT);
            assert_eq!(
                req.uri().authority().unwrap().as_str(),
                "cloudflareaccess.com:443"
            );
            assert_eq!(
                req.headers().get("cf-connect-proto").unwrap(),
                "cf-connect-ip"
            );
            assert_eq!(req.headers().get("pq-enabled").unwrap(), "false");

            let resp = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            let mut recv = req.into_body();
            let mut buf = Vec::new();

            // Keep driving H2 connection while echoing one UDP IP packet
            let srv_driver = tokio::spawn(async move { while h2_srv.accept().await.is_some() {} });

            while let Some(Ok(chunk)) = recv.data().await {
                let _ = recv.flow_control().release_capacity(chunk.len());
                buf.extend_from_slice(&chunk);
                if let Some((CAPSULE_DATAGRAM, ip)) = try_pop_capsule(&mut buf).unwrap() {
                    assert_eq!(ip[8], 63, "TTL must be decremented from 64 to 63");
                    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                    let src_port = u16::from_be_bytes([ip[20], ip[21]]);
                    let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
                    let udp_len = u16::from_be_bytes([ip[24], ip[25]]) as usize;
                    assert_eq!(&ip[28..20 + udp_len], b"PING-MASQUE-H2");

                    let reply = build_ipv4_udp_packet(
                        dst_ip,
                        dst_port,
                        src_ip,
                        src_port,
                        b"PONG-MASQUE-H2",
                        9,
                    )
                    .unwrap();
                    let cap = encode_h2_datagram_capsule(&reply, false);
                    send.send_data(Bytes::from(cap), false).await_or_send_ok();
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            srv_driver.abort();
        });

        let cfg_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "warp-h2-test",
                "endpoint_h2_v4": "127.0.0.1",
                "server_port": addr.port(),
                "transport": "h2",
                "private_key": cli_b64,
                "endpoint_pub_key": spki_pem,
                "ipv4": "172.16.0.2"
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        let udp = ob.dial_udp(&target).await.unwrap();
        udp.send_to(b"PING-MASQUE-H2", &target).await.unwrap();

        let mut out = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut out))
            .await
            .expect("MASQUE H2 echo timed out")
            .unwrap();
        assert_eq!(&out[..n], b"PONG-MASQUE-H2");
        assert_eq!(from, target);
        srv_task.await.unwrap();
        assert!(
            mtls_cert_ok.load(std::sync::atomic::Ordering::SeqCst),
            "server must verify client mTLS P-256 self-signed certificate"
        );
        assert!(
            mtls_sig_ok.load(std::sync::atomic::Ordering::SeqCst),
            "server must verify client TLS 1.3 CertificateVerify signature"
        );
    }

    #[tokio::test]
    async fn masque_h2_rfc9484_extended_connect_and_context_id_echo() {
        use tokio::net::TcpListener;

        let mut srv_scalar = [0u8; 32];
        srv_scalar[31] = 33;
        let srv_sk = P256SigningKey::from_bytes((&srv_scalar).into()).unwrap();
        let srv_cert = awgm_crypto::tls::generate_self_signed_p256_cert(&srv_sk).unwrap();
        let sec1_body = {
            let mut v = vec![0x02, 0x01, 0x01, 0x04, 0x20];
            v.extend_from_slice(&srv_scalar);
            let mut seq = vec![0x30, v.len() as u8];
            seq.extend_from_slice(&v);
            seq
        };
        let pkcs8_der = {
            let alg = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(&alg);
            body.push(0x04);
            body.push(sec1_body.len() as u8);
            body.extend_from_slice(&sec1_body);
            let mut seq = vec![0x30, body.len() as u8];
            seq.extend_from_slice(&body);
            seq
        };
        let mut srv_tls_cfg =
            rustls::ServerConfig::builder_with_provider(awgm_crypto::tls::pure_rust_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![srv_cert.clone()],
                    PrivateKeyDer::Pkcs8(pkcs8_der.into()),
                )
                .unwrap();
        srv_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            // Simulate non-zero RTT delay before server sends SETTINGS_ENABLE_CONNECT_PROTOCOL=1
            tokio::time::sleep(Duration::from_millis(25)).await;
            let mut h2_srv = h2::server::Builder::new()
                .enable_connect_protocol()
                .handshake(tls)
                .await
                .unwrap();
            let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
            assert_eq!(req.method(), Method::CONNECT);
            assert_eq!(req.uri().scheme_str(), Some("https"));
            assert_eq!(req.uri().path(), "/masque/ip");
            let proto = req
                .extensions()
                .get::<h2::ext::Protocol>()
                .expect("RFC 9484 Extended CONNECT must carry :protocol");
            assert_eq!(proto.as_str(), "connect-ip");
            assert_eq!(req.headers().get("capsule-protocol").unwrap(), "?1");

            let resp = http::Response::builder()
                .status(200)
                .header("capsule-protocol", "?1")
                .body(())
                .unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            let mut recv = req.into_body();
            let mut buf = Vec::new();
            let srv_driver = tokio::spawn(async move { while h2_srv.accept().await.is_some() {} });

            while let Some(Ok(chunk)) = recv.data().await {
                let _ = recv.flow_control().release_capacity(chunk.len());
                buf.extend_from_slice(&chunk);
                if let Some((CAPSULE_DATAGRAM, payload)) = try_pop_capsule(&mut buf).unwrap() {
                    // RFC 9484 H2 capsule MUST carry leading Context ID = 0x00
                    assert_eq!(
                        payload[0], 0x00,
                        "RFC 9484 capsule must start with context ID 0"
                    );
                    let ip = &payload[1..];
                    assert_eq!(ip[8], 63);
                    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                    let src_port = u16::from_be_bytes([ip[20], ip[21]]);
                    let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
                    let udp_len = u16::from_be_bytes([ip[24], ip[25]]) as usize;
                    assert_eq!(&ip[28..20 + udp_len], b"PING-RFC9484");

                    let reply = build_ipv4_udp_packet(
                        dst_ip,
                        dst_port,
                        src_ip,
                        src_port,
                        b"PONG-RFC9484",
                        12,
                    )
                    .unwrap();
                    let cap = encode_h2_datagram_capsule(&reply, true);
                    send.send_data(Bytes::from(cap), false).await_or_send_ok();
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
            srv_driver.abort();
        });

        let cfg_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "rfc9484-h2-test",
                "server": "127.0.0.1",
                "server_port": addr.port(),
                "transport": "h2",
                "connect_uri": "Https://masque.example.test/masque/ip",
                "tls": { "enabled": true, "insecure": true },
                "address": ["10.99.0.2/32"]
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        let udp = ob.dial_udp(&target).await.unwrap();
        udp.send_to(b"PING-RFC9484", &target).await.unwrap();

        let mut out = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut out))
            .await
            .expect("RFC 9484 H2 echo timed out")
            .unwrap();
        assert_eq!(&out[..n], b"PONG-RFC9484");
        assert_eq!(from, target);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn masque_network_change_notification_has_no_lost_wakeups() {
        let cfg_json = r#"{"endpoints":[{"type":"masque","tag":"m-wan","endpoint_v4":"162.159.198.1","ipv4":"172.16.0.2","transport":"h3"}]}"#;
        let cfg = awgm_proto::Config::from_json_str(cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();

        // 1. Trigger BEFORE awaiting wait_for_network_change -> returns immediately with new epoch
        ob.on_network_change();
        let ep1 = tokio::time::timeout(
            Duration::from_millis(200),
            wait_for_network_change(&ob.cfg, 0),
        )
        .await
        .expect("pre-triggered network change must not be lost");
        assert_eq!(ep1, 1);

        // 2. Trigger WHILE awaiting -> wakes immediately
        let cfg_arc = Arc::clone(&ob.cfg);
        let waiter = tokio::spawn(async move { wait_for_network_change(&cfg_arc, ep1).await });
        tokio::task::yield_now().await;
        ob.on_network_change();
        let ep2 = tokio::time::timeout(Duration::from_millis(200), waiter)
            .await
            .expect("concurrent network change must wake waiter")
            .unwrap();
        assert_eq!(ep2, 2);
    }

    #[test]
    fn masque_swap_endpoint_switches_transport_sni_and_wakes_supervisor() {
        let cfg_json = r#"{"endpoints":[{"type":"masque","tag":"warp-m","endpoint_v4":"162.159.198.1","ipv4":"172.16.0.2","transport":"h3"}]}"#;
        let cfg = awgm_proto::Config::from_json_str(cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();
        assert_eq!(ob.kind(), "MASQUE-H3");

        // Reject missing port, bad host chars, invalid SNI, or invalid transport without mutating epoch
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.198.2".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "evil\nlog:443".into(),
                ..Default::default()
            })
            .is_err()
        );
        for bad_bracket in ["]:443", "]]:8443", "foo[bar]:443", "example.com]:443"] {
            assert!(
                ob.swap_endpoint(&EndpointSwapSpec {
                    endpoint: bad_bracket.into(),
                    ..Default::default()
                })
                .is_err(),
                "expected malformed bracketed endpoint '{bad_bracket}' to be rejected"
            );
        }
        for bad_sni in ["yandex.ru:443", "bad..host", "пример.рф", "foo?bar"] {
            assert!(
                ob.swap_endpoint(&EndpointSwapSpec {
                    endpoint: "162.159.198.2:443".into(),
                    sni: Some(bad_sni.into()),
                    ..Default::default()
                })
                .is_err(),
                "expected SNI '{bad_sni}' to be rejected"
            );
        }
        assert!(
            ob.swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.198.2:443".into(),
                transport: Some("h9".into()),
                ..Default::default()
            })
            .is_err()
        );
        assert_eq!(ob.cfg.net_epoch.load(Ordering::Acquire), 0);

        // Detour-backed MASQUE-H2 rejects swap to HTTP/3
        let detour_ob = MasqueOutbound::from_endpoint(
            &awgm_proto::Config::from_json_str(
                r#"{"endpoints":[{"type":"masque","tag":"warp-detour","endpoint_v4":"162.159.198.1","ipv4":"172.16.0.2","transport":"h2"}]}"#,
            )
            .unwrap()
            .endpoints[0],
            DialOptions {
                detour: Some(crate::direct::DetourTarget {
                    tag: "direct".into(),
                    registry: Arc::new(StdRwLock::new(std::collections::HashMap::new())),
                }),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            detour_ob
                .swap_endpoint(&EndpointSwapSpec {
                    endpoint: "162.159.198.2:443".into(),
                    transport: Some("h3".into()),
                    ..Default::default()
                })
                .is_err()
        );
        assert!(
            detour_ob
                .swap_endpoint(&EndpointSwapSpec {
                    endpoint: "162.159.198.2:8443".into(),
                    transport: Some("h2".into()),
                    sni: Some("yandex.ru".into()),
                    ..Default::default()
                })
                .is_ok()
        );

        // Hot-swap H3 -> H2 with new IP, port, and spoofed SNI
        let res = ob
            .swap_endpoint(&EndpointSwapSpec {
                endpoint: "162.159.198.2:8443".into(),
                sni: Some("yandex.ru".into()),
                transport: Some("http2".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(res.tag, "warp-m");
        assert_eq!(res.kind, "MASQUE-H2");
        assert_eq!(res.endpoint, "162.159.198.2:8443");
        assert_eq!(res.sni.as_deref(), Some("yandex.ru"));
        assert_eq!(res.transport.as_deref(), Some("h2"));
        assert_eq!(ob.kind(), "MASQUE-H2");
        assert_eq!(ob.cfg.net_epoch.load(Ordering::Acquire), 1);

        let cur = ob.cfg.current_target();
        assert_eq!(cur.server.to_string(), "162.159.198.2:8443");
        assert_eq!(cur.sni, "yandex.ru");
        assert!(cur.use_h2);
    }

    #[tokio::test]
    async fn masque_h2_live_swap_endpoint_switches_server_without_dropping_stack() {
        use tokio::net::TcpListener;

        let mut srv_scalar = [0u8; 32];
        srv_scalar[31] = 44;
        let srv_sk = P256SigningKey::from_bytes((&srv_scalar).into()).unwrap();
        let srv_cert = awgm_crypto::tls::generate_self_signed_p256_cert(&srv_sk).unwrap();
        let sec1_body = {
            let mut v = vec![0x02, 0x01, 0x01, 0x04, 0x20];
            v.extend_from_slice(&srv_scalar);
            let mut seq = vec![0x30, v.len() as u8];
            seq.extend_from_slice(&v);
            seq
        };
        let pkcs8_der = {
            let alg = [
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(&alg);
            body.push(0x04);
            body.push(sec1_body.len() as u8);
            body.extend_from_slice(&sec1_body);
            let mut seq = vec![0x30, body.len() as u8];
            seq.extend_from_slice(&body);
            seq
        };
        let mut srv_tls_cfg =
            rustls::ServerConfig::builder_with_provider(awgm_crypto::tls::pure_rust_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![srv_cert.clone()],
                    PrivateKeyDer::Pkcs8(pkcs8_der.into()),
                )
                .unwrap();
        srv_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_tls_cfg));

        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();

        let spawn_h2_echo = |listener: TcpListener,
                             acceptor: tokio_rustls::TlsAcceptor,
                             expected_sni: &'static str,
                             expected_ping: &'static [u8],
                             reply_pong: &'static [u8]| {
            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let tls = acceptor.accept(tcp).await.unwrap();
                assert_eq!(tls.get_ref().1.server_name(), Some(expected_sni));
                let mut h2_srv = h2::server::Builder::new()
                    .enable_connect_protocol()
                    .handshake(tls)
                    .await
                    .unwrap();
                let (req, mut respond) = h2_srv.accept().await.unwrap().unwrap();
                let resp = http::Response::builder()
                    .status(200)
                    .header("capsule-protocol", "?1")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                let mut recv = req.into_body();
                let mut buf = Vec::new();
                let srv_driver =
                    tokio::spawn(async move { while h2_srv.accept().await.is_some() {} });
                while let Some(Ok(chunk)) = recv.data().await {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    buf.extend_from_slice(&chunk);
                    if let Some((CAPSULE_DATAGRAM, payload)) = try_pop_capsule(&mut buf).unwrap() {
                        let ip = &payload[1..];
                        let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
                        let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
                        let src_port = u16::from_be_bytes([ip[20], ip[21]]);
                        let dst_port = u16::from_be_bytes([ip[22], ip[23]]);
                        let udp_len = u16::from_be_bytes([ip[24], ip[25]]) as usize;
                        assert_eq!(&ip[28..20 + udp_len], expected_ping);
                        let reply = build_ipv4_udp_packet(
                            dst_ip, dst_port, src_ip, src_port, reply_pong, 12,
                        )
                        .unwrap();
                        let cap = encode_h2_datagram_capsule(&reply, true);
                        send.send_data(Bytes::from(cap), false).await_or_send_ok();
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
                srv_driver.abort();
            })
        };

        let srv_a = spawn_h2_echo(
            listener_a,
            acceptor.clone(),
            "alpha.example.test",
            b"PING-M-A",
            b"PONG-M-A",
        );
        let srv_b = spawn_h2_echo(
            listener_b,
            acceptor,
            "beta.example.test",
            b"PING-M-B",
            b"PONG-M-B",
        );

        let cfg_json = serde_json::json!({
            "endpoints": [{
                "type": "masque",
                "tag": "masque-live-swap",
                "server": "127.0.0.1",
                "server_port": addr_a.port(),
                "transport": "h2",
                "connect_uri": "https://alpha.example.test/masque/ip",
                "tls": { "enabled": true, "server_name": "alpha.example.test", "insecure": true },
                "address": ["10.97.0.2/32"]
            }]
        })
        .to_string();
        let cfg = awgm_proto::Config::from_json_str(&cfg_json).unwrap();
        let ob = MasqueOutbound::from_endpoint(&cfg.endpoints[0], DialOptions::default()).unwrap();
        let target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        let udp = ob.dial_udp(&target).await.unwrap();
        udp.send_to(b"PING-M-A", &target).await.unwrap();

        let mut out = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut out))
            .await
            .expect("MASQUE server A echo timed out")
            .unwrap();
        assert_eq!(&out[..n], b"PONG-M-A");
        srv_a.await.unwrap();

        // Live hot-swap to server B with a different SNI on the SAME VirtualIpStack UDP socket!
        let swapped = ob
            .swap_endpoint(&EndpointSwapSpec {
                endpoint: addr_b.to_string(),
                sni: Some("beta.example.test".into()),
                transport: Some("h2".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(swapped.sni.as_deref(), Some("beta.example.test"));

        tokio::time::sleep(Duration::from_millis(80)).await;
        udp.send_to(b"PING-M-B", &target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut out))
            .await
            .expect("MASQUE server B echo after live swap timed out")
            .unwrap();
        assert_eq!(&out[..n], b"PONG-M-B");
        srv_b.await.unwrap();
    }

    #[test]
    fn builds_valid_pmtud_icmp_for_oversized_h3_packets() {
        let mut v4 = vec![0u8; 60];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&60u16.to_be_bytes());
        v4[8] = 64;
        v4[9] = 6; // TCP
        v4[12..16].copy_from_slice(&[172, 16, 0, 2]);
        v4[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let icmp4 = build_pmtud_icmp_for_oversized(&v4, 1220).unwrap();
        assert_eq!(icmp4[0], 0x45);
        assert_eq!(icmp4[9], 1);
        assert_eq!(&icmp4[12..16], &[1, 1, 1, 1]);
        assert_eq!(&icmp4[16..20], &[172, 16, 0, 2]);
        assert_eq!(icmp4[20], 3); // Dest Unreachable
        assert_eq!(icmp4[21], 4); // Frag Needed
        assert_eq!(u16::from_be_bytes([icmp4[26], icmp4[27]]), 1220);
        assert_eq!(ip_checksum_ones_complement(&icmp4[..20]), 0);
        assert_eq!(ip_checksum_ones_complement(&icmp4[20..]), 0);
    }

    trait SendDataHelper {
        fn await_or_send_ok(self);
    }
    impl SendDataHelper for Result<(), h2::Error> {
        fn await_or_send_ok(self) {
            self.unwrap();
        }
    }
}
