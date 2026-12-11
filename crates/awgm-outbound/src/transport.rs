use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::{Method, Request};
use rustls::pki_types::ServerName;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;

use awgm_crypto::random_bytes;
use awgm_crypto::reality::{Fingerprint, RealityClientConfig, Tls13Stream};
use awgm_crypto::tls::{
    FragmentedTlsStream, build_masque_quic_client_config, build_masque_tls_client_config,
    build_p256_client_cert_resolver, build_quic_client_config_with_ca, build_server_cert_verifier,
    build_tls_client_config_with_ca, build_utls_quic_client_config, load_ech_config_list,
};
use awgm_crypto::utls::{UtlsClientConfig, UtlsFingerprint, connect_utls};
use awgm_crypto::{decode_reality_key, decode_short_id};
use awgm_proto::ProxyStream;
use awgm_proto::config::{TlsConfig, TransportConfig};

use crate::xhttp::{XhttpConfig, connect_xhttp};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_UPGRADE_HDR: usize = 16_384;
const MAX_WS_WRITE_CHUNK: usize = 32_768;
const MAX_WS_FRAME_LEN: usize = 4 * 1024 * 1024;
const MAX_GRPC_WRITE_CHUNK: usize = 32_768;
const MAX_GRPC_FRAME_LEN: usize = 4 * 1024 * 1024;

/// Wraps an inner stream with already-read prefix bytes (e.g., leftover bytes after HTTP 101 / CONNECT).
pub struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.prefix.len() {
            let avail = &this.prefix[this.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone)]
pub struct WsConfig {
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub max_early_data: usize,
    pub early_data_header_name: String,
}

#[derive(Debug, Clone)]
pub struct HttpUpgradeConfig {
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct GrpcConfig {
    pub authority: String,
    pub service_name: String,
}

#[derive(Debug, Clone)]
pub enum StreamTransport {
    None,
    Xhttp(XhttpConfig),
    Ws(WsConfig),
    HttpUpgrade(HttpUpgradeConfig),
    Grpc(GrpcConfig),
}

impl StreamTransport {
    pub fn is_none(&self) -> bool {
        matches!(self, StreamTransport::None)
    }

    pub fn preferred_alpn(&self) -> Option<&'static str> {
        match self {
            StreamTransport::Xhttp(_) | StreamTransport::Grpc(_) => Some("h2"),
            StreamTransport::Ws(_) | StreamTransport::HttpUpgrade(_) => Some("http/1.1"),
            StreamTransport::None => None,
        }
    }

    pub fn from_config(
        tr_opt: Option<&TransportConfig>,
        tls: Option<&TlsConfig>,
        default_host: &str,
    ) -> Result<Self> {
        let Some(tr) = tr_opt else {
            return Ok(StreamTransport::None);
        };
        let t = tr.transport_type.trim().to_ascii_lowercase();
        fn trim_ows(s: &str) -> &str {
            s.trim_matches([' ', '\t'])
        }
        let sni_host = tls
            .filter(|tl| tl.enabled)
            .and_then(|tl| tl.server_name.as_deref())
            .map(trim_ows)
            .filter(|s| !s.is_empty());

        match t.as_str() {
            "" | "tcp" | "raw" => Ok(StreamTransport::None),
            "xhttp" | "splithttp" => {
                let raw_host = tr
                    .host
                    .0
                    .first()
                    .map(|s| trim_ows(s))
                    .filter(|s| !s.is_empty())
                    .or(sni_host)
                    .unwrap_or_else(|| trim_ows(default_host));
                validate_header_val("Host", raw_host)?;
                let xhost = format_uri_host(raw_host);
                let auth: http::uri::Authority = xhost
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid XHTTP host authority '{raw_host}'"))?;
                let auth_host = auth.host();
                let invalid_brackets = (auth_host.starts_with('[') || auth_host.ends_with(']'))
                    && !auth_host
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .is_some_and(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok());
                if auth_host.is_empty() || xhost.contains('@') || invalid_brackets {
                    bail!("invalid XHTTP host authority '{raw_host}'");
                }
                let raw_path = trim_ows(tr.path.as_deref().unwrap_or("/"));
                if raw_path.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
                    bail!("invalid whitespace or control char in XHTTP path '{raw_path}'");
                }
                let xpath = normalize_http_path(raw_path)?;
                let pq = xpath
                    .split_once('#')
                    .map_or(xpath.as_str(), |(before, _)| before);
                let has_illegal_uri_char = pq.bytes().any(|b| {
                    matches!(
                        b,
                        b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
                    )
                });
                if has_illegal_uri_char
                    || pq.parse::<http::uri::PathAndQuery>().is_err()
                    || format!("https://{xhost}{pq}").parse::<http::Uri>().is_err()
                {
                    bail!("invalid XHTTP path '{raw_path}'");
                }
                let xmode = tr.mode.clone().unwrap_or_else(|| "auto".to_string());
                let no_grpc = tr
                    .extra
                    .as_ref()
                    .and_then(|v| v.get("noGRPCHeader"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                Ok(StreamTransport::Xhttp(XhttpConfig {
                    host: xhost,
                    path: xpath,
                    mode: xmode,
                    no_grpc,
                }))
            }
            "ws" | "websocket" => {
                let (hdr_host, custom_headers) = extract_headers(&tr.headers)?;
                let raw_host = hdr_host
                    .or_else(|| {
                        tr.host
                            .0
                            .first()
                            .map(|s| trim_ows(s))
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                    .or_else(|| sni_host.map(str::to_string))
                    .unwrap_or_else(|| default_host.to_string());
                validate_header_val("Host", &raw_host)?;
                let host = format_uri_host(&raw_host);
                let raw_path = tr.path.as_deref().unwrap_or("/");
                let (clean_path, ed_from_path) = strip_ed_query_param(raw_path);
                let path = normalize_http_path(&clean_path)?;
                let max_early_data = tr.max_early_data.or(ed_from_path).unwrap_or(0);
                let early_data_header_name = tr
                    .early_data_header_name
                    .as_deref()
                    .map(|s| s.trim_matches(|c| c == ' ' || c == '\t'))
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        if max_early_data > 0 {
                            "Sec-WebSocket-Protocol".to_string()
                        } else {
                            String::new()
                        }
                    });
                if !early_data_header_name.is_empty() {
                    validate_header_name(&early_data_header_name)?;
                }
                Ok(StreamTransport::Ws(WsConfig {
                    host,
                    path,
                    headers: custom_headers,
                    max_early_data,
                    early_data_header_name,
                }))
            }
            "httpupgrade" => {
                let (hdr_host, custom_headers) = extract_headers(&tr.headers)?;
                let raw_host = tr
                    .host
                    .0
                    .first()
                    .map(|s| trim_ows(s))
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or(hdr_host)
                    .or_else(|| sni_host.map(str::to_string))
                    .unwrap_or_else(|| default_host.to_string());
                validate_header_val("Host", &raw_host)?;
                let host = format_uri_host(&raw_host);
                let path = normalize_http_path(tr.path.as_deref().unwrap_or("/"))?;
                Ok(StreamTransport::HttpUpgrade(HttpUpgradeConfig {
                    host,
                    path,
                    headers: custom_headers,
                }))
            }
            "grpc" => {
                let raw_authority = tr
                    .host
                    .0
                    .first()
                    .map(|s| trim_ows(s))
                    .filter(|s| !s.is_empty())
                    .or(sni_host)
                    .unwrap_or_else(|| trim_ows(default_host));
                validate_header_val("Host", raw_authority)?;
                let authority = format_uri_host(raw_authority);
                let auth: http::uri::Authority = authority
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid gRPC authority '{raw_authority}'"))?;
                let auth_host = auth.host();
                let invalid_brackets = (auth_host.starts_with('[') || auth_host.ends_with(']'))
                    && !auth_host
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .is_some_and(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok());
                if auth_host.is_empty() || authority.contains('@') || invalid_brackets {
                    bail!("invalid gRPC authority '{raw_authority}'");
                }
                let service_name = tr
                    .service_name
                    .as_deref()
                    .or(tr.path.as_deref())
                    .map(|s| s.trim().trim_matches('/').to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "GunService".to_string());
                if service_name.bytes().any(|b| {
                    b <= 0x20
                        || b >= 0x7f
                        || matches!(
                            b,
                            b'?' | b'#'
                                | b'"'
                                | b'<'
                                | b'>'
                                | b'\\'
                                | b'^'
                                | b'`'
                                | b'{'
                                | b'|'
                                | b'}'
                                | b'['
                                | b']'
                        )
                }) || format!("https://{authority}/{service_name}/Tun")
                    .parse::<http::Uri>()
                    .is_err()
                {
                    bail!("invalid gRPC service_name '{service_name}'");
                }
                Ok(StreamTransport::Grpc(GrpcConfig {
                    authority,
                    service_name,
                }))
            }
            other => bail!("unsupported transport type '{other}'"),
        }
    }

    /// Wraps an already-established TLS/REALITY/TCP stream with the configured transport layer.
    /// Returns `(stream, early_data_bytes_consumed)`.
    pub async fn wrap(
        &self,
        stream: ProxyStream,
        is_reality: bool,
        early_data: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<(ProxyStream, usize)> {
        match self {
            StreamTransport::None => Ok((stream, 0)),
            StreamTransport::Xhttp(cfg) => {
                let s = tokio::time::timeout(timeout, connect_xhttp(stream, cfg, is_reality))
                    .await
                    .context("XHTTP handshake timeout")??;
                Ok((s, 0))
            }
            StreamTransport::Ws(cfg) => {
                tokio::time::timeout(timeout, connect_ws(stream, cfg, early_data))
                    .await
                    .context("WebSocket handshake timeout")?
            }
            StreamTransport::HttpUpgrade(cfg) => {
                let s = tokio::time::timeout(timeout, connect_httpupgrade(stream, cfg))
                    .await
                    .context("HTTPUpgrade handshake timeout")??;
                Ok((s, 0))
            }
            StreamTransport::Grpc(cfg) => {
                let s = tokio::time::timeout(timeout, connect_grpc(stream, cfg))
                    .await
                    .context("gRPC handshake timeout")??;
                Ok((s, 0))
            }
        }
    }
}

#[derive(Clone)]
pub enum StreamSecurity {
    None,
    Tls {
        server_name: String,
        tls_cfg: Arc<rustls::ClientConfig>,
        fragment: bool,
    },
    Utls {
        cfg: UtlsClientConfig,
        ech_query_domain: Option<String>,
    },
    Reality {
        cfg: RealityClientConfig,
        fragment: bool,
    },
}

/// Returns `true` if `TlsConfig` explicitly enables native `uTLS` fingerprinting or `ECH`.
pub fn tls_uses_utls(tls: &TlsConfig) -> bool {
    tls.utls.as_ref().is_some_and(|u| u.enabled) || tls.ech.as_ref().is_some_and(|e| e.enabled)
}

/// Builds a `UtlsClientConfig` and optional dynamic DNS `HTTPS` RR ECH query domain from `TlsConfig`.
pub fn build_utls_client_config_from_tls(
    tls: &TlsConfig,
    sni: &str,
    alpn: Vec<String>,
    client_key: Option<&p256::ecdsa::SigningKey>,
    pinned_spki: Option<[u8; 65]>,
) -> Result<(UtlsClientConfig, Option<String>)> {
    let ca_pems = load_tls_ca_pems(tls)?;
    let verifier = build_server_cert_verifier(tls.insecure, &ca_pems, pinned_spki)?;
    let client_cert = client_key.map(build_p256_client_cert_resolver);
    let fp = tls
        .utls
        .as_ref()
        .filter(|u| u.enabled && !u.fingerprint.trim().is_empty())
        .map(|u| UtlsFingerprint::parse(&u.fingerprint))
        .unwrap_or(UtlsFingerprint::Chrome);

    let (ech_config_list, ech_query_domain) = if let Some(ech) = &tls.ech
        && ech.enabled
    {
        let static_ech = load_ech_config_list(&ech.config.0, ech.config_path.as_deref())?;
        let query_dom = if static_ech.is_none() {
            Some(
                ech.query_server_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(sni)
                    .to_string(),
            )
        } else {
            None
        };
        (static_ech, query_dom)
    } else {
        (None, None)
    };

    Ok((
        UtlsClientConfig {
            fingerprint: fp,
            server_name: sni.to_string(),
            disable_sni: tls.disable_sni,
            alpn,
            verifier,
            client_cert,
            ech_config_list,
            pq_enabled: true,
            record_fragment: tls.fragment || tls.record_fragment,
        },
        ech_query_domain,
    ))
}

/// QUIC crypto client configuration paired with an optional native `UtlsQuicClientConfig` handle
/// so QUIC dialers can perform RFC 9849 §6.1.6 single-shot ECH `retry_configs` retries cleanly.
#[derive(Clone)]
pub struct ResolvedQuicCrypto {
    crypto: Arc<dyn quinn::crypto::ClientConfig>,
    utls: Option<Arc<awgm_crypto::quic_crypto::UtlsQuicClientConfig>>,
}

impl ResolvedQuicCrypto {
    pub fn as_client_config(&self) -> Arc<dyn quinn::crypto::ClientConfig> {
        Arc::clone(&self.crypto)
    }
}

pub type DynamicQuicEch = Option<(UtlsClientConfig, String)>;
pub type OutboundQuicCrypto = (ResolvedQuicCrypto, DynamicQuicEch);

/// Builds a QUIC `quinn_proto::crypto::ClientConfig` for Hysteria2 / TUIC / Naive H3 / MASQUE H3,
/// automatically engaging native `uTLS` + `ECH` + `X25519MLKEM768` whenever `tls.utls.enabled` or
/// `tls.ech.enabled` is configured, or falling back to `PureQuicClientConfig` (backed by `aws-lc-rs`
/// when compiled with `--features aws-lc`).
pub fn build_outbound_quic_crypto(
    tls: Option<&TlsConfig>,
    sni: &str,
    alpn: &[String],
    client_key: Option<&p256::ecdsa::SigningKey>,
    pinned_spki: Option<[u8; 65]>,
) -> Result<OutboundQuicCrypto> {
    if let Some(t) = tls
        && tls_uses_utls(t)
    {
        let (ucfg, ech_query) =
            build_utls_client_config_from_tls(t, sni, alpn.to_vec(), client_key, pinned_spki)?;
        let dynamic_ech = ech_query.map(|dom| (ucfg.clone(), dom));
        let utls = build_utls_quic_client_config(ucfg);
        let crypto = Arc::clone(&utls) as Arc<dyn quinn::crypto::ClientConfig>;
        return Ok((
            ResolvedQuicCrypto {
                crypto,
                utls: Some(utls),
            },
            dynamic_ech,
        ));
    }
    let insecure = tls.is_some_and(|t| t.insecure);
    let ca_pems = match tls {
        Some(t) => load_tls_ca_pems(t)?,
        None => Vec::new(),
    };
    let crypto: Arc<dyn quinn::crypto::ClientConfig> =
        if client_key.is_some() || pinned_spki.is_some() {
            build_masque_quic_client_config(alpn, client_key, pinned_spki, insecure, &ca_pems)?
        } else {
            build_quic_client_config_with_ca(alpn, insecure, &ca_pems)?
        };
    Ok((ResolvedQuicCrypto { crypto, utls: None }, None))
}

/// Resolves dynamic DNS `HTTPS` RR ECH config for QUIC outbounds when `ech.enabled = true`
/// without a static `ech.config`, returning a refreshed `ResolvedQuicCrypto`.
pub async fn resolve_dynamic_quic_crypto(
    base: &ResolvedQuicCrypto,
    dynamic_ech: Option<&(UtlsClientConfig, String)>,
    dial_opts: &crate::direct::DialOptions,
) -> Result<ResolvedQuicCrypto> {
    let Some((ucfg, query_dom)) = dynamic_ech else {
        return Ok(base.clone());
    };
    let Some(res) = dial_opts.attached_resolver() else {
        bail!(
            "QUIC ECH enabled for '{query_dom}' without static tls.ech.config and no DNS resolver available"
        );
    };
    let server_tag = dial_opts.domain_resolver_tag.as_deref();
    let Some(ech_wire) = tokio::time::timeout(
        dial_opts.connect_timeout,
        res.lookup_ech_config(query_dom, server_tag),
    )
    .await
    .with_context(|| format!("QUIC DNS HTTPS ECH lookup timeout for '{query_dom}'"))?
    .with_context(|| format!("QUIC DNS HTTPS ECH lookup failed for '{query_dom}'"))?
    else {
        bail!("DNS HTTPS record for '{query_dom}' published no supported ECH config");
    };
    let mut cfg = ucfg.clone();
    cfg.ech_config_list = Some(ech_wire);
    let utls = build_utls_quic_client_config(cfg);
    let crypto = Arc::clone(&utls) as Arc<dyn quinn::crypto::ClientConfig>;
    Ok(ResolvedQuicCrypto {
        crypto,
        utls: Some(utls),
    })
}

/// Extracts and validates server-supplied RFC 9849 §6.1.6 `retry_configs` from an `anyhow::Error`
/// chain, returning `None` if absent, empty, malformed, or unsupported by `select_ech_config`.
fn extract_valid_ech_retry_configs(err: &anyhow::Error) -> Option<Vec<u8>> {
    err.chain()
        .find_map(|c| c.downcast_ref::<awgm_crypto::utls::EchRejectedError>())
        .and_then(|e| e.retry_configs.as_ref())
        .filter(|b| awgm_crypto::ech::select_ech_config(b).is_ok())
        .cloned()
}

/// Establishes a QUIC connection with RFC 9849 §6.1.6 single-shot ECH `retry_configs` recovery
/// when using `UtlsQuicClientConfig`.
pub async fn connect_quic_with_ech_retry(
    endpoint: &quinn::Endpoint,
    quic_crypto: &ResolvedQuicCrypto,
    transport: Arc<quinn::TransportConfig>,
    server_sa: std::net::SocketAddr,
    sni: &str,
    timeout: Duration,
    label: &str,
) -> Result<quinn::Connection> {
    let attempt_utls = quic_crypto.utls.as_ref().map(|u| Arc::new(u.clone_fresh()));
    let first_crypto: Arc<dyn quinn::crypto::ClientConfig> = match &attempt_utls {
        Some(u) => Arc::clone(u) as Arc<dyn quinn::crypto::ClientConfig>,
        None => quic_crypto.as_client_config(),
    };
    let mut client_cfg = quinn::ClientConfig::new(first_crypto);
    client_cfg.transport_config(Arc::clone(&transport));

    let connecting = endpoint
        .connect_with(client_cfg, server_sa, sni)
        .with_context(|| format!("{label} QUIC connect init failed"))?;
    let first_res = tokio::time::timeout(timeout, connecting)
        .await
        .with_context(|| format!("{label} QUIC handshake timeout"))?;

    match first_res {
        Ok(conn) => Ok(conn),
        Err(first_conn_err) => {
            let first_err = anyhow::Error::new(first_conn_err)
                .context(format!("{label} QUIC handshake failed"));
            let Some(attempt_u) = attempt_utls.as_ref() else {
                return Err(first_err);
            };
            let Some(retry_cfgs) = attempt_u
                .take_ech_retry_configs()
                .filter(|b| awgm_crypto::ech::select_ech_config(b).is_ok())
            else {
                return Err(first_err);
            };
            log::debug!(
                "{label}: QUIC ECH rejected by {server_sa}; retrying once with {}B retry_configs",
                retry_cfgs.len()
            );
            let retry_utls = Arc::new(attempt_u.with_ech_retry_configs(retry_cfgs));
            let mut retry_cfg =
                quinn::ClientConfig::new(retry_utls as Arc<dyn quinn::crypto::ClientConfig>);
            retry_cfg.transport_config(transport);
            let retry_conn = endpoint
                .connect_with(retry_cfg, server_sa, sni)
                .with_context(|| format!("{label} QUIC ECH retry connect init failed"))?;
            tokio::time::timeout(timeout, retry_conn)
                .await
                .with_context(|| format!("{label} QUIC ECH retry handshake timeout"))?
                .with_context(|| format!("{label} QUIC ECH retry handshake failed"))
        }
    }
}

/// Loads inline `tls.certificate` PEM entries (supporting both multi-block arrays and sing-box
/// line-split PEM arrays) and optional `tls.certificate_path` file.
pub fn load_tls_ca_pems(tls: &TlsConfig) -> Result<Vec<String>> {
    let mut pems = Vec::new();
    let inline_parts: Vec<&str> = tls
        .certificate
        .0
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if !inline_parts.is_empty() {
        pems.push(inline_parts.join("\n"));
    }
    if let Some(path) = tls
        .certificate_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read tls.certificate_path '{path}'"))?;
        if content.trim().is_empty() {
            bail!("tls.certificate_path '{path}' is empty");
        }
        pems.push(content);
    }
    Ok(pems)
}

impl StreamSecurity {
    pub fn from_config(
        tls: Option<&TlsConfig>,
        default_host: &str,
        transport: &StreamTransport,
    ) -> Result<Self> {
        let Some(tls) = tls else {
            return Ok(StreamSecurity::None);
        };
        if !tls.enabled {
            return Ok(StreamSecurity::None);
        }
        let sni = tls
            .server_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_host.to_string());
        let alpn = if tls.alpn.0.is_empty() {
            transport
                .preferred_alpn()
                .map(|a| vec![a.to_string()])
                .unwrap_or_default()
        } else {
            tls.alpn.0.clone()
        };

        if let Some(rc) = &tls.reality
            && rc.enabled
        {
            let public_key = decode_reality_key(&rc.public_key)?;
            let short_id = decode_short_id(&rc.short_id)?;
            let fp = tls
                .utls
                .as_ref()
                .map(|u| Fingerprint::parse(&u.fingerprint))
                .unwrap_or(Fingerprint::Chrome);
            Ok(StreamSecurity::Reality {
                cfg: RealityClientConfig {
                    server_name: sni,
                    public_key,
                    short_id,
                    fingerprint: fp,
                    alpn,
                },
                fragment: tls.fragment || tls.record_fragment,
            })
        } else if tls_uses_utls(tls) {
            let (ucfg, ech_query_domain) =
                build_utls_client_config_from_tls(tls, &sni, alpn, None, None)?;
            Ok(StreamSecurity::Utls {
                cfg: ucfg,
                ech_query_domain,
            })
        } else {
            let ca_pems = load_tls_ca_pems(tls)?;
            let mut tls_cfg =
                (*build_tls_client_config_with_ca(&alpn, tls.insecure, &ca_pems)?).clone();
            if tls.disable_sni {
                tls_cfg.enable_sni = false;
            }
            Ok(StreamSecurity::Tls {
                server_name: sni,
                tls_cfg: Arc::new(tls_cfg),
                fragment: tls.fragment || tls.record_fragment,
            })
        }
    }

    pub fn is_reality(&self) -> bool {
        matches!(self, StreamSecurity::Reality { .. })
    }

    /// Builds mandatory TLS/uTLS security for protocols that always run over TLS (Naive H2,
    /// TrustTunnel H2, MASQUE H2), supporting optional mTLS client auth, SPKI pinning, uTLS,
    /// ECH (static or DNS HTTPS RR), custom CA PEMs, and ClientHello record fragmentation.
    pub fn from_mandatory_tls(
        tls: Option<&TlsConfig>,
        sni: &str,
        alpn: Vec<String>,
        client_key: Option<&p256::ecdsa::SigningKey>,
        pinned_spki: Option<[u8; 65]>,
    ) -> Result<Self> {
        if let Some(t) = tls
            && tls_uses_utls(t)
        {
            let (ucfg, ech_query_domain) =
                build_utls_client_config_from_tls(t, sni, alpn, client_key, pinned_spki)?;
            return Ok(StreamSecurity::Utls {
                cfg: ucfg,
                ech_query_domain,
            });
        }
        let insecure = tls.is_some_and(|t| t.insecure);
        let disable_sni = tls.is_some_and(|t| t.disable_sni);
        let fragment = tls.is_some_and(|t| t.fragment || t.record_fragment);
        let ca_pems = match tls {
            Some(t) => load_tls_ca_pems(t)?,
            None => Vec::new(),
        };
        let mut tls_cfg = if client_key.is_some() || pinned_spki.is_some() {
            (*build_masque_tls_client_config(&alpn, client_key, pinned_spki, insecure, &ca_pems)?)
                .clone()
        } else {
            (*build_tls_client_config_with_ca(&alpn, insecure, &ca_pems)?).clone()
        };
        if disable_sni {
            tls_cfg.enable_sni = false;
        }
        Ok(StreamSecurity::Tls {
            server_name: sni.to_string(),
            tls_cfg: Arc::new(tls_cfg),
            fragment,
        })
    }

    pub async fn wrap_stream(
        &self,
        tcp: ProxyStream,
        timeout: Duration,
        label: &str,
    ) -> Result<ProxyStream> {
        self.wrap_stream_with_resolver(tcp, None, timeout, label)
            .await
    }

    /// Dials TCP to `server` and wraps the connection with TLS/uTLS/REALITY, automatically
    /// performing an RFC 9849 §6.1.6 single-shot re-dial if the server rejects ECH with
    /// updated `retry_configs`.
    pub async fn dial_and_wrap_with_resolver(
        &self,
        server: &awgm_proto::TargetAddr,
        dial_opts: &crate::direct::DialOptions,
        timeout: Duration,
        label: &str,
    ) -> Result<ProxyStream> {
        let tcp = crate::direct::dial_tcp_stream(server, dial_opts)
            .await
            .with_context(|| format!("{label} dial server {server}"))?;
        match self
            .wrap_stream_with_resolver_inner(tcp, Some(dial_opts), timeout, label, None)
            .await
        {
            Ok(s) => Ok(s),
            Err(first_err) => {
                let Some(retry_cfgs) = extract_valid_ech_retry_configs(&first_err) else {
                    return Err(first_err);
                };
                log::debug!(
                    "{label}: ECH rejected by {server}; retrying once with {}B retry_configs",
                    retry_cfgs.len()
                );
                let tcp2 = crate::direct::dial_tcp_stream(server, dial_opts)
                    .await
                    .with_context(|| format!("{label} ECH retry dial server {server}"))?;
                self.wrap_stream_with_resolver_inner(
                    tcp2,
                    Some(dial_opts),
                    timeout,
                    label,
                    Some(retry_cfgs),
                )
                .await
            }
        }
    }

    pub async fn wrap_stream_with_resolver(
        &self,
        tcp: ProxyStream,
        dial_opts: Option<&crate::direct::DialOptions>,
        timeout: Duration,
        label: &str,
    ) -> Result<ProxyStream> {
        self.wrap_stream_with_resolver_inner(tcp, dial_opts, timeout, label, None)
            .await
    }

    async fn wrap_stream_with_resolver_inner(
        &self,
        tcp: ProxyStream,
        dial_opts: Option<&crate::direct::DialOptions>,
        timeout: Duration,
        label: &str,
        ech_override: Option<Vec<u8>>,
    ) -> Result<ProxyStream> {
        match self {
            StreamSecurity::None => Ok(tcp),
            StreamSecurity::Reality { cfg: rc, fragment } => {
                let wire: ProxyStream = if *fragment {
                    Box::new(FragmentedTlsStream::new(tcp))
                } else {
                    tcp
                };
                let tls_stream =
                    tokio::time::timeout(timeout, Tls13Stream::connect_reality(wire, rc))
                        .await
                        .with_context(|| format!("{label} REALITY handshake timeout"))?
                        .with_context(|| format!("{label} REALITY handshake failed"))?;
                Ok(Box::new(tls_stream) as ProxyStream)
            }
            StreamSecurity::Utls {
                cfg,
                ech_query_domain,
            } => {
                let mut ucfg = cfg.clone();
                if let Some(override_ech) = ech_override {
                    ucfg.ech_config_list = Some(override_ech);
                } else if ucfg.ech_config_list.is_none()
                    && let Some(dom) = ech_query_domain
                {
                    let Some(res) = dial_opts.and_then(|o| o.attached_resolver()) else {
                        bail!(
                            "{label}: tls.ech enabled without static config and no DNS resolver for '{dom}'"
                        );
                    };
                    let server_tag = dial_opts.and_then(|o| o.domain_resolver_tag.as_deref());
                    let ech_wire = tokio::time::timeout(
                        timeout,
                        res.lookup_ech_config(dom, server_tag),
                    )
                    .await
                    .with_context(|| format!("{label}: DNS HTTPS ECH lookup timeout for '{dom}'"))?
                    .with_context(|| format!("{label}: DNS HTTPS ECH lookup failed for '{dom}'"))?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "{label}: DNS HTTPS record for '{dom}' published no supported ECH config"
                        )
                    })?;
                    ucfg.ech_config_list = Some(ech_wire);
                }
                let tls_stream = tokio::time::timeout(timeout, connect_utls(tcp, ucfg))
                    .await
                    .with_context(|| format!("{label} uTLS handshake timeout"))?
                    .with_context(|| format!("{label} uTLS handshake failed"))?;
                Ok(Box::new(tls_stream) as ProxyStream)
            }
            StreamSecurity::Tls {
                server_name,
                tls_cfg,
                fragment,
            } => {
                let wire: ProxyStream = if *fragment {
                    Box::new(FragmentedTlsStream::new(tcp))
                } else {
                    tcp
                };
                let connector = TlsConnector::from(Arc::clone(tls_cfg));
                let sni_clean = server_name
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let sni = ServerName::try_from(sni_clean)
                    .map_err(|_| anyhow::anyhow!("invalid TLS server_name '{server_name}'"))?;
                let tls_stream = tokio::time::timeout(timeout, connector.connect(sni, wire))
                    .await
                    .with_context(|| format!("{label} TLS handshake timeout"))?
                    .with_context(|| format!("{label} TLS handshake failed"))?;
                Ok(Box::new(tls_stream) as ProxyStream)
            }
        }
    }
}

fn strip_ed_query_param(raw: &str) -> (String, Option<usize>) {
    if let Some(idx) = raw.find("?ed=") {
        let rest = &raw[idx + 4..];
        let (num_str, tail) = match rest.find('&') {
            Some(amp) => (&rest[..amp], Some(&rest[amp + 1..])),
            None => (rest, None),
        };
        if let Ok(n) = num_str.parse::<usize>() {
            let prefix = &raw[..idx];
            let rebuilt = match tail {
                Some(t) if !t.is_empty() => format!("{prefix}?{t}"),
                _ => prefix.to_string(),
            };
            return (rebuilt, Some(n));
        }
    }
    (raw.to_string(), None)
}

fn normalize_http_path(p: &str) -> Result<String> {
    let trimmed = p.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        bail!("invalid whitespace or control char in HTTP transport path '{p}'");
    }
    if trimmed.is_empty() {
        Ok("/".to_string())
    } else if trimmed.starts_with('/') {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("/{trimmed}"))
    }
}

pub(crate) fn validate_header_name(k: &str) -> Result<()> {
    if k.is_empty()
        || !k.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        bail!("invalid HTTP header name '{k}'");
    }
    Ok(())
}

pub(crate) fn validate_header_val(name: &str, v: &str) -> Result<()> {
    if !v.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b)) {
        bail!("invalid HTTP header value for '{name}'");
    }
    Ok(())
}

type ExtractedHeaders = (Option<String>, Vec<(String, String)>);

fn extract_headers(
    map: &HashMap<String, awgm_proto::config::StringOrVec>,
) -> Result<ExtractedHeaders> {
    let mut host = None;
    let mut custom = Vec::new();
    for (k, vals) in map {
        // RFC 7230 OWS trimming (SP / HTAB only so leading/trailing CR/LF are rejected)
        let key = k.trim_matches(|c| c == ' ' || c == '\t');
        validate_header_name(key)?;
        for raw_v in &vals.0 {
            let val = raw_v.trim_matches(|c| c == ' ' || c == '\t');
            validate_header_val(key, val)?;
            if key.eq_ignore_ascii_case("host") {
                if !val.is_empty() {
                    host = Some(val.to_string());
                }
            } else if !matches!(
                key.to_ascii_lowercase().as_str(),
                "connection" | "upgrade" | "sec-websocket-key" | "sec-websocket-version"
            ) {
                custom.push((key.to_string(), val.to_string()));
            }
        }
    }
    Ok((host, custom))
}

async fn read_http_upgrade_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&buf[..pos])
                .context("HTTP upgrade response headers not valid UTF-8")?
                .to_string();
            let leftover = buf[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() >= MAX_HTTP_UPGRADE_HDR {
            bail!("HTTP upgrade response headers exceeded {MAX_HTTP_UPGRADE_HDR} bytes");
        }
        let mut tmp = [0u8; 1024];
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            bail!("connection closed during HTTP upgrade response");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

// ---- WebSocket (RFC 6455) ----

pub async fn connect_ws(
    mut stream: ProxyStream,
    cfg: &WsConfig,
    early_data: Option<&[u8]>,
) -> Result<(ProxyStream, usize)> {
    let mut key_raw = [0u8; 16];
    random_bytes(&mut key_raw)?;
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);

    let mut sha1 = Sha1::new();
    sha1.update(ws_key.as_bytes());
    sha1.update(WS_GUID.as_bytes());
    let expected_accept = base64::engine::general_purpose::STANDARD.encode(sha1.finalize());

    let mut req = String::with_capacity(512);
    req.push_str(&format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\n\
         Sec-WebSocket-Version: 13\r\n",
        cfg.path, cfg.host, ws_key
    ));

    let mut early_consumed = 0usize;
    if cfg.max_early_data > 0
        && !cfg.early_data_header_name.is_empty()
        && let Some(ed) = early_data
        && !ed.is_empty()
    {
        let take = ed.len().min(cfg.max_early_data).min(2048);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&ed[..take]);
        req.push_str(&format!("{}: {}\r\n", cfg.early_data_header_name, encoded));
        early_consumed = take;
    }

    for (k, v) in &cfg.headers {
        if !cfg.early_data_header_name.is_empty()
            && k.eq_ignore_ascii_case(&cfg.early_data_header_name)
            && early_consumed > 0
        {
            continue;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head, leftover) = read_http_upgrade_headers(&mut stream).await?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 101 {
        bail!("WebSocket upgrade rejected with HTTP {status_code} ({status_line})");
    }

    let mut accept_ok = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("sec-websocket-accept")
            && v.trim() == expected_accept
        {
            accept_ok = true;
        }
    }
    if !accept_ok {
        bail!("WebSocket server returned invalid or missing Sec-WebSocket-Accept");
    }

    Ok((
        Box::new(WsStream::new(stream, leftover)) as ProxyStream,
        early_consumed,
    ))
}

const WS_RETAIN_RAW_BUF_CAP: usize = 64 * 1024;
const MAX_WS_BATCH_FRAMES: usize = 64;

struct WsStream<S> {
    inner: S,
    raw_in: Vec<u8>,
    raw_pos: usize,
    plain_in: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
    pending_err: Option<io::Error>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    /// True ONLY while an `AsyncWrite` call (`poll_write`/`poll_flush`/`poll_shutdown`) has
    /// returned `Poll::Pending` and is parked on `inner`, so `poll_read` Pong replies never
    /// steal `inner`'s write-readiness waker or busy-spin under write backpressure.
    writer_parked: bool,
    pong_pending: bool,
    shutdown_started: bool,
}

impl<S> WsStream<S> {
    fn new(inner: S, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            raw_in: leftover,
            raw_pos: 0,
            plain_in: Vec::new(),
            plain_pos: 0,
            read_eof: false,
            pending_err: None,
            tx_buf: Vec::with_capacity(4096),
            tx_pos: 0,
            writer_parked: false,
            pong_pending: false,
            shutdown_started: false,
        }
    }

    fn encode_client_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        random_bytes(&mut mask).map_err(|e| io::Error::other(e.to_string()))?;

        self.tx_buf.push(0x80 | (opcode & 0x0F));
        let len = payload.len();
        if len < 126 {
            self.tx_buf.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            self.tx_buf.push(0x80 | 126);
            self.tx_buf.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            self.tx_buf.push(0x80 | 127);
            self.tx_buf.extend_from_slice(&(len as u64).to_be_bytes());
        }
        self.tx_buf.extend_from_slice(&mask);
        let start = self.tx_buf.len();
        self.tx_buf.extend_from_slice(payload);
        for (i, b) in self.tx_buf[start..].iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        Ok(())
    }

    fn compact_raw_in(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos >= self.raw_in.len() {
                self.raw_in.clear();
            } else {
                self.raw_in.drain(..self.raw_pos);
            }
            self.raw_pos = 0;
        }
        if self.raw_in.capacity() > WS_RETAIN_RAW_BUF_CAP && self.raw_in.len() <= 32 * 1024 {
            self.raw_in.shrink_to(32 * 1024);
        }
    }

    fn consume_raw_in(&mut self, n: usize) {
        self.raw_pos += n;
        if self.raw_pos >= self.raw_in.len() {
            self.raw_in.clear();
            self.raw_pos = 0;
            if self.raw_in.capacity() > WS_RETAIN_RAW_BUF_CAP {
                self.raw_in.shrink_to(32 * 1024);
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    fn try_drain_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket inner stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tx_pos += n,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        self.pong_pending = false;
        Poll::Ready(Ok(()))
    }

    /// Best-effort Pong drain/flush called from `poll_read` ONLY when no `AsyncWrite` call
    /// is parked on `inner` (`!writer_parked`) and shutdown has not started. When a writer IS
    /// parked, `inner` already holds its waker and will wake it once writable to drain both the
    /// pending data and any queued Pong without spinning or stealing the write waker.
    fn maybe_flush_pong_from_reader(&mut self, cx: &mut TaskContext<'_>) {
        if !self.pong_pending || self.shutdown_started || self.writer_parked {
            return;
        }
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Pending => return,
                Poll::Ready(Ok(n)) if n > 0 => self.tx_pos += n,
                Poll::Ready(_) => {
                    self.pong_pending = false;
                    return;
                }
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        if Pin::new(&mut self.inner).poll_flush(cx).is_ready() {
            self.pong_pending = false;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.maybe_flush_pong_from_reader(cx);

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start_filled = buf.filled().len();

        if this.plain_pos < this.plain_in.len() {
            let avail = &this.plain_in[this.plain_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.plain_pos += n;
            if this.plain_pos == this.plain_in.len() {
                this.plain_in.clear();
                this.plain_pos = 0;
                if this.plain_in.capacity() > WS_RETAIN_RAW_BUF_CAP {
                    this.plain_in.shrink_to(0);
                }
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }

        if this.pending_err.is_some() {
            if buf.filled().len() > start_filled {
                return Poll::Ready(Ok(()));
            }
            return Poll::Ready(Err(this.pending_err.take().unwrap()));
        }

        if this.read_eof {
            return Poll::Ready(Ok(()));
        }

        macro_rules! fail_or_defer {
            ($err:expr) => {{
                let err: io::Error = $err;
                this.read_eof = true;
                if buf.filled().len() > start_filled {
                    this.pending_err = Some(err);
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(err));
            }};
        }

        let mut frames = 0usize;
        loop {
            while buf.remaining() > 0 {
                if frames >= MAX_WS_BATCH_FRAMES {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let avail = this.raw_in.len() - this.raw_pos;
                if avail < 2 {
                    break;
                }
                let s = &this.raw_in[this.raw_pos..];
                let opcode = s[0] & 0x0F;
                let masked = (s[1] & 0x80) != 0;
                let len7 = (s[1] & 0x7F) as usize;
                let (hdr_len, payload_len) = if len7 < 126 {
                    (2usize, len7)
                } else if len7 == 126 {
                    if avail < 4 {
                        break;
                    }
                    (4, u16::from_be_bytes([s[2], s[3]]) as usize)
                } else if avail < 10 {
                    break;
                } else {
                    let v = u64::from_be_bytes([s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9]]);
                    if v > MAX_WS_FRAME_LEN as u64 {
                        fail_or_defer!(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("WebSocket frame too large: {v}"),
                        ));
                    }
                    (10, v as usize)
                };

                if opcode >= 0x08 && payload_len > 125 {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WebSocket control frame exceeds 125 bytes",
                    ));
                }
                if payload_len > MAX_WS_FRAME_LEN {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("WebSocket frame exceeds {MAX_WS_FRAME_LEN} bytes"),
                    ));
                }
                let mask_len = if masked { 4 } else { 0 };
                let total_len = hdr_len + mask_len + payload_len;
                if avail < total_len {
                    break;
                }

                let start = this.raw_pos;
                let mask_key = if masked {
                    let m = &this.raw_in[start + hdr_len..start + hdr_len + 4];
                    Some([m[0], m[1], m[2], m[3]])
                } else {
                    None
                };
                let pstart = start + hdr_len + mask_len;
                let pend = pstart + payload_len;
                match opcode {
                    0x00..=0x02 => {
                        if payload_len > 0 {
                            if let Some(mk) = mask_key {
                                for (i, b) in this.raw_in[pstart..pend].iter_mut().enumerate() {
                                    *b ^= mk[i & 3];
                                }
                            }
                            let n = payload_len.min(buf.remaining());
                            buf.put_slice(&this.raw_in[pstart..pstart + n]);
                            if n < payload_len {
                                this.plain_in.clear();
                                this.plain_in
                                    .extend_from_slice(&this.raw_in[pstart + n..pend]);
                                this.plain_pos = 0;
                            }
                        }
                        this.consume_raw_in(total_len);
                        frames += 1;
                    }
                    0x08 => {
                        this.consume_raw_in(total_len);
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    0x09 => {
                        let mut ping_buf = [0u8; 125];
                        ping_buf[..payload_len].copy_from_slice(&this.raw_in[pstart..pend]);
                        if let Some(mk) = mask_key {
                            for (i, b) in ping_buf[..payload_len].iter_mut().enumerate() {
                                *b ^= mk[i & 3];
                            }
                        }
                        this.consume_raw_in(total_len);
                        // Ping -> queue masked Pong unless shutdown already started
                        if !this.shutdown_started
                            && this.tx_buf.len() < 64 * 1024
                            && this
                                .encode_client_frame(0x0A, &ping_buf[..payload_len])
                                .is_ok()
                        {
                            this.pong_pending = true;
                            this.maybe_flush_pong_from_reader(cx);
                        }
                        frames += 1;
                    }
                    0x0A => {
                        this.consume_raw_in(total_len);
                        frames += 1;
                    }
                    other => {
                        fail_or_defer!(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported WebSocket opcode {other:#x}"),
                        ));
                    }
                }
            }

            if buf.filled().len() > start_filled {
                return Poll::Ready(Ok(()));
            }

            if this.raw_pos > 16_384 || (this.raw_pos > 0 && this.raw_pos == this.raw_in.len()) {
                this.compact_raw_in();
            }
            if this.raw_in.capacity() - this.raw_in.len() < 16_384 {
                this.compact_raw_in();
                this.raw_in.reserve(16_384);
            }
            let old_len = this.raw_in.len();
            let spare = this.raw_in.spare_capacity_mut();
            let read_cap = spare.len().min(32_768);
            let expected_ptr = spare.as_ptr() as *const u8;
            let mut rbuf = ReadBuf::uninit(&mut spare[..read_cap]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    let n = filled.len();
                    if n == 0 {
                        this.read_eof = true;
                        if this.raw_pos < this.raw_in.len() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated WebSocket frame at EOF",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if filled.as_ptr() == expected_ptr && n <= read_cap {
                        // SAFETY: `poll_read` initialized `n` bytes at `spare[..n]` via `ReadBuf::uninit`.
                        unsafe {
                            this.raw_in.set_len(old_len + n);
                        }
                    } else {
                        let copy = filled.to_vec();
                        this.raw_in.extend_from_slice(&copy);
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match this.try_drain_tx(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.writer_parked = false;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {
                this.writer_parked = false;
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_WS_WRITE_CHUNK);
        this.encode_client_frame(0x02, &buf[..take])?;
        if let Poll::Ready(Err(e)) = this.try_drain_tx(cx) {
            return Poll::Ready(Err(e));
        }
        // Returning Ready means no writer task is parked on `inner`, even if eager drain got Pending.
        this.writer_parked = false;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.try_drain_tx(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.writer_parked = false;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {
                this.writer_parked = false;
            }
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                Poll::Pending
            }
            Poll::Ready(res) => {
                this.writer_parked = false;
                Poll::Ready(res)
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.shutdown_started = true;
        match this.try_drain_tx(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.writer_parked = false;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {
                this.writer_parked = false;
            }
        }
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => {
                this.writer_parked = true;
                Poll::Pending
            }
            Poll::Ready(res) => {
                this.writer_parked = false;
                Poll::Ready(res)
            }
        }
    }
}

// ---- HTTPUpgrade ----

pub async fn connect_httpupgrade(
    mut stream: ProxyStream,
    cfg: &HttpUpgradeConfig,
) -> Result<ProxyStream> {
    let has_ua = cfg
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"));
    let mut req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n",
        cfg.path, cfg.host
    );
    if !has_ua {
        req.push_str("User-Agent: Mozilla/5.0\r\n");
    }
    for (k, v) in &cfg.headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head, leftover) = read_http_upgrade_headers(&mut stream).await?;
    let status_line = head.split("\r\n").next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 101 {
        bail!("HTTPUpgrade rejected with HTTP {status_code} ({status_line})");
    }

    Ok(Box::new(PrefixedStream::new(stream, leftover)) as ProxyStream)
}

// ---- gRPC (Xray / sing-box Gun over HTTP/2) ----

pub(crate) fn format_uri_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') && trimmed.contains("]:") {
        return trimmed.to_string();
    }
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if clean.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{clean}]")
    } else {
        trimmed.to_string()
    }
}

#[cfg(target_pointer_width = "64")]
const GRPC_H2_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
#[cfg(target_pointer_width = "64")]
const GRPC_H2_CONN_WINDOW: u32 = 4 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const GRPC_H2_STREAM_WINDOW: u32 = 512 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const GRPC_H2_CONN_WINDOW: u32 = 1024 * 1024;
const GRPC_RETAIN_RAW_BUF_CAP: usize = 64 * 1024;
const MAX_GRPC_BATCH_FRAMES: usize = 64;
const MAX_GRPC_BATCH_H2_POLLS: usize = 16;

/// Decodes a 64-bit protobuf base-128 varint (at most 10 bytes, rejecting overflow past bit 63)
/// so 32-bit targets (MIPS) never silently truncate high bits or reject valid 64-bit unknown fields.
fn decode_proto_varint_u64(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for byte_idx in 0..10 {
        if *pos >= buf.len() {
            return None;
        }
        let b = buf[*pos];
        *pos += 1;
        if byte_idx == 9 && (b & 0xFE) != 0 {
            return None;
        }
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

/// Encodes raw bytes into a single gRPC Gun `Hunk` frame:
/// `[0x00 (uncompressed)][u32 BE proto_len][0x0A][varint(data.len())][data]`
fn encode_grpc_hunk_frame(data: &[u8], out: &mut Vec<u8>) {
    let mut varint_buf = [0u8; 10];
    let mut varint_len = 0usize;
    let mut v = data.len();
    while v >= 0x80 {
        varint_buf[varint_len] = ((v & 0x7F) as u8) | 0x80;
        varint_len += 1;
        v >>= 7;
    }
    varint_buf[varint_len] = v as u8;
    varint_len += 1;
    let proto_len = 1 + varint_len + data.len();
    out.reserve(5 + proto_len);
    out.push(0x00);
    out.extend_from_slice(&(proto_len as u32).to_be_bytes());
    out.push(0x0A);
    out.extend_from_slice(&varint_buf[..varint_len]);
    out.extend_from_slice(data);
}

/// Zero-copy fast path for standard single-field protobuf `Hunk { bytes data = 1; }`
/// (`0x0A <varint len> <exact payload bytes>`). Returns `None` if unknown/multiple fields
/// or malformed framing are present so `decode_grpc_hunk_body` handles full validation.
fn try_slice_single_grpc_hunk(body: &[u8]) -> Option<&[u8]> {
    if body.is_empty() {
        return Some(&[]);
    }
    if body[0] != 0x0A {
        return None;
    }
    let mut pos = 1usize;
    let raw_len = decode_proto_varint_u64(body, &mut pos)?;
    let len = usize::try_from(raw_len).ok()?;
    let end = pos.checked_add(len)?;
    if end == body.len() {
        Some(&body[pos..end])
    } else {
        None
    }
}

/// Decodes protobuf `Hunk { bytes data = 1; }` body, ignoring any unknown fields cleanly.
fn decode_grpc_hunk_body(body: &[u8]) -> io::Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < body.len() {
        let tag = decode_proto_varint_u64(body, &mut pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad protobuf tag"))?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                let _ = decode_proto_varint_u64(body, &mut pos).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "bad protobuf varint")
                })?;
            }
            1 => {
                if pos + 8 > body.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf fixed64",
                    ));
                }
                pos += 8;
            }
            2 => {
                let raw_len = decode_proto_varint_u64(body, &mut pos).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "bad protobuf bytes len")
                })?;
                let len = usize::try_from(raw_len).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "protobuf bytes len overflow")
                })?;
                if pos.checked_add(len).is_none_or(|end| end > body.len()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf bytes field",
                    ));
                }
                if field_num == 1 {
                    out.extend_from_slice(&body[pos..pos + len]);
                }
                pos += len;
            }
            5 => {
                if pos + 4 > body.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf fixed32",
                    ));
                }
                pos += 4;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported protobuf wire type {wire_type}"),
                ));
            }
        }
    }
    Ok(out)
}

pub async fn connect_grpc(transport: ProxyStream, cfg: &GrpcConfig) -> Result<ProxyStream> {
    let (h2_send, conn) = h2::client::Builder::new()
        .initial_window_size(GRPC_H2_STREAM_WINDOW)
        .initial_connection_window_size(GRPC_H2_CONN_WINDOW)
        .enable_push(false)
        .handshake(transport)
        .await
        .context("gRPC HTTP/2 handshake failed")?;

    tokio::spawn(async move {
        if let Err(e) = conn.await {
            log::debug!("gRPC H2 connection ended: {e}");
        }
    });

    let mut ready = h2_send.ready().await.context("gRPC H2 not ready")?;
    let uri_host = format_uri_host(&cfg.authority);
    let uri = format!("https://{uri_host}/{}/Tun", cfg.service_name);
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())?;

    let (resp_fut, send_stream) = ready
        .send_request(req, false)
        .context("gRPC send_request failed")?;

    Ok(Box::new(GrpcStream {
        send: send_stream,
        tx_buf: Vec::new(),
        tx_pos: 0,
        shutdown_sent: false,
        resp_fut: Some(Box::pin(resp_fut)),
        recv: None,
        raw_in: Vec::new(),
        raw_pos: 0,
        plain_in: Vec::new(),
        plain_pos: 0,
        read_eof: false,
        pending_err: None,
    }) as ProxyStream)
}

struct GrpcStream {
    send: SendStream<Bytes>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    shutdown_sent: bool,
    resp_fut: Option<Pin<Box<h2::client::ResponseFuture>>>,
    recv: Option<RecvStream>,
    raw_in: Vec<u8>,
    raw_pos: usize,
    plain_in: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
    pending_err: Option<io::Error>,
}

impl GrpcStream {
    fn drain_tx(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            let rem = self.tx_buf.len() - self.tx_pos;
            self.send.reserve_capacity(rem);
            match self.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC H2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Ready(Some(Ok(0))) => continue,
                Poll::Ready(Some(Ok(cap))) => {
                    let take = cap.min(rem);
                    let chunk =
                        Bytes::copy_from_slice(&self.tx_buf[self.tx_pos..self.tx_pos + take]);
                    self.send
                        .send_data(chunk, false)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
                    self.tx_pos += take;
                }
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn compact_raw_in(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos >= self.raw_in.len() {
                self.raw_in.clear();
            } else {
                self.raw_in.drain(..self.raw_pos);
            }
            self.raw_pos = 0;
        }
        if self.raw_in.capacity() > GRPC_RETAIN_RAW_BUF_CAP && self.raw_in.len() <= 32 * 1024 {
            self.raw_in.shrink_to(32 * 1024);
        }
    }

    fn consume_raw_in(&mut self, n: usize) {
        self.raw_pos += n;
        if self.raw_pos >= self.raw_in.len() {
            self.raw_in.clear();
            self.raw_pos = 0;
            if self.raw_in.capacity() > GRPC_RETAIN_RAW_BUF_CAP {
                self.raw_in.shrink_to(32 * 1024);
            }
        }
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start_filled = buf.filled().len();

        if this.plain_pos < this.plain_in.len() {
            let avail = &this.plain_in[this.plain_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.plain_pos += n;
            if this.plain_pos == this.plain_in.len() {
                this.plain_in.clear();
                this.plain_pos = 0;
                if this.plain_in.capacity() > GRPC_RETAIN_RAW_BUF_CAP {
                    this.plain_in.shrink_to(0);
                }
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }

        if this.pending_err.is_some() {
            if buf.filled().len() > start_filled {
                return Poll::Ready(Ok(()));
            }
            return Poll::Ready(Err(this.pending_err.take().unwrap()));
        }

        if this.read_eof {
            return Poll::Ready(Ok(()));
        }

        if let Some(rf) = this.resp_fut.as_mut() {
            match rf.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.resp_fut = None;
                    this.read_eof = true;
                    return Poll::Ready(Err(io::Error::other(format!("gRPC response error: {e}"))));
                }
                Poll::Ready(Ok(resp)) => {
                    this.resp_fut = None;
                    if !resp.status().is_success() {
                        this.read_eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("gRPC rejected with HTTP {}", resp.status()),
                        )));
                    }
                    this.recv = Some(resp.into_body());
                }
            }
        }

        macro_rules! fail_or_defer {
            ($err:expr) => {{
                let err: io::Error = $err;
                this.read_eof = true;
                if buf.filled().len() > start_filled {
                    this.pending_err = Some(err);
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(err));
            }};
        }

        let mut frames = 0usize;
        let mut h2_polls = 0usize;
        loop {
            while buf.remaining() > 0 {
                if frames >= MAX_GRPC_BATCH_FRAMES {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let avail = this.raw_in.len() - this.raw_pos;
                if avail < 5 {
                    break;
                }
                let s = &this.raw_in[this.raw_pos..];
                let comp = s[0];
                if comp != 0 {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("compressed gRPC frames not supported (flag={comp})"),
                    ));
                }
                let msg_len = u32::from_be_bytes([s[1], s[2], s[3], s[4]]) as usize;
                if msg_len > MAX_GRPC_FRAME_LEN {
                    fail_or_defer!(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("gRPC frame length {msg_len} exceeds limit"),
                    ));
                }
                if avail < 5 + msg_len {
                    break;
                }

                let body_start = this.raw_pos + 5;
                let body_end = body_start + msg_len;
                let body = &this.raw_in[body_start..body_end];
                if let Some(slice) = try_slice_single_grpc_hunk(body) {
                    if !slice.is_empty() {
                        let n = slice.len().min(buf.remaining());
                        buf.put_slice(&slice[..n]);
                        if n < slice.len() {
                            this.plain_in.clear();
                            this.plain_in.extend_from_slice(&slice[n..]);
                            this.plain_pos = 0;
                        }
                    }
                } else {
                    let decoded = match decode_grpc_hunk_body(body) {
                        Ok(d) => d,
                        Err(e) => fail_or_defer!(e),
                    };
                    if !decoded.is_empty() {
                        let n = decoded.len().min(buf.remaining());
                        buf.put_slice(&decoded[..n]);
                        if n < decoded.len() {
                            this.plain_in = decoded;
                            this.plain_pos = n;
                        }
                    }
                }
                this.consume_raw_in(5 + msg_len);
                frames += 1;
            }

            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if h2_polls >= MAX_GRPC_BATCH_H2_POLLS {
                if buf.filled().len() > start_filled {
                    return Poll::Ready(Ok(()));
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }

            if this.raw_pos > 16_384 {
                this.compact_raw_in();
            }

            let Some(recv) = this.recv.as_mut() else {
                this.read_eof = true;
                return Poll::Ready(Ok(()));
            };
            match recv.poll_data(cx) {
                Poll::Pending => {
                    if buf.filled().len() > start_filled {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
                Poll::Ready(None) => {
                    this.read_eof = true;
                    if this.raw_pos < this.raw_in.len() {
                        fail_or_defer!(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated gRPC frame at EOF",
                        ));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    fail_or_defer!(io::Error::new(io::ErrorKind::BrokenPipe, e));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        let _ = recv.flow_control().release_capacity(chunk.len());
                        this.raw_in.extend_from_slice(&chunk);
                    }
                    h2_polls += 1;
                }
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match this.drain_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_GRPC_WRITE_CHUNK);
        encode_grpc_hunk_frame(&buf[..take], &mut this.tx_buf);
        if let Poll::Ready(Err(e)) = this.drain_tx(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.as_mut().get_mut().drain_tx(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.drain_tx(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            let _ = this.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_masked_ws_frame<R: AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
        let mut h = [0u8; 2];
        r.read_exact(&mut h).await.unwrap();
        let opcode = h[0] & 0x0F;
        assert_eq!(h[1] & 0x80, 0x80, "client WS frame must be masked");
        let len7 = (h[1] & 0x7F) as usize;
        let len = if len7 < 126 {
            len7
        } else if len7 == 126 {
            let mut b = [0u8; 2];
            r.read_exact(&mut b).await.unwrap();
            u16::from_be_bytes(b) as usize
        } else {
            let mut b = [0u8; 8];
            r.read_exact(&mut b).await.unwrap();
            u64::from_be_bytes(b) as usize
        };
        let mut mask = [0u8; 4];
        r.read_exact(&mut mask).await.unwrap();
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.unwrap();
        for (i, b) in body.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        (opcode, body)
    }

    #[tokio::test]
    async fn websocket_handshake_early_data_ping_pong_extended_len_and_close() {
        let (mut srv, cli) = tokio::io::duplex(65_536);
        let cfg = WsConfig {
            host: "cdn.example.com".to_string(),
            path: "/ws".to_string(),
            headers: vec![("X-Custom".to_string(), "ok".to_string())],
            max_early_data: 2048,
            early_data_header_name: "Sec-WebSocket-Protocol".to_string(),
        };

        let server_task = tokio::spawn(async move {
            let (head, leftover) = read_http_upgrade_headers(&mut srv).await.unwrap();
            assert!(leftover.is_empty());
            let mut key = String::new();
            let mut ed_hdr = String::new();
            for line in head.split("\r\n") {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("sec-websocket-key") {
                        key = v.trim().to_string();
                    } else if k.eq_ignore_ascii_case("sec-websocket-protocol") {
                        ed_hdr = v.trim().to_string();
                    }
                }
            }
            let decoded_ed = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&ed_hdr)
                .unwrap();
            assert_eq!(decoded_ed, b"EARLY");

            let mut sha1 = Sha1::new();
            sha1.update(key.as_bytes());
            sha1.update(WS_GUID.as_bytes());
            let accept = base64::engine::general_purpose::STANDARD.encode(sha1.finalize());
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            srv.write_all(resp.as_bytes()).await.unwrap();
            // Send Ping (0x09) + 300-byte extended-16-bit binary frame (len7=126) + Close (0x08)
            let mut frames = Vec::new();
            frames.extend_from_slice(&[0x89, 4, b'p', b'i', b'n', b'g']);
            frames.push(0x82);
            frames.push(126);
            frames.extend_from_slice(&300u16.to_be_bytes());
            frames.extend_from_slice(&vec![0x5Au8; 300]);
            frames.extend_from_slice(&[0x88, 0]);
            srv.write_all(&frames).await.unwrap();
            srv.flush().await.unwrap();

            // Expect masked Pong reply and client's 300-byte write
            let (op1, b1) = read_masked_ws_frame(&mut srv).await;
            let (op2, b2) = read_masked_ws_frame(&mut srv).await;
            let got_pong = (op1 == 0x0A && b1 == b"ping") || (op2 == 0x0A && b2 == b"ping");
            let got_data = (op1 == 0x02 && b1 == vec![0x33u8; 300])
                || (op2 == 0x02 && b2 == vec![0x33u8; 300]);
            assert!(got_pong, "expected masked Pong frame");
            assert!(got_data, "expected extended-len binary frame");
        });

        let (ws, consumed) = connect_ws(Box::new(cli), &cfg, Some(b"EARLY"))
            .await
            .unwrap();
        assert_eq!(consumed, 5);
        let (mut rd, mut wr) = tokio::io::split(ws);
        let read_fut = tokio::spawn(async move {
            let mut all = Vec::new();
            rd.read_to_end(&mut all).await.unwrap();
            all
        });
        wr.write_all(&vec![0x33u8; 300]).await.unwrap();
        wr.flush().await.unwrap();
        let got = read_fut.await.unwrap();
        assert_eq!(got, vec![0x5Au8; 300]);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn httpupgrade_handshake_and_leftover_passthrough() {
        let (mut srv, cli) = tokio::io::duplex(4096);
        let cfg = HttpUpgradeConfig {
            host: "up.example.com".to_string(),
            path: "/tunnel".to_string(),
            headers: vec![("User-Agent".to_string(), "CustomUA".to_string())],
        };
        let t = tokio::spawn(async move {
            let (head, _) = read_http_upgrade_headers(&mut srv).await.unwrap();
            assert!(head.contains("GET /tunnel HTTP/1.1"));
            assert!(head.contains("Upgrade: websocket"));
            assert_eq!(head.matches("User-Agent:").count(), 1);
            srv.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nFIRST")
                .await
                .unwrap();
            let mut echo = [0u8; 4];
            srv.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"DATA");
        });

        let mut s = connect_httpupgrade(Box::new(cli), &cfg).await.unwrap();
        let mut got = [0u8; 5];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"FIRST");
        s.write_all(b"DATA").await.unwrap();
        s.flush().await.unwrap();
        t.await.unwrap();
    }

    #[tokio::test]
    async fn grpc_stream_end_to_end_over_h2() {
        let (srv_io, cli_io) = tokio::io::duplex(65_536);
        let cfg = GrpcConfig {
            authority: "grpc.example.com".to_string(),
            service_name: "myservice".to_string(),
        };

        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(srv_io).await.unwrap();
            let mut handlers = Vec::new();
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                handlers.push(tokio::spawn(async move {
                    assert_eq!(req.uri().path(), "/myservice/Tun");
                    assert_eq!(
                        req.headers().get("content-type").unwrap(),
                        "application/grpc"
                    );
                    let mut body = req.into_body();
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();

                    let mut rx_raw = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let d = chunk.unwrap();
                        let _ = body.flow_control().release_capacity(d.len());
                        rx_raw.extend_from_slice(&d);
                        if rx_raw.len() >= 5 {
                            let mlen =
                                u32::from_be_bytes([rx_raw[1], rx_raw[2], rx_raw[3], rx_raw[4]])
                                    as usize;
                            if rx_raw.len() >= 5 + mlen {
                                let dec = decode_grpc_hunk_body(&rx_raw[5..5 + mlen]).unwrap();
                                assert_eq!(dec, b"GRPC-REQ");
                                let mut out_frame = Vec::new();
                                encode_grpc_hunk_frame(b"GRPC-RESP", &mut out_frame);
                                send.send_data(Bytes::from(out_frame), true).unwrap();
                                break;
                            }
                        }
                    }
                }));
            }
            for h in handlers {
                h.await.unwrap();
            }
        });

        let mut s = connect_grpc(Box::new(cli_io), &cfg).await.unwrap();
        s.write_all(b"GRPC-REQ").await.unwrap();
        s.flush().await.unwrap();
        s.shutdown().await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"GRPC-RESP");
        drop(s);
        srv_task.await.unwrap();
    }

    #[test]
    fn grpc_hunk_and_64bit_varint_and_alpn_selection() {
        let mut wire = Vec::new();
        let payload = vec![0xABu8; 300];
        encode_grpc_hunk_frame(&payload, &mut wire);
        assert_eq!(wire[0], 0x00);
        let msg_len = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize;
        assert_eq!(msg_len + 5, wire.len());
        let decoded = decode_grpc_hunk_body(&wire[5..]).unwrap();
        assert_eq!(decoded, payload);

        // 64-bit unknown varint field (field 2, wire type 0) before field 1 must skip cleanly
        let mut with_u64 = vec![
            0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01,
        ];
        with_u64.extend_from_slice(&[0x0A, 0x02, b'O', b'K']);
        assert_eq!(decode_grpc_hunk_body(&with_u64).unwrap(), b"OK");

        // Overflowing 10th varint byte (> 1) must be rejected
        let mut p = 0;
        assert!(decode_proto_varint_u64(&[0x80; 10], &mut p).is_none());

        // Trailing slash in gRPC service_name trimmed cleanly, and ALPN auto-selected
        let tr = TransportConfig {
            transport_type: "grpc".to_string(),
            service_name: Some("/svc/".to_string()),
            ..Default::default()
        };
        let st = StreamTransport::from_config(Some(&tr), None, "example.com").unwrap();
        assert_eq!(st.preferred_alpn(), Some("h2"));
        if let StreamTransport::Grpc(gc) = st {
            assert_eq!(gc.service_name, "svc");
        } else {
            panic!("expected grpc transport");
        }

        // format_uri_host preserves bracketed IPv6 host:port authorities
        assert_eq!(format_uri_host("[2001:db8::1]:8443"), "[2001:db8::1]:8443");
        assert_eq!(format_uri_host("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(format_uri_host("[2001:db8::1]"), "[2001:db8::1]");
        assert_eq!(
            format_uri_host("grpc.example.com:443"),
            "grpc.example.com:443"
        );

        // WS and HTTPUpgrade bracket bare IPv6 literals for RFC 9110 Host header compliance
        let ws_v6 = StreamTransport::from_config(
            Some(&TransportConfig {
                transport_type: "ws".to_string(),
                ..Default::default()
            }),
            None,
            "2001:db8::1",
        )
        .unwrap();
        assert!(matches!(ws_v6, StreamTransport::Ws(c) if c.host == "[2001:db8::1]"));

        let hu_v6 = StreamTransport::from_config(
            Some(&TransportConfig {
                transport_type: "httpupgrade".to_string(),
                ..Default::default()
            }),
            None,
            "2001:db8::1",
        )
        .unwrap();
        assert!(matches!(hu_v6, StreamTransport::HttpUpgrade(c) if c.host == "[2001:db8::1]"));
    }

    #[tokio::test]
    async fn ws_stream_backpressured_ping_does_not_busy_spin_and_flushes_on_resume() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::Waker;

        struct GateStream {
            rd: tokio::io::DuplexStream,
            wr_buf: Arc<Mutex<Vec<u8>>>,
            writable: Arc<AtomicBool>,
            wr_waker: Arc<Mutex<Option<Waker>>>,
            read_polls: Arc<AtomicUsize>,
            write_polls: Arc<AtomicUsize>,
        }

        impl AsyncRead for GateStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.read_polls.fetch_add(1, Ordering::Relaxed);
                Pin::new(&mut self.rd).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for GateStream {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.write_polls.fetch_add(1, Ordering::Relaxed);
                if !self.writable.load(Ordering::Acquire) {
                    *self.wr_waker.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                self.wr_buf.lock().unwrap().extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (mut srv_tx, cli_rx) = tokio::io::duplex(4096);
        let wr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writable = Arc::new(AtomicBool::new(false));
        let wr_waker = Arc::new(Mutex::new(None::<Waker>));
        let read_polls = Arc::new(AtomicUsize::new(0));
        let write_polls = Arc::new(AtomicUsize::new(0));

        let ws = WsStream::new(
            GateStream {
                rd: cli_rx,
                wr_buf: Arc::clone(&wr_buf),
                writable: Arc::clone(&writable),
                wr_waker: Arc::clone(&wr_waker),
                read_polls: Arc::clone(&read_polls),
                write_polls: Arc::clone(&write_polls),
            },
            Vec::new(),
        );
        let (mut rd, mut wr) = tokio::io::split(ws);

        // Single-task try_join mirroring relay.rs: writer parks on flush while reader receives Ping
        let writable_bg = Arc::clone(&writable);
        let wr_waker_bg = Arc::clone(&wr_waker);
        let read_polls_bg = Arc::clone(&read_polls);
        let write_polls_bg = Arc::clone(&write_polls);
        let driver = tokio::spawn(async move {
            // Send Ping while writer is backpressured
            srv_tx.write_all(&[0x89, 2, b'h', b'i']).await.unwrap();
            srv_tx.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            // Must NOT have busy-spun while blocked
            let rp = read_polls_bg.load(Ordering::Relaxed);
            let wp = write_polls_bg.load(Ordering::Relaxed);
            assert!(
                rp < 32 && wp < 32,
                "busy-spin detected under write backpressure: read_polls={rp}, write_polls={wp}"
            );
            // Release backpressure & wake writer, then send Close frame
            writable_bg.store(true, Ordering::Release);
            if let Some(w) = wr_waker_bg.lock().unwrap().take() {
                w.wake();
            }
            srv_tx.write_all(&[0x88, 0]).await.unwrap();
            srv_tx.flush().await.unwrap();
        });

        let write_fut = async move {
            wr.write_all(b"DATA").await?;
            wr.flush().await
        };
        let read_fut = async move {
            let mut out = Vec::new();
            rd.read_to_end(&mut out).await?;
            Ok::<(), io::Error>(())
        };
        tokio::try_join!(write_fut, read_fut).unwrap();
        driver.await.unwrap();

        // Parse both emitted masked client frames: binary "DATA" and Pong "hi"
        let captured = wr_buf.lock().unwrap().clone();
        let (mut cur, mut cli_cur) = tokio::io::duplex(4096);
        cli_cur.write_all(&captured).await.unwrap();
        let (op1, p1) = read_masked_ws_frame(&mut cur).await;
        let (op2, p2) = read_masked_ws_frame(&mut cur).await;
        assert_eq!((op1, p1.as_slice()), (0x02, b"DATA".as_slice()));
        assert_eq!((op2, p2.as_slice()), (0x0A, b"hi".as_slice()));
    }

    #[test]
    fn strips_ed_query_from_ws_path() {
        let (p, ed) = strip_ed_query_param("/vless?ed=2048");
        assert_eq!(p, "/vless");
        assert_eq!(ed, Some(2048));
        let (p2, ed2) = strip_ed_query_param("/vless?ed=1024&foo=bar");
        assert_eq!(p2, "/vless?foo=bar");
        assert_eq!(ed2, Some(1024));
    }

    #[test]
    fn load_tls_ca_pems_handles_singbox_line_split_certificate_array() {
        let tls = TlsConfig {
            enabled: true,
            certificate: awgm_proto::config::StringOrVec(vec![
                "-----BEGIN CERTIFICATE-----".to_string(),
                "AQIDBA==".to_string(),
                "-----END CERTIFICATE-----".to_string(),
            ]),
            ..Default::default()
        };
        let pems = load_tls_ca_pems(&tls).unwrap();
        assert_eq!(pems.len(), 1);
        let certs = awgm_crypto::tls::parse_pem_certificates(&pems[0]).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), &[1, 2, 3, 4]);
    }

    #[test]
    fn xhttp_from_config_trims_and_rejects_invalid_host_or_path() {
        let ok_tr = TransportConfig {
            transport_type: "xhttp".to_string(),
            host: awgm_proto::config::StringOrVec(vec![" example.com ".to_string()]),
            path: Some(" /abc ".to_string()),
            ..Default::default()
        };
        match StreamTransport::from_config(Some(&ok_tr), None, "fallback.com").unwrap() {
            StreamTransport::Xhttp(cfg) => {
                assert_eq!(cfg.host, "example.com");
                assert_eq!(cfg.path, "/abc");
            }
            other => panic!("expected Xhttp, got {other:?}"),
        }

        let bad_path = TransportConfig {
            transport_type: "xhttp".to_string(),
            path: Some("/bad path".to_string()),
            ..Default::default()
        };
        assert!(StreamTransport::from_config(Some(&bad_path), None, "example.com").is_err());

        let bad_host = TransportConfig {
            transport_type: "xhttp".to_string(),
            host: awgm_proto::config::StringOrVec(vec!["bad\r\nhost".to_string()]),
            ..Default::default()
        };
        assert!(StreamTransport::from_config(Some(&bad_host), None, "example.com").is_err());

        for invalid in [
            "bad host",
            "example.com/inject",
            "example.com?q=1",
            "example.com\r\n",
            "user@example.com",
            "[example.com]",
            "[127.0.0.1]",
            "[[::1]]",
        ] {
            let tr = TransportConfig {
                transport_type: "xhttp".to_string(),
                host: awgm_proto::config::StringOrVec(vec![invalid.to_string()]),
                ..Default::default()
            };
            assert!(
                StreamTransport::from_config(Some(&tr), None, "fallback.com").is_err(),
                "expected invalid XHTTP host '{invalid}' to be rejected"
            );
        }

        // Trailing CR/LF and illegal RFC 3986 URI chars on path must also be rejected
        for invalid_path in ["/abc\r\n", "/bad{path}", "/bad\\path", "/bad<path>"] {
            let tr = TransportConfig {
                transport_type: "xhttp".to_string(),
                path: Some(invalid_path.to_string()),
                ..Default::default()
            };
            assert!(
                StreamTransport::from_config(Some(&tr), None, "example.com").is_err(),
                "expected invalid XHTTP path '{invalid_path}' to be rejected"
            );
        }

        // Valid query and fragment paths remain accepted
        for valid_path in ["/abc?foo=bar#frag", "#onlyfrag"] {
            let tr = TransportConfig {
                transport_type: "xhttp".to_string(),
                path: Some(valid_path.to_string()),
                ..Default::default()
            };
            assert!(
                StreamTransport::from_config(Some(&tr), None, "example.com").is_ok(),
                "expected valid XHTTP path '{valid_path}' to be accepted"
            );
        }

        // Whitespace-only TLS server_name falls through to default_host, and bracketed IPv6:port works
        let ws_sni_tls = TlsConfig {
            enabled: true,
            server_name: Some("   ".to_string()),
            ..Default::default()
        };
        let ipv6_tr = TransportConfig {
            transport_type: "xhttp".to_string(),
            ..Default::default()
        };
        match StreamTransport::from_config(Some(&ipv6_tr), Some(&ws_sni_tls), "[2001:db8::1]:8443")
            .unwrap()
        {
            StreamTransport::Xhttp(cfg) => assert_eq!(cfg.host, "[2001:db8::1]:8443"),
            other => panic!("expected Xhttp, got {other:?}"),
        }
    }

    #[test]
    fn try_slice_single_grpc_hunk_matches_full_decoder_and_falls_back_cleanly() {
        assert_eq!(try_slice_single_grpc_hunk(&[]), Some(&[][..]));
        assert_eq!(try_slice_single_grpc_hunk(&[0x0A, 0x00]), Some(&[][..]));

        let mut wire = Vec::new();
        let payload = vec![0x5Au8; 300];
        encode_grpc_hunk_frame(&payload, &mut wire);
        assert_eq!(
            try_slice_single_grpc_hunk(&wire[5..]),
            Some(payload.as_slice())
        );

        // Extra trailing field -> falls back to `decode_grpc_hunk_body`
        let mut multi = wire[5..].to_vec();
        multi.extend_from_slice(&[0x0A, 0x02, b'O', b'K']);
        assert_eq!(try_slice_single_grpc_hunk(&multi), None);
        let mut expected = payload.clone();
        expected.extend_from_slice(b"OK");
        assert_eq!(decode_grpc_hunk_body(&multi).unwrap(), expected);

        // Unknown leading field -> falls back to `decode_grpc_hunk_body`
        let unknown_first = [0x10, 0x01, 0x0A, 0x02, b'H', b'I'];
        assert_eq!(try_slice_single_grpc_hunk(&unknown_first), None);
        assert_eq!(decode_grpc_hunk_body(&unknown_first).unwrap(), b"HI");

        // Truncated payload -> returns None so `decode_grpc_hunk_body` reports InvalidData
        let truncated = [0x0A, 0x05, b'a', b'b'];
        assert_eq!(try_slice_single_grpc_hunk(&truncated), None);
        assert!(decode_grpc_hunk_body(&truncated).is_err());
    }

    #[tokio::test]
    async fn grpc_stream_batches_hunks_and_defers_subsequent_framing_error() {
        let (srv_io, cli_io) = tokio::io::duplex(65_536);
        let cfg = GrpcConfig {
            authority: "grpc.example.com".to_string(),
            service_name: "svc".to_string(),
        };

        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(srv_io).await.unwrap();
            while let Some(Ok((_req, mut respond))) = conn.accept().await {
                let resp = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();

                let mut batch = Vec::new();
                encode_grpc_hunk_frame(b"ONE-", &mut batch);
                encode_grpc_hunk_frame(b"TWO", &mut batch);
                // Append an invalid compressed gRPC frame immediately after valid frames
                batch.extend_from_slice(&[0x01, 0, 0, 0, 2, 0x0A, 0x00]);
                send.send_data(Bytes::from(batch), true).unwrap();
            }
        });

        let mut s = connect_grpc(Box::new(cli_io), &cfg).await.unwrap();
        let mut small = [0u8; 2];
        s.read_exact(&mut small).await.unwrap();
        assert_eq!(&small, b"ON");

        let mut big = [0u8; 32];
        let n = s.read(&mut big).await.unwrap();
        assert_eq!(&big[..n], b"E-TWO");

        let err = s.read(&mut big).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        drop(s);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn ws_stream_batches_frames_unmasks_in_place_and_defers_invalid_opcode() {
        let (mut srv_tx, cli_rx) = tokio::io::duplex(4096);
        let mut wire = Vec::new();
        // Frame 1: unmasked binary "HELLO-"
        wire.extend_from_slice(&[0x82, 6]);
        wire.extend_from_slice(b"HELLO-");
        // Frame 2: masked binary "WORLD" (mask key 0x11, 0x22, 0x33, 0x44)
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        wire.extend_from_slice(&[0x82, 0x80 | 5]);
        wire.extend_from_slice(&mask);
        for (i, &b) in b"WORLD".iter().enumerate() {
            wire.push(b ^ mask[i & 3]);
        }
        // Frame 3: unsupported opcode 0x07
        wire.extend_from_slice(&[0x87, 0]);

        srv_tx.write_all(&wire).await.unwrap();
        drop(srv_tx);

        let mut ws = WsStream::new(cli_rx, Vec::new());
        let mut small = [0u8; 3];
        ws.read_exact(&mut small).await.unwrap();
        assert_eq!(&small, b"HEL");

        let mut big = [0u8; 32];
        let n = ws.read(&mut big).await.unwrap();
        assert_eq!(&big[..n], b"LO-WORLD");

        let err = ws.read(&mut big).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Pipelined oversized `raw_in` shrinks once compacted below 32 KiB
        ws.raw_in = Vec::with_capacity(128 * 1024);
        ws.raw_in.resize(70 * 1024, 0xAA);
        ws.raw_pos = 70 * 1024 - 16;
        ws.compact_raw_in();
        assert_eq!(ws.raw_in.len(), 16);
        assert!(ws.raw_in.capacity() <= WS_RETAIN_RAW_BUF_CAP);

        // > MAX_WS_BATCH_FRAMES empty frames cooperatively yield without false EOF and deliver trailing data
        let (mut srv2, cli2) = tokio::io::duplex(4096);
        let mut empty_flood = Vec::new();
        for _ in 0..(MAX_WS_BATCH_FRAMES + 8) {
            empty_flood.extend_from_slice(&[0x82, 0]);
        }
        empty_flood.extend_from_slice(&[0x82, 2, b'O', b'K']);
        srv2.write_all(&empty_flood).await.unwrap();
        drop(srv2);
        let mut ws2 = WsStream::new(cli2, Vec::new());
        let mut out = [0u8; 8];
        let n = ws2.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"OK");
    }

    #[test]
    fn extract_valid_ech_retry_configs_validates_rfc9849_list_through_anyhow_context() {
        let mut body = Vec::new();
        body.push(0x07);
        body.extend_from_slice(&awgm_crypto::ech::HPKE_KEM_X25519_SHA256.to_be_bytes());
        body.extend_from_slice(&32u16.to_be_bytes());
        body.extend_from_slice(&[0x22u8; 32]);
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&awgm_crypto::ech::HPKE_KDF_SHA256.to_be_bytes());
        body.extend_from_slice(&awgm_crypto::ech::HPKE_AEAD_AES_128_GCM.to_be_bytes());
        body.push(64);
        let pub_name = b"cloudflare-ech.com";
        body.push(pub_name.len() as u8);
        body.extend_from_slice(pub_name);
        body.extend_from_slice(&0u16.to_be_bytes());

        let mut cfg = Vec::new();
        cfg.extend_from_slice(&awgm_crypto::ech::ECH_VERSION.to_be_bytes());
        cfg.extend_from_slice(&(body.len() as u16).to_be_bytes());
        cfg.extend_from_slice(&body);
        let mut valid_list = Vec::new();
        valid_list.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
        valid_list.extend_from_slice(&cfg);

        // Wrapped in anyhow::Context: valid ECHConfigList is extracted.
        let wrapped = anyhow::Error::new(awgm_crypto::utls::EchRejectedError {
            retry_configs: Some(valid_list.clone()),
        })
        .context("uTLS handshake failed");
        assert_eq!(extract_valid_ech_retry_configs(&wrapped), Some(valid_list));

        // Empty [0x00, 0x00] ECHConfigList must NOT trigger retry.
        let empty_list = anyhow::Error::new(awgm_crypto::utls::EchRejectedError {
            retry_configs: Some(vec![0x00, 0x00]),
        })
        .context("uTLS handshake failed");
        assert!(extract_valid_ech_retry_configs(&empty_list).is_none());

        // Unsupported ECH version must NOT trigger retry.
        let bad_ver = anyhow::Error::new(awgm_crypto::utls::EchRejectedError {
            retry_configs: Some(vec![0x00, 0x04, 0xfe, 0x0a, 0x00, 0x00]),
        })
        .context("uTLS handshake failed");
        assert!(extract_valid_ech_retry_configs(&bad_ver).is_none());

        // Unrelated timeout error must NOT trigger retry.
        let unrelated = anyhow::anyhow!("uTLS handshake timeout");
        assert!(extract_valid_ech_retry_configs(&unrelated).is_none());
    }
}
