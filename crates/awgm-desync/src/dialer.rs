use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use portable_atomic::{AtomicBool, AtomicU64, Ordering};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::Notify;

use crate::cache::{AdaptiveStrategyCache, FailureKind, TargetHint};
use crate::error::{DesyncError, Result};
use crate::learner::{BackgroundLearner, FlowVia};
use crate::parser::{QuicCryptoReassembler, decrypt_quic_initial, parse_quic_initial_header};
#[cfg(unix)]
use crate::parser::{
    is_replayable_client_hello, is_replayable_http_request, parse_http_request,
    parse_tls_client_hello_any,
};
use crate::profiles::ProfileProtocol;
use crate::quic::{QuicDesyncPlan, plan_quic_desync};
use crate::sock::{
    SynAckObs, SynAckObserver, normalize_socket_addr, probe_raw_tcp_capability, set_tcp_nodelay,
};
#[cfg(unix)]
use crate::tcp::plan_tcp_desync;

/// Maximum multi-packet QUIC Initial datagrams held while assembling a PQ ClientHello.
pub const MAX_HELD_QUIC_INITIALS: usize = 4;

/// Classification of how a proxied TCP connection closed (`hoaxisr/firc` `1e2567a` parity:
/// distinguishes a clean `FIN` from a DPI reset/cut/stall so clean closes do not poison cache).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// Clean half-close / EOF after valid server data exchange (NOT a DPI failure).
    CleanEof,
    /// Active TCP RST, broken pipe, or 0-byte EOF before any server response.
    Reset,
    /// Connect, strategy send, or first-response timeout.
    Timeout,
    /// Flow stalled mid-transfer (e.g., 16 KiB DPI throttle or send timeout).
    Stall,
    /// Other transport/socket I/O failure.
    IoError,
}

/// Maps a low-level `std::io::Error` into [`FailureKind`] for [`AdaptiveStrategyCache`].
pub fn classify_io_error(err: &io::Error) -> FailureKind {
    match err.kind() {
        io::ErrorKind::ConnectionReset
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionRefused => FailureKind::Reset,
        io::ErrorKind::TimedOut => FailureKind::Timeout,
        _ => FailureKind::IoError,
    }
}

/// Maps a [`DesyncError`] into [`FailureKind`].
pub fn classify_desync_error(err: &DesyncError) -> FailureKind {
    match err {
        DesyncError::Io(e) => classify_io_error(e),
        DesyncError::SocketOption { source, .. } => classify_io_error(source),
        DesyncError::Exhausted => FailureKind::Timeout,
        _ => FailureKind::IoError,
    }
}

/// Classifies a stream termination as clean `FIN` vs DPI cut (`1e2567a` parity).
pub fn classify_close(err: Option<&io::Error>, server_bytes_received: u64) -> CloseReason {
    match err {
        None => {
            if server_bytes_received > 0 {
                CloseReason::CleanEof
            } else {
                CloseReason::Reset
            }
        }
        Some(e) => match classify_io_error(e) {
            FailureKind::Reset => CloseReason::Reset,
            FailureKind::Timeout => CloseReason::Timeout,
            FailureKind::Stall => CloseReason::Stall,
            FailureKind::IoError => CloseReason::IoError,
        },
    }
}

/// Configuration for [`DesyncTcpDialer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesyncDialerConfig {
    /// TCP connect timeout per upstream attempt (`50ms..=60s`, default `5s`).
    pub connect_timeout: Duration,
    /// Per-strategy desync send timeout (`50ms..=30s`, default `2s`).
    /// Implements upstream `firc` `51e1bc2`: give up a stalled strategy play after one send timeout.
    pub send_timeout: Duration,
    /// Maximum time to wait for the first valid server byte after sending the handshake (`50ms..=30s`).
    pub first_response_timeout: Duration,
    /// Maximum time to wait for the client's initial handshake flight when accepting a client stream.
    pub client_hello_timeout: Duration,
    /// Maximum buffered initial payload bytes eligible for multi-attempt `redial` (`256..=65536`).
    pub max_replay_buf: usize,
    /// Maximum desync strategies attempted sequentially on one live replayable TCP flow (`1..=16`).
    pub max_redials: usize,
    /// Optional Linux `SO_MARK` applied to direct upstream sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mark: Option<u32>,
    /// Optional Linux `SO_BINDTODEVICE` applied to direct upstream sockets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_dev: Option<String>,
    /// When `true` and the client sent a TLS ClientHello, reject plaintext non-TLS replies
    /// (e.g., ISP `HTTP/1.1 302` DPI block pages) and trigger redial/fallback.
    pub verify_tls_reply: bool,
}

impl Default for DesyncDialerConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            send_timeout: Duration::from_secs(2),
            first_response_timeout: Duration::from_secs(3),
            client_hello_timeout: Duration::from_secs(5),
            max_replay_buf: 8_192,
            max_redials: 4,
            mark: None,
            bind_dev: None,
            verify_tls_reply: true,
        }
    }
}

impl DesyncDialerConfig {
    pub fn validate(&self) -> Result<()> {
        if self.connect_timeout < Duration::from_millis(50)
            || self.connect_timeout > Duration::from_secs(60)
        {
            return Err(DesyncError::InvalidProfile(
                "connect_timeout must be in 50ms..=60s".into(),
            ));
        }
        if self.send_timeout < Duration::from_millis(50)
            || self.send_timeout > Duration::from_secs(30)
        {
            return Err(DesyncError::InvalidProfile(
                "send_timeout must be in 50ms..=30s".into(),
            ));
        }
        if self.first_response_timeout < Duration::from_millis(50)
            || self.first_response_timeout > Duration::from_secs(30)
        {
            return Err(DesyncError::InvalidProfile(
                "first_response_timeout must be in 50ms..=30s".into(),
            ));
        }
        if self.client_hello_timeout < Duration::from_millis(50)
            || self.client_hello_timeout > Duration::from_secs(60)
        {
            return Err(DesyncError::InvalidProfile(
                "client_hello_timeout must be in 50ms..=60s".into(),
            ));
        }
        if self.max_replay_buf < 256 || self.max_replay_buf > 65_536 {
            return Err(DesyncError::InvalidProfile(
                "max_replay_buf must be in 256..=65536".into(),
            ));
        }
        if self.max_redials == 0 || self.max_redials > 16 {
            return Err(DesyncError::InvalidProfile(
                "max_redials must be in 1..=16".into(),
            ));
        }
        Ok(())
    }
}

/// Connected fallback stream returned by [`FallbackTcpConnector`].
pub struct FallbackStream {
    pub stream: TcpStream,
    /// Optional server bytes already read by the fallback connector.
    pub initial_server_bytes: Vec<u8>,
}

/// Boxed future returned by [`DirectTcpConnector::connect`].
pub type DirectConnectFuture<'a> = Pin<Box<dyn Future<Output = Result<TcpStream>> + Send + 'a>>;

/// Boxed future returned by [`DirectTcpConnector::connect_with_obs`].
pub type DirectConnectObsFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(TcpStream, Option<SynAckObs>)>> + Send + 'a>>;

/// Boxed future returned by [`FallbackTcpConnector::connect_fallback`].
pub type FallbackConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<FallbackStream>> + Send + 'a>>;

/// Pluggable direct upstream TCP connector (production Linux socket2/Tokio or test mock).
pub trait DirectTcpConnector: Send + Sync {
    fn connect<'a>(&'a self, dst: SocketAddr, timeout: Duration) -> DirectConnectFuture<'a>;

    /// Connects and optionally captures IPv4 SYN-ACK metadata (`autottl` / `peer_ts_val`).
    fn connect_with_obs<'a>(
        &'a self,
        dst: SocketAddr,
        timeout: Duration,
        want_obs: bool,
    ) -> DirectConnectObsFuture<'a> {
        let _ = want_obs;
        Box::pin(async move {
            let stream = self.connect(dst, timeout).await?;
            Ok((stream, None))
        })
    }

    /// Returns `true` when raw TCP packet injection (`TCP_REPAIR` + `SOCK_RAW`) is supported
    /// on streams returned by this connector.
    fn supports_raw(&self) -> bool {
        false
    }
}

/// Pluggable `desyncFallback` connector (e.g., VLESS/Hysteria2/WireGuard tunnel or `iface:<name>`).
pub trait FallbackTcpConnector: Send + Sync {
    fn connect_fallback<'a>(
        &'a self,
        dst: SocketAddr,
        target: &'a TargetHint,
        initial_payload: &'a [u8],
        timeout: Duration,
    ) -> FallbackConnectFuture<'a>;
}

/// Production direct TCP connector applying `SO_MARK`, `SO_BINDTODEVICE`, and `TCP_NODELAY`.
#[derive(Debug, Clone, Default)]
pub struct TokioDirectTcpConnector {
    pub mark: Option<u32>,
    pub bind_dev: Option<String>,
}

impl DirectTcpConnector for TokioDirectTcpConnector {
    fn connect<'a>(&'a self, dst: SocketAddr, timeout: Duration) -> DirectConnectFuture<'a> {
        Box::pin(async move {
            connect_tcp_with_options(dst, self.mark, self.bind_dev.as_deref(), timeout).await
        })
    }

    fn connect_with_obs<'a>(
        &'a self,
        dst: SocketAddr,
        timeout: Duration,
        want_obs: bool,
    ) -> DirectConnectObsFuture<'a> {
        Box::pin(async move {
            connect_tcp_with_observer(dst, self.mark, self.bind_dev.as_deref(), timeout, want_obs)
                .await
        })
    }

    fn supports_raw(&self) -> bool {
        probe_raw_tcp_capability()
    }
}

/// Built-in [`FallbackTcpConnector`] for `iface:<name>` / marked alternate-route fallback
/// (`hoaxisr/firc` `desyncFallback: iface:<name>` parity).
#[derive(Debug, Clone)]
pub struct InterfaceFallbackTcpConnector {
    pub mark: Option<u32>,
    pub bind_dev: Option<String>,
    pub send_timeout: Duration,
}

impl InterfaceFallbackTcpConnector {
    pub fn new(mark: Option<u32>, bind_dev: Option<String>, send_timeout: Duration) -> Self {
        Self {
            mark,
            bind_dev,
            send_timeout: send_timeout.max(Duration::from_millis(50)),
        }
    }
}

impl FallbackTcpConnector for InterfaceFallbackTcpConnector {
    fn connect_fallback<'a>(
        &'a self,
        dst: SocketAddr,
        _target: &'a TargetHint,
        initial_payload: &'a [u8],
        timeout: Duration,
    ) -> FallbackConnectFuture<'a> {
        Box::pin(async move {
            let mut stream =
                connect_tcp_with_options(dst, self.mark, self.bind_dev.as_deref(), timeout).await?;
            if !initial_payload.is_empty() {
                let budget = self.send_timeout.min(timeout);
                match tokio::time::timeout(budget, stream.write_all(initial_payload)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(DesyncError::Io(e)),
                    Err(_) => {
                        return Err(DesyncError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "fallback initial payload write timed out",
                        )));
                    }
                }
            }
            Ok(FallbackStream {
                stream,
                initial_server_bytes: Vec::new(),
            })
        })
    }
}

/// Connects an async Tokio TCP stream with optional Linux `SO_MARK` / `SO_BINDTODEVICE` applied
/// before `connect(2)` so the initial SYN follows the intended routing table/interface.
/// Connects a non-blocking Tokio [`TcpStream`] applying `TCP_NODELAY`, optional Linux `SO_MARK`,
/// optional `SO_BINDTODEVICE`, and optional IPv4 cBPF SYN-ACK observation (`autottl` + `ts_ecr`).
pub async fn connect_tcp_with_observer(
    dst: SocketAddr,
    mark: Option<u32>,
    bind_dev: Option<&str>,
    timeout: Duration,
    want_obs: bool,
) -> Result<(TcpStream, Option<SynAckObs>)> {
    let dst = normalize_socket_addr(dst);
    let domain = if dst.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    set_tcp_nodelay(&sock, true)?;

    if let Some(m) = mark {
        crate::sock::set_sock_mark(&sock, m)?;
    }
    if let Some(dev) = bind_dev {
        crate::sock::bind_to_device(&sock, dev)?;
    }

    let observer = if want_obs {
        SynAckObserver::open(dst)
    } else {
        None
    };

    let std_stream: std::net::TcpStream = sock.into();
    let tokio_sock = TcpSocket::from_std_stream(std_stream);
    let stream = match tokio::time::timeout(timeout, tokio_sock.connect(dst)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(DesyncError::Io(e)),
        Err(_) => {
            return Err(DesyncError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP connect timed out",
            )));
        }
    };
    let _ = stream.set_nodelay(true);
    let obs = if let Some(o) = observer {
        if let Ok(lp) = stream.local_addr().map(|a| a.port()) {
            Some(o.finish_async(lp).await)
        } else {
            None
        }
    } else {
        None
    };
    Ok((stream, obs))
}

/// Connects a non-blocking Tokio [`TcpStream`] applying `TCP_NODELAY` and optional Linux `SO_MARK`
/// / `SO_BINDTODEVICE`.
pub async fn connect_tcp_with_options(
    dst: SocketAddr,
    mark: Option<u32>,
    bind_dev: Option<&str>,
    timeout: Duration,
) -> Result<TcpStream> {
    connect_tcp_with_observer(dst, mark, bind_dev, timeout, false)
        .await
        .map(|(s, _)| s)
}

/// Binds a non-blocking Tokio UDP socket with optional Linux `SO_MARK` / `SO_BINDTODEVICE`.
pub fn bind_udp_with_options(
    is_v6: bool,
    mark: Option<u32>,
    bind_dev: Option<&str>,
) -> Result<UdpSocket> {
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    if is_v6 {
        let _ = sock.set_only_v6(true);
    }
    if let Some(m) = mark {
        crate::sock::set_sock_mark(&sock, m)?;
    }
    if let Some(dev) = bind_dev {
        crate::sock::bind_to_device(&sock, dev)?;
    }
    let bind_addr = if is_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    sock.bind(&SockAddr::from(bind_addr))?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

/// Reads the initial server reply bytes after sending a handshake, rejecting empty EOFs and
/// (when `verify_tls` is true) plaintext ISP redirect pages (`HTTP/1.1 302 ...`).
#[cfg(unix)]
pub(crate) async fn read_first_server_reply(
    stream: &mut TcpStream,
    timeout: Duration,
    verify_tls: bool,
) -> std::result::Result<Vec<u8>, FailureKind> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::with_capacity(512);
    let mut tmp = [0u8; 2048];

    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(FailureKind::Timeout);
        };
        match tokio::time::timeout(rem, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                // EOF before receiving a valid initial server reply indicates DPI drop/cut.
                return Err(FailureKind::Reset);
            }
            Ok(Ok(n)) => {
                out.extend_from_slice(&tmp[..n]);
                if !verify_tls {
                    return Ok(out);
                }
                if !matches!(out[0], 0x15 | 0x16) {
                    // Reject plaintext HTTP redirect / garbage injected by DPI on TLS port.
                    return Err(FailureKind::Reset);
                }
                if out.len() >= 2 {
                    return if out[1] == 0x03 {
                        Ok(out)
                    } else {
                        Err(FailureKind::Reset)
                    };
                }
                // Received 1 byte (`0x15`/`0x16`): loop briefly to inspect TLS major version byte.
            }
            Ok(Err(ref e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Err(classify_io_error(&e)),
            Err(_) => return Err(FailureKind::Timeout),
        }
    }
}

/// Result of establishing an upstream connection via [`DesyncTcpDialer`].
pub struct DialedTcpConnection {
    pub stream: TcpStream,
    /// Server bytes already received during handshake verification (must be flushed to client first
    /// if calling `dial_with_payload`; already flushed and emptied by `accept_and_dial_client_stream`).
    pub initial_server_bytes: Vec<u8>,
    /// Number of initial server bytes already flushed to the client by
    /// `accept_and_dial_client_stream` (pass directly to [`relay_tcp_bidirectional`]).
    pub initial_server_bytes_flushed: u64,
    /// Path that succeeded (`Desync` or `Fallback`).
    pub via: FlowVia,
    /// Winning desync profile ID (`None` when connected via `Fallback`).
    pub profile_id: Option<String>,
    /// Number of direct desync attempts executed before succeeding.
    pub attempts: usize,
}

/// Resilient TCP desync dialer implementing upstream `hoaxisr/firc` `44aedb5` behavior:
/// - Buffered replayable ClientHello / HTTP GET `redial` across candidate strategies (`8922ddb`)
/// - Immediate abandonment of stalled strategy playback after one send timeout (`51e1bc2`)
/// - Disarmed client socket during redial (`a16f8d9`) + exact consumed byte accounting (`6a0d477`)
/// - Seamless same-turn `desyncFallback` + background learner integration (`6e776b2`)
/// - Clean-FIN vs DPI-cut classification (`1e2567a`)
#[cfg(unix)]
pub struct DesyncTcpDialer {
    cache: Arc<AdaptiveStrategyCache>,
    learner: Option<Arc<BackgroundLearner>>,
    direct: Arc<dyn DirectTcpConnector>,
    fallback: Option<Arc<dyn FallbackTcpConnector>>,
    cfg: DesyncDialerConfig,
}

#[cfg(unix)]
impl DesyncTcpDialer {
    pub fn new(
        cache: Arc<AdaptiveStrategyCache>,
        learner: Option<Arc<BackgroundLearner>>,
        fallback: Option<Arc<dyn FallbackTcpConnector>>,
        cfg: DesyncDialerConfig,
    ) -> Result<Self> {
        cfg.validate()?;
        let direct = Arc::new(TokioDirectTcpConnector {
            mark: cfg.mark,
            bind_dev: cfg.bind_dev.clone(),
        });
        Ok(Self {
            cache,
            learner,
            direct,
            fallback,
            cfg,
        })
    }

    pub fn with_direct_connector(
        cache: Arc<AdaptiveStrategyCache>,
        learner: Option<Arc<BackgroundLearner>>,
        direct: Arc<dyn DirectTcpConnector>,
        fallback: Option<Arc<dyn FallbackTcpConnector>>,
        cfg: DesyncDialerConfig,
    ) -> Result<Self> {
        cfg.validate()?;
        Ok(Self {
            cache,
            learner,
            direct,
            fallback,
            cfg,
        })
    }

    pub fn config(&self) -> &DesyncDialerConfig {
        &self.cfg
    }

    /// Establishes an upstream connection for `dst` carrying `first_payload` using adaptive desync,
    /// multi-strategy `redial` (for replayable payloads), and automatic `desyncFallback`.
    pub async fn dial_with_payload(
        &self,
        dst: SocketAddr,
        mut target: TargetHint,
        first_payload: &[u8],
    ) -> Result<DialedTcpConnection> {
        let norm_dst = normalize_socket_addr(dst);
        if target.ip.is_none() {
            target.ip = Some(norm_dst.ip());
        }
        if target.port == 0 {
            target.port = norm_dst.port();
        }
        let sent_was_tls = if let Some(tls) = parse_tls_client_hello_any(first_payload) {
            if target.host.is_none()
                && let Some(sni) = tls.sni
            {
                target.host = Some(sni.host);
            }
            true
        } else {
            if target.host.is_none()
                && let Ok(http) = parse_http_request(first_payload)
            {
                target.host = Some(http.host);
            }
            false
        };

        let replayable = !first_payload.is_empty()
            && (is_replayable_client_hello(first_payload, self.cfg.max_replay_buf)
                || is_replayable_http_request(first_payload, self.cfg.max_replay_buf));

        // Atomically capture WAN route token / learner epoch before issuing any I/O so an
        // in-flight dial crossing a WAN failover (`set_route_token`) never poisons the new WAN.
        let (start_epoch, start_route) = if let Some(ref learner) = self.learner {
            let (ep, route) = learner.epoch_with_cache(&self.cache);
            (Some(ep), route)
        } else {
            (None, self.cache.route_token())
        };
        let route_changed = || {
            self.cache.route_token() != start_route
                || self
                    .learner
                    .as_ref()
                    .zip(start_epoch)
                    .is_some_and(|(l, ep)| l.epoch() != ep)
        };
        let record_failure = |profile_id: &str, kind: FailureKind| {
            if let (Some(learner), Some(ep)) = (self.learner.as_ref(), start_epoch) {
                learner.run_if_epoch(ep, || {
                    if self.cache.route_token() == start_route {
                        let _ = self.cache.record_failure(&target, profile_id, kind);
                    }
                });
            } else if self.cache.route_token() == start_route {
                let _ = self.cache.record_failure(&target, profile_id, kind);
            }
        };

        // 1. Query learner / cache routing decision (`Desync` vs `Fallback`) once.
        let (initial_via, in_backoff, candidates) = if let Some(ref learner) = self.learner {
            let payload_opt = replayable.then(|| first_payload.to_vec());
            let dec =
                learner.route_decision(ProfileProtocol::Tcp, &target, Some(norm_dst), payload_opt);
            (dec.via, dec.retry_after_ms > 0, dec.candidates)
        } else {
            let plan = self.cache.select_candidates(&target);
            let via = if plan.fallback_recommended && self.fallback.is_some() {
                FlowVia::Fallback
            } else {
                FlowVia::Desync
            };
            (via, plan.in_backoff, plan.candidates)
        };

        // 2. Fast path: route directly through `desyncFallback` when recommended (e.g., cold
        //    domain learning in background or exhausted backoff) with zero stall to the client.
        let mut fallback_tried = false;
        let mut last_err: Option<DesyncError> = None;
        if initial_via == FlowVia::Fallback
            && let Some(ref fb) = self.fallback
        {
            fallback_tried = true;
            match fb
                .connect_fallback(norm_dst, &target, first_payload, self.cfg.connect_timeout)
                .await
            {
                Ok(fb_stream) => {
                    if let Some(ref learner) = self.learner
                        && !route_changed()
                    {
                        learner.set_fallback_up(true);
                    }
                    return Ok(DialedTcpConnection {
                        stream: fb_stream.stream,
                        initial_server_bytes: fb_stream.initial_server_bytes,
                        initial_server_bytes_flushed: 0,
                        via: FlowVia::Fallback,
                        profile_id: None,
                        attempts: 0,
                    });
                }
                Err(fb_err) => {
                    if let Some(ref learner) = self.learner
                        && !route_changed()
                    {
                        learner.mark_fallback_down();
                    }
                    if !replayable {
                        return Err(fb_err);
                    }
                    last_err = Some(fb_err);
                }
            }
        }

        // 3. Filter profiles by raw-socket eligibility BEFORE truncating to `max_candidates`, topping up
        //    from the catalog so ineligible entries never starve `max_redials`. Keep up to
        //    `max_redials` candidates so pure pre-flight rejections (`InvalidProfile`/`Unsupported`,
        //    zero bytes sent) can rotate even for `!replayable` / `in_backoff` flows, while enforcing
        //    `max_wire_tries = 1` once any strategy actually transmits on the wire.
        let max_candidates = self.cfg.max_redials;
        let max_wire_tries = if replayable && !in_backoff {
            self.cfg.max_redials
        } else {
            1
        };
        let allow_raw = self.direct.supports_raw() && !self.cache.config().require_non_raw;
        let mut try_ids: Vec<String> = candidates
            .into_iter()
            .filter(|id| {
                self.cache.catalog().get(id).is_some_and(|p| {
                    p.protocol == ProfileProtocol::Tcp
                        && p.tcp.is_some()
                        && (allow_raw || !p.requires_raw())
                })
            })
            .collect();
        if try_ids.len() < max_candidates {
            for p in self.cache.catalog().profiles() {
                if p.protocol == ProfileProtocol::Tcp
                    && p.tcp.is_some()
                    && (allow_raw || !p.requires_raw())
                    && !try_ids.iter().any(|id| id == &p.id)
                {
                    try_ids.push(p.id.clone());
                    if try_ids.len() >= max_candidates {
                        break;
                    }
                }
            }
        }
        try_ids.truncate(max_candidates);

        let mut attempts = 0usize;
        let mut wire_attempts = 0usize;
        let mut payload_sent = false;

        for profile_id in &try_ids {
            if route_changed() {
                break;
            }
            let Some(profile) = self.cache.catalog().get(profile_id) else {
                continue;
            };
            let Some(tcp_cfg) = profile.tcp.as_ref() else {
                continue;
            };
            let plan = match plan_tcp_desync(first_payload, tcp_cfg) {
                Ok(p) if allow_raw || !p.requires_raw => p,
                _ => continue,
            };

            attempts += 1;
            let started = Instant::now();

            // 3a. Connect upstream socket (with SYN-ACK observer when raw/autottl needs it).
            let want_obs = plan.requires_raw || plan.autottl;
            let (mut stream, obs) = match self
                .direct
                .connect_with_obs(norm_dst, self.cfg.connect_timeout, want_obs)
                .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    let kind = classify_desync_error(&e);
                    record_failure(profile_id, kind);
                    last_err = Some(e);
                    // TCP desync strategies only act after the 3-way handshake; retrying identical
                    // SYN packets across remaining profiles would stall before fallback rescue.
                    break;
                }
            };

            // 3b. Play TCP desync plan with single send-timeout stall abandonment (`51e1bc2`).
            if !first_payload.is_empty() {
                match tokio::time::timeout(
                    self.cfg.send_timeout,
                    crate::tcp::execute_tcp_plan_tokio(
                        &mut stream,
                        &plan,
                        obs.as_ref(),
                        self.cfg.send_timeout,
                    ),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        payload_sent = true;
                        wire_attempts += 1;
                    }
                    Ok(Err(e)) => {
                        // Pure pre-flight rejections (e.g. `InvalidProfile` when peer did not
                        // negotiate TCP timestamps, or `Unsupported`) fail BEFORE `queue_sent` or
                        // any wire transmit, so non-replayable flows may safely rotate/fallback.
                        let preflight_only = matches!(
                            e,
                            DesyncError::InvalidProfile(_) | DesyncError::Unsupported(_)
                        );
                        if !preflight_only {
                            payload_sent = true;
                            wire_attempts += 1;
                        }
                        let kind = classify_desync_error(&e);
                        record_failure(profile_id, kind);
                        last_err = Some(e);
                        if (!preflight_only && (!replayable || wire_attempts >= max_wire_tries))
                            || route_changed()
                        {
                            break;
                        }
                        continue;
                    }
                    Err(_) => {
                        // Stalled strategy playback: abandon immediately after one send timeout.
                        payload_sent = true;
                        wire_attempts += 1;
                        record_failure(profile_id, FailureKind::Stall);
                        last_err = Some(DesyncError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "desync strategy send stalled",
                        )));
                        if !replayable || wire_attempts >= max_wire_tries || route_changed() {
                            break;
                        }
                        continue;
                    }
                }
            }

            // For non-replayable or empty payloads we cannot retry after transmitting, so hand off.
            if !replayable {
                return Ok(DialedTcpConnection {
                    stream,
                    initial_server_bytes: Vec::new(),
                    initial_server_bytes_flushed: 0,
                    via: FlowVia::Desync,
                    profile_id: Some(profile_id.clone()),
                    attempts,
                });
            }

            // 3c. Verify first server reply byte(s) within `first_response_timeout`.
            match read_first_server_reply(
                &mut stream,
                self.cfg.first_response_timeout,
                sent_was_tls && self.cfg.verify_tls_reply,
            )
            .await
            {
                Ok(reply) => {
                    let elapsed = started.elapsed();
                    if let (Some(learner), Some(ep)) = (self.learner.as_ref(), start_epoch) {
                        learner.notify_live_success_if_epoch(
                            ep,
                            ProfileProtocol::Tcp,
                            &target,
                            profile_id,
                            || {
                                if self.cache.route_token() == start_route {
                                    self.cache.record_success(&target, profile_id, elapsed);
                                    true
                                } else {
                                    false
                                }
                            },
                        );
                    } else if self.cache.route_token() == start_route {
                        self.cache.record_success(&target, profile_id, elapsed);
                    }
                    return Ok(DialedTcpConnection {
                        stream,
                        initial_server_bytes: reply,
                        initial_server_bytes_flushed: 0,
                        via: FlowVia::Desync,
                        profile_id: Some(profile_id.clone()),
                        attempts,
                    });
                }
                Err(kind) => {
                    record_failure(profile_id, kind);
                    last_err = Some(DesyncError::Io(io::Error::new(
                        match kind {
                            FailureKind::Timeout | FailureKind::Stall => io::ErrorKind::TimedOut,
                            FailureKind::Reset => io::ErrorKind::ConnectionReset,
                            FailureKind::IoError => io::ErrorKind::Other,
                        },
                        "upstream failed handshake verification under desync strategy",
                    )));
                    if wire_attempts >= max_wire_tries || route_changed() {
                        break;
                    }
                    continue;
                }
            }
        }

        // 4. Same-turn `desyncFallback` rescue (`6e776b2` + `8922ddb`):
        //    if direct desync failed on a replayable handshake — OR failed before any payload
        //    bytes were transmitted on the wire (e.g., SYN/connect timeout on a non-replayable
        //    flow) — and fallback is up, seamlessly rescue via fallback and kick learning.
        let fb_allowed =
            !fallback_tried && self.learner.as_ref().is_none_or(|l| l.fallback_status().up);
        if (replayable || !payload_sent)
            && fb_allowed
            && let Some(ref fb) = self.fallback
        {
            if let Some(ref learner) = self.learner
                && !route_changed()
            {
                let _ = learner.submit(
                    ProfileProtocol::Tcp,
                    target.clone(),
                    norm_dst,
                    replayable.then(|| first_payload.to_vec()),
                );
            }
            match fb
                .connect_fallback(norm_dst, &target, first_payload, self.cfg.connect_timeout)
                .await
            {
                Ok(fb_stream) => {
                    if let Some(ref learner) = self.learner
                        && !route_changed()
                    {
                        learner.set_fallback_up(true);
                    }
                    return Ok(DialedTcpConnection {
                        stream: fb_stream.stream,
                        initial_server_bytes: fb_stream.initial_server_bytes,
                        initial_server_bytes_flushed: 0,
                        via: FlowVia::Fallback,
                        profile_id: None,
                        attempts,
                    });
                }
                Err(fb_err) => {
                    if let Some(ref learner) = self.learner
                        && !route_changed()
                    {
                        learner.mark_fallback_down();
                    }
                    return Err(fb_err);
                }
            }
        }

        Err(last_err.unwrap_or(DesyncError::Exhausted))
    }

    /// Reads the client's initial handshake flight while keeping the client stream disarmed during
    /// any subsequent `redial` (`a16f8d9`), dials upstream with desync/fallback, and flushes any
    /// already-verified server response bytes back to `client` (`6a0d477`).
    ///
    /// Returns `(dialed_connection, client_bytes_captured)` with `initial_server_bytes` already
    /// written to `client`, cleared, and recorded in `conn.initial_server_bytes_flushed` so
    /// [`relay_tcp_bidirectional`] can take over immediately.
    pub async fn accept_and_dial_client_stream(
        &self,
        client: &mut TcpStream,
        dst: SocketAddr,
        target: TargetHint,
    ) -> Result<(DialedTcpConnection, usize)> {
        let first_payload = read_initial_client_flight(
            client,
            self.cfg.max_replay_buf,
            self.cfg.client_hello_timeout,
        )
        .await?;
        let captured = first_payload.len();
        // Client socket is not polled/read at all while `dial_with_payload` runs redial attempts.
        let mut conn = self.dial_with_payload(dst, target, &first_payload).await?;
        if !conn.initial_server_bytes.is_empty() {
            match tokio::time::timeout(
                self.cfg.send_timeout,
                client.write_all(&conn.initial_server_bytes),
            )
            .await
            {
                Ok(Ok(())) => {
                    conn.initial_server_bytes_flushed = conn.initial_server_bytes.len() as u64;
                    conn.initial_server_bytes.clear();
                }
                Ok(Err(e)) => return Err(DesyncError::Io(e)),
                Err(_) => {
                    return Err(DesyncError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "writing initial server reply to client timed out",
                    )));
                }
            }
        }
        Ok((conn, captured))
    }
}

/// Reads the initial client payload (complete TLS record when possible, bounded by `max_buf`).
#[cfg(unix)]
async fn read_initial_client_flight(
    client: &mut TcpStream,
    max_buf: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(max_buf.min(2048));
    let mut tmp = [0u8; 2048];

    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            if !buf.is_empty() {
                return Ok(buf);
            }
            return Err(DesyncError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for client initial flight",
            )));
        };
        let room = max_buf.saturating_sub(buf.len());
        if room == 0 {
            return Ok(buf);
        }
        let read_cap = room.min(tmp.len());
        match tokio::time::timeout(rem, client.read(&mut tmp[..read_cap])).await {
            Ok(Ok(0)) => {
                if buf.is_empty() {
                    return Err(DesyncError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "client closed before sending initial flight",
                    )));
                }
                return Ok(buf);
            }
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                // If this starts like a TLS handshake record (`0x16 0x03 0x00..=0x04`), read until
                // the full record arrives (up to `max_buf`) so split client writes stay replayable.
                if buf.len() >= 5 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
                    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                    let target_len = 5usize.saturating_add(rec_len);
                    if target_len <= max_buf && buf.len() < target_len {
                        continue;
                    }
                } else if buf.len() < 5
                    && buf[0] == 0x16
                    && (buf.len() == 1 || buf[1] == 0x03)
                    && (buf.len() < 3 || buf[2] <= 0x04)
                {
                    continue;
                }
                return Ok(buf);
            }
            Ok(Err(ref e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Err(DesyncError::Io(e)),
            Err(_) => {
                if !buf.is_empty() {
                    return Ok(buf);
                }
                return Err(DesyncError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for client initial flight",
                )));
            }
        }
    }
}

/// Statistics and close classification returned by [`relay_tcp_bidirectional`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStats {
    pub client_to_upstream: u64,
    pub upstream_to_client: u64,
    pub close_reason: CloseReason,
}

enum RelayReadOutcome {
    Data(usize),
    Eof,
    Cancelled,
    IdleTimeout,
    Err(io::Error),
}

enum RelayWriteOutcome {
    Ok,
    Cancelled,
    Stall,
    Err(io::Error),
}

enum RelayHalfEnd {
    Eof,
    Cancelled,
    IdleTimeout,
    UpstreamRead(io::Error),
    UpstreamWrite(io::Error),
    UpstreamWriteStall,
    ClientRead,
    ClientWrite,
    ClientWriteStall,
}

async fn read_with_shared_idle<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    origin: Instant,
    last_activity_ms: &AtomicU64,
    idle_ms: u64,
    cancel_flag: &AtomicBool,
    cancel_notify: &Notify,
) -> RelayReadOutcome {
    loop {
        let cancelled = cancel_notify.notified();
        tokio::pin!(cancelled);
        cancelled.as_mut().enable();

        if cancel_flag.load(Ordering::Acquire) {
            return RelayReadOutcome::Cancelled;
        }
        let now = u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = last_activity_ms.load(Ordering::Relaxed);
        let since = now.saturating_sub(last);
        if since >= idle_ms {
            return RelayReadOutcome::IdleTimeout;
        }
        let wait = Duration::from_millis(idle_ms - since);
        tokio::select! {
            _ = cancelled => return RelayReadOutcome::Cancelled,
            res = tokio::time::timeout(wait, reader.read(buf)) => match res {
                Ok(Ok(0)) => return RelayReadOutcome::Eof,
                Ok(Ok(n)) => {
                    let t = u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
                    last_activity_ms.store(t, Ordering::Relaxed);
                    return RelayReadOutcome::Data(n);
                }
                Ok(Err(ref e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return RelayReadOutcome::Err(e),
                Err(_) => {
                    // Re-check shared activity timestamp in case the opposite direction moved data.
                    continue;
                }
            }
        }
    }
}

async fn write_all_bounded<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    data: &[u8],
    origin: Instant,
    last_activity_ms: &AtomicU64,
    write_timeout: Duration,
    cancel_flag: &AtomicBool,
    cancel_notify: &Notify,
) -> (usize, RelayWriteOutcome) {
    let mut written = 0usize;
    while written < data.len() {
        let cancelled = cancel_notify.notified();
        tokio::pin!(cancelled);
        cancelled.as_mut().enable();

        if cancel_flag.load(Ordering::Acquire) {
            return (written, RelayWriteOutcome::Cancelled);
        }
        tokio::select! {
            _ = cancelled => return (written, RelayWriteOutcome::Cancelled),
            res = tokio::time::timeout(write_timeout, writer.write(&data[written..])) => match res {
                Ok(Ok(0)) => {
                    return (
                        written,
                        RelayWriteOutcome::Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "relay socket wrote 0 bytes",
                        )),
                    );
                }
                Ok(Ok(n)) => {
                    written += n;
                    let t = u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
                    last_activity_ms.store(t, Ordering::Relaxed);
                }
                Ok(Err(ref e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return (written, RelayWriteOutcome::Err(e)),
                Err(_) => return (written, RelayWriteOutcome::Stall),
            }
        }
    }
    (written, RelayWriteOutcome::Ok)
}

/// Relays bytes bidirectionally between `client` and `upstream` with:
/// - Shared activity idle timeout (long unidirectional downloads/uploads never time out),
/// - Bounded write timeouts (prevents zero-window / dropped-Wi-Fi hangs),
/// - Immediate cross-half cancellation on non-EOF errors while preserving clean half-close,
/// - Heap-allocated 8 KiB buffers (safe on 32-bit MIPS musl 128 KiB stacks),
/// - Accurate upstream-vs-client [`CloseReason`] attribution (`1e2567a` parity).
pub async fn relay_tcp_bidirectional(
    mut client: TcpStream,
    mut upstream: TcpStream,
    initial_server_bytes_sent: u64,
    idle_timeout: Duration,
) -> RelayStats {
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();

    let origin = Instant::now();
    let last_activity_ms = AtomicU64::new(0);
    let idle_ms = u64::try_from(idle_timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let write_timeout = idle_timeout.max(Duration::from_millis(50));
    let cancel_flag = AtomicBool::new(false);
    let cancel_notify = Notify::new();
    let signal_cancel = || {
        cancel_flag.store(true, Ordering::Release);
        cancel_notify.notify_waiters();
    };

    let c2u = async {
        let mut total = 0u64;
        let mut buf = vec![0u8; 8192];
        loop {
            match read_with_shared_idle(
                &mut cr,
                &mut buf,
                origin,
                &last_activity_ms,
                idle_ms,
                &cancel_flag,
                &cancel_notify,
            )
            .await
            {
                RelayReadOutcome::Eof => {
                    let _ = tokio::time::timeout(write_timeout, uw.shutdown()).await;
                    return (total, RelayHalfEnd::Eof);
                }
                RelayReadOutcome::Cancelled => return (total, RelayHalfEnd::Cancelled),
                RelayReadOutcome::IdleTimeout => {
                    signal_cancel();
                    return (total, RelayHalfEnd::IdleTimeout);
                }
                RelayReadOutcome::Err(_) => {
                    signal_cancel();
                    return (total, RelayHalfEnd::ClientRead);
                }
                RelayReadOutcome::Data(n) => {
                    let (written, outcome) = write_all_bounded(
                        &mut uw,
                        &buf[..n],
                        origin,
                        &last_activity_ms,
                        write_timeout,
                        &cancel_flag,
                        &cancel_notify,
                    )
                    .await;
                    total = total.saturating_add(written as u64);
                    match outcome {
                        RelayWriteOutcome::Ok => {}
                        RelayWriteOutcome::Cancelled => return (total, RelayHalfEnd::Cancelled),
                        RelayWriteOutcome::Stall => {
                            signal_cancel();
                            return (total, RelayHalfEnd::UpstreamWriteStall);
                        }
                        RelayWriteOutcome::Err(e) => {
                            signal_cancel();
                            return (total, RelayHalfEnd::UpstreamWrite(e));
                        }
                    }
                }
            }
        }
    };

    let u2c = async {
        let mut total = 0u64;
        let mut buf = vec![0u8; 8192];
        loop {
            match read_with_shared_idle(
                &mut ur,
                &mut buf,
                origin,
                &last_activity_ms,
                idle_ms,
                &cancel_flag,
                &cancel_notify,
            )
            .await
            {
                RelayReadOutcome::Eof => {
                    let _ = tokio::time::timeout(write_timeout, cw.shutdown()).await;
                    return (total, RelayHalfEnd::Eof);
                }
                RelayReadOutcome::Cancelled => return (total, RelayHalfEnd::Cancelled),
                RelayReadOutcome::IdleTimeout => {
                    signal_cancel();
                    return (total, RelayHalfEnd::IdleTimeout);
                }
                RelayReadOutcome::Err(e) => {
                    signal_cancel();
                    return (total, RelayHalfEnd::UpstreamRead(e));
                }
                RelayReadOutcome::Data(n) => {
                    let (written, outcome) = write_all_bounded(
                        &mut cw,
                        &buf[..n],
                        origin,
                        &last_activity_ms,
                        write_timeout,
                        &cancel_flag,
                        &cancel_notify,
                    )
                    .await;
                    total = total.saturating_add(written as u64);
                    match outcome {
                        RelayWriteOutcome::Ok => {}
                        RelayWriteOutcome::Cancelled => return (total, RelayHalfEnd::Cancelled),
                        RelayWriteOutcome::Stall => {
                            signal_cancel();
                            return (total, RelayHalfEnd::ClientWriteStall);
                        }
                        RelayWriteOutcome::Err(_) => {
                            signal_cancel();
                            return (total, RelayHalfEnd::ClientWrite);
                        }
                    }
                }
            }
        }
    };

    let ((c2u_bytes, c2u_end), (u2c_bytes, u2c_end)) = tokio::join!(c2u, u2c);
    let total_server = initial_server_bytes_sent.saturating_add(u2c_bytes);
    let close_reason = match (&u2c_end, &c2u_end) {
        (RelayHalfEnd::UpstreamRead(e), _) | (_, RelayHalfEnd::UpstreamWrite(e)) => {
            classify_close(Some(e), total_server)
        }
        (_, RelayHalfEnd::UpstreamWriteStall) => CloseReason::Stall,
        (RelayHalfEnd::Eof, _) => classify_close(None, total_server),
        (RelayHalfEnd::IdleTimeout, _) | (_, RelayHalfEnd::IdleTimeout) => CloseReason::Timeout,
        // Client-side disconnect/reset/stall after receiving server data is NOT a DPI failure.
        (RelayHalfEnd::ClientWrite | RelayHalfEnd::ClientWriteStall, _)
        | (_, RelayHalfEnd::ClientRead) => {
            if total_server > 0 {
                CloseReason::CleanEof
            } else {
                CloseReason::IoError
            }
        }
        _ => classify_close(None, total_server),
    };

    RelayStats {
        client_to_upstream: c2u_bytes,
        upstream_to_client: u2c_bytes,
        close_reason,
    }
}

/* -------------------------------------------------------------------------- */
/*  Stateful UDP / QUIC Desync + Fallback Session Helper                      */
/* -------------------------------------------------------------------------- */

/// Action produced by [`DesyncUdpSession::feed_client_datagram`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpIngressAction {
    /// Held while awaiting remaining packets of a multi-packet PQ QUIC Initial flight.
    Hold,
    /// Transmit planned QUIC desync datagrams directly via [`crate::execute_quic_plan_tokio`].
    SendDesync {
        plan: QuicDesyncPlan,
        profile_id: String,
    },
    /// Forward buffered datagrams through the configured `desyncFallback` tunnel/interface.
    SendFallback {
        datagrams: Vec<Vec<u8>>,
        learning: bool,
        retry_after_ms: u64,
    },
    /// Send datagram untouched (post-Initial traffic or non-QUIC/STUN datagrams).
    Passthrough(Vec<u8>),
}

/// Per-flow UDP / QUIC desync state machine handling multi-packet PQ QUIC Initial reassembly,
/// SNI extraction, [`BackgroundLearner`] `Desync`/`Fallback` routing, and idempotent feedback.
pub struct DesyncUdpSession {
    dst: SocketAddr,
    target: TargetHint,
    quic_cache: Arc<AdaptiveStrategyCache>,
    learner: Option<Arc<BackgroundLearner>>,
    /// Lazily allocated only on QUIC Initial packets and freed immediately upon dispatch.
    reasm: Option<QuicCryptoReassembler>,
    held: Vec<Vec<u8>>,
    dispatched: bool,
    selected_via: FlowVia,
    selected_profile_id: Option<String>,
    dispatched_route: Option<String>,
    dispatched_epoch: Option<u64>,
    started_at: Option<Instant>,
    replied: bool,
    failure_recorded: bool,
}

impl DesyncUdpSession {
    pub fn new(
        dst: SocketAddr,
        mut target: TargetHint,
        quic_cache: Arc<AdaptiveStrategyCache>,
        learner: Option<Arc<BackgroundLearner>>,
    ) -> Self {
        let norm = normalize_socket_addr(dst);
        if target.ip.is_none() {
            target.ip = Some(norm.ip());
        }
        if target.port == 0 {
            target.port = norm.port();
        }
        Self {
            dst: norm,
            target,
            quic_cache,
            learner,
            reasm: None,
            held: Vec::new(),
            dispatched: false,
            selected_via: FlowVia::Desync,
            selected_profile_id: None,
            dispatched_route: None,
            dispatched_epoch: None,
            started_at: None,
            replied: false,
            failure_recorded: false,
        }
    }

    pub fn target(&self) -> &TargetHint {
        &self.target
    }

    pub fn selected_via(&self) -> FlowVia {
        self.selected_via
    }

    pub fn selected_profile_id(&self) -> Option<&str> {
        self.selected_profile_id.as_deref()
    }

    /// Feeds one client UDP datagram into the session state machine.
    pub fn feed_client_datagram(&mut self, dgram: &[u8]) -> Result<UdpIngressAction> {
        if self.dispatched {
            return match self.selected_via {
                FlowVia::Fallback => Ok(UdpIngressAction::SendFallback {
                    datagrams: vec![dgram.to_vec()],
                    learning: false,
                    retry_after_ms: 0,
                }),
                FlowVia::Desync => Ok(UdpIngressAction::Passthrough(dgram.to_vec())),
            };
        }

        // Try decrypting QUIC Initial directly once (avoids double HKDF derivation).
        if let Ok(dec) = decrypt_quic_initial(dgram) {
            let reasm = self.reasm.get_or_insert_with(QuicCryptoReassembler::new);
            let (complete, reasm_err) = match reasm.add_decrypted_initial(&dec) {
                Ok(done) => (done, false),
                Err(_) => (false, true),
            };
            self.held.push(dgram.to_vec());
            if !complete && !reasm_err && self.held.len() < MAX_HELD_QUIC_INITIALS {
                return Ok(UdpIngressAction::Hold);
            }
            if complete
                && self.target.host.is_none()
                && let Ok(ch) = reasm.parse_client_hello()
                && let Some(sni) = ch.sni
            {
                self.target.host = Some(sni.host);
            }
            return self.dispatch_held();
        }
        if parse_quic_initial_header(dgram).is_ok() {
            self.held.push(dgram.to_vec());
            return self.dispatch_held();
        }

        // Non-QUIC datagram (e.g., STUN or 0-RTT/Handshake trailing packet): if partial QUIC
        // Initials were held, flush them first and append this datagram untouched so QUIC Initial
        // decrypt/plan never fails on the trailing non-Initial packet.
        if !self.held.is_empty() {
            let mut action = self.dispatch_held()?;
            match &mut action {
                UdpIngressAction::SendDesync { plan, .. } => {
                    plan.datagrams.push(crate::quic::PlannedDatagram {
                        payload: dgram.to_vec(),
                        ttl_override: None,
                        is_fake: false,
                    });
                }
                UdpIngressAction::SendFallback { datagrams, .. } => {
                    datagrams.push(dgram.to_vec());
                }
                UdpIngressAction::Passthrough(first) => {
                    let prev = std::mem::take(first);
                    return Ok(UdpIngressAction::SendDesync {
                        plan: QuicDesyncPlan {
                            datagrams: vec![
                                crate::quic::PlannedDatagram {
                                    payload: prev,
                                    ttl_override: None,
                                    is_fake: false,
                                },
                                crate::quic::PlannedDatagram {
                                    payload: dgram.to_vec(),
                                    ttl_override: None,
                                    is_fake: false,
                                },
                            ],
                            delay: Duration::ZERO,
                        },
                        profile_id: "quic-0".to_string(),
                    });
                }
                UdpIngressAction::Hold => {}
            }
            return Ok(action);
        }
        if self.held.is_empty() && crate::wire::is_stun_packet(dgram) {
            let candidates = self.quic_cache.select_candidates(&self.target).candidates;
            let is_v6 = self.dst.is_ipv6();
            for id in &candidates {
                if let Some(prof) = self.quic_cache.catalog().get(id)
                    && let Some(qcfg) = prof.quic.as_ref()
                    && qcfg.stun_pad
                    && let Ok(plan) = plan_quic_desync(&[dgram], qcfg, is_v6)
                {
                    self.dispatched = true;
                    self.reasm = None;
                    return Ok(UdpIngressAction::SendDesync {
                        plan,
                        profile_id: id.clone(),
                    });
                }
            }
        }
        self.dispatched = true;
        self.reasm = None;
        Ok(UdpIngressAction::Passthrough(dgram.to_vec()))
    }

    /// Flushes any partially held QUIC Initial datagrams (e.g., on a short hold timeout).
    pub fn flush_held(&mut self) -> Result<Option<UdpIngressAction>> {
        if self.dispatched || self.held.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.dispatch_held()?))
    }

    fn dispatch_held(&mut self) -> Result<UdpIngressAction> {
        self.dispatched = true;
        self.reasm = None;
        self.started_at = Some(Instant::now());
        let (dispatched_epoch, dispatched_route) = if let Some(ref learner) = self.learner
            && learner.quic_cache().is_some()
        {
            let (ep, route) = learner.epoch_with_cache(&self.quic_cache);
            (Some(ep), route)
        } else {
            (None, self.quic_cache.route_token())
        };
        self.dispatched_epoch = dispatched_epoch;
        self.dispatched_route = Some(dispatched_route);
        let held = std::mem::take(&mut self.held);

        // Pass `None` as `probe_payload` so background QUIC probes always synthesize a fresh,
        // self-contained single-packet Initial with random DCID/SCID and the extracted SNI
        // (avoiding truncated half-PQ-Initial probes and DCID collisions with live client flows).
        // Ignore a TCP-only learner (`quic_cache().is_none()`) so `self.quic_cache` is never
        // bypassed into raw Passthrough.
        let (via, learning, retry_after_ms, candidates) = if let Some(ref learner) = self.learner
            && learner.quic_cache().is_some()
        {
            let dec =
                learner.route_decision(ProfileProtocol::Quic, &self.target, Some(self.dst), None);
            (dec.via, dec.learning, dec.retry_after_ms, dec.candidates)
        } else {
            let plan = self.quic_cache.select_candidates(&self.target);
            let via = if plan.fallback_recommended {
                FlowVia::Fallback
            } else {
                FlowVia::Desync
            };
            (via, false, plan.retry_after_ms, plan.candidates)
        };

        if via == FlowVia::Fallback {
            self.selected_via = FlowVia::Fallback;
            self.selected_profile_id = None;
            return Ok(UdpIngressAction::SendFallback {
                datagrams: held,
                learning,
                retry_after_ms,
            });
        }

        self.selected_via = FlowVia::Desync;
        let slices: Vec<&[u8]> = held.iter().map(Vec::as_slice).collect();
        let is_v6 = self.dst.is_ipv6();
        for id in &candidates {
            if let Some(prof) = self.quic_cache.catalog().get(id)
                && let Some(qcfg) = prof.quic.as_ref()
                && let Ok(plan) = plan_quic_desync(&slices, qcfg, is_v6)
            {
                self.selected_profile_id = Some(id.clone());
                return Ok(UdpIngressAction::SendDesync {
                    plan,
                    profile_id: id.clone(),
                });
            }
        }

        // Fallback to raw passthrough if no QUIC profile applied cleanly.
        if held.len() == 1 {
            Ok(UdpIngressAction::Passthrough(
                held.into_iter().next().unwrap_or_default(),
            ))
        } else {
            Ok(UdpIngressAction::SendDesync {
                plan: QuicDesyncPlan {
                    datagrams: held
                        .into_iter()
                        .map(|payload| crate::quic::PlannedDatagram {
                            payload,
                            ttl_override: None,
                            is_fake: false,
                        })
                        .collect(),
                    delay: Duration::ZERO,
                },
                profile_id: "quic-0".to_string(),
            })
        }
    }

    /// Records the first server UDP response for this QUIC session, promoting the winning strategy.
    /// Ignored if the active WAN route token or learner epoch has advanced since dispatch.
    pub fn record_server_reply(&mut self) {
        if self.replied || self.selected_via != FlowVia::Desync {
            return;
        }
        self.replied = true;
        if let Some(ref id) = self.selected_profile_id {
            let rtt = self
                .started_at
                .map_or(Duration::from_millis(50), |t| t.elapsed());
            let route_matches = || {
                self.dispatched_route
                    .as_deref()
                    .is_none_or(|r| self.quic_cache.route_token() == r)
            };
            if let (Some(learner), Some(ep)) = (self.learner.as_ref(), self.dispatched_epoch) {
                learner.notify_live_success_if_epoch(
                    ep,
                    ProfileProtocol::Quic,
                    &self.target,
                    id,
                    || {
                        if route_matches() {
                            self.quic_cache.record_success(&self.target, id, rtt);
                            true
                        } else {
                            false
                        }
                    },
                );
            } else if route_matches() {
                self.quic_cache.record_success(&self.target, id, rtt);
            }
        }
    }

    /// Records a handshake timeout / error on this QUIC session (idempotent; ignored if server
    /// already replied, failure was already recorded, or WAN route/epoch changed since dispatch).
    pub fn record_failure(&mut self, kind: FailureKind) {
        if self.replied || self.failure_recorded || self.selected_via != FlowVia::Desync {
            return;
        }
        self.failure_recorded = true;
        if let Some(ref id) = self.selected_profile_id {
            let route_matches = || {
                self.dispatched_route
                    .as_deref()
                    .is_none_or(|r| self.quic_cache.route_token() == r)
            };
            if let (Some(learner), Some(ep)) = (self.learner.as_ref(), self.dispatched_epoch) {
                learner.run_if_epoch(ep, || {
                    if route_matches() {
                        let _ = self.quic_cache.record_failure(&self.target, id, kind);
                    }
                });
            } else if route_matches() {
                let _ = self.quic_cache.record_failure(&self.target, id, kind);
            }
        }
    }
}
