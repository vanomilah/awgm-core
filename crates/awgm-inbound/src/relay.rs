#[cfg(target_os = "linux")]
use std::any::Any;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;

use awgm_outbound::OutboundRegistry;
use awgm_proto::stats::{ActiveConnection, ConnectionMeta, StatsRegistry};
use awgm_proto::{Network, ProxyStream, TargetAddr};
use awgm_router::{DnsServer, MatchContext, RouteAction, Router};

#[cfg(target_pointer_width = "32")]
const RELAY_BUF_SIZE: usize = 16 * 1024;
#[cfg(not(target_pointer_width = "32"))]
const RELAY_BUF_SIZE: usize = 64 * 1024;
/// Both directions silent for this long => the relay is a zombie (dead NAT/mobile peer).
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// After one side half-closed, the remaining direction gets a shorter silence budget.
const RELAY_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-step write/flush timeout so a stalled peer (`WIN=0` / dropped Wi-Fi) can never pin a relay.
const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// Bounded FIN/TLS close_notify shutdown timeout.
const RELAY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Shared liveness for both relay directions: any read in either direction refreshes it,
/// so a long one-way download never trips the timeout on the silent upload side.
struct RelayIdle {
    start: tokio::time::Instant,
    last_ms: portable_atomic::AtomicU64,
    half_closed: AtomicBool,
}

impl RelayIdle {
    fn new() -> Self {
        Self {
            start: tokio::time::Instant::now(),
            last_ms: portable_atomic::AtomicU64::new(0),
            half_closed: AtomicBool::new(false),
        }
    }

    fn new_half_closed() -> Self {
        Self {
            start: tokio::time::Instant::now(),
            last_ms: portable_atomic::AtomicU64::new(0),
            half_closed: AtomicBool::new(true),
        }
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis().min(u64::MAX as u128) as u64
    }

    /// Remaining silence budget, or `None` when the relay must be torn down.
    fn remaining(&self) -> Option<Duration> {
        let budget = if self.half_closed.load(Ordering::Relaxed) {
            RELAY_HALF_CLOSE_TIMEOUT
        } else {
            RELAY_IDLE_TIMEOUT
        };
        let idle_ms = self
            .now_ms()
            .saturating_sub(self.last_ms.load(Ordering::Relaxed));
        budget
            .checked_sub(Duration::from_millis(idle_ms))
            .filter(|d| !d.is_zero())
    }

    /// Reads with the shared idle deadline; `TimedOut` once both sides stayed silent too long.
    async fn read<R: AsyncRead + Unpin + ?Sized>(
        &self,
        r: &mut R,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        loop {
            let Some(left) = self.remaining() else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay idle timeout",
                ));
            };
            // `read` on tokio streams is cancel-safe: a timed-out poll consumes no bytes.
            // Cap each wait slice to `RELAY_HALF_CLOSE_TIMEOUT` so a sibling half-close
            // shortens an already-parked read promptly instead of waiting the full 300s.
            let slice = left.min(RELAY_HALF_CLOSE_TIMEOUT);
            if let Ok(res) = tokio::time::timeout(slice, r.read(buf)).await {
                let n = res?;
                self.last_ms.store(self.now_ms(), Ordering::Relaxed);
                return Ok(n);
            }
        }
    }

    /// Writes all bytes with bounded per-step timeout so a stalled peer (`WIN=0` / dead NAT)
    /// cannot block a half-closed or reverse-trickled relay indefinitely.
    async fn write_all<W: AsyncWrite + Unpin + ?Sized>(
        &self,
        w: &mut W,
        mut data: &[u8],
    ) -> io::Result<()> {
        while !data.is_empty() {
            let Some(left) = self.remaining() else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay write idle timeout",
                ));
            };
            let step = left.min(RELAY_WRITE_TIMEOUT);
            let n = tokio::time::timeout(step, w.write(data))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay write timeout"))??;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "relay write zero bytes",
                ));
            }
            self.last_ms.store(self.now_ms(), Ordering::Relaxed);
            data = &data[n..];
        }
        Ok(())
    }

    async fn flush<W: AsyncWrite + Unpin + ?Sized>(&self, w: &mut W) -> io::Result<()> {
        let Some(left) = self.remaining() else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "relay flush idle timeout",
            ));
        };
        let step = left.min(RELAY_WRITE_TIMEOUT);
        tokio::time::timeout(step, w.flush())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay flush timeout"))??;
        Ok(())
    }

    async fn shutdown<W: AsyncWrite + Unpin + ?Sized>(&self, w: &mut W) {
        let _ = tokio::time::timeout(RELAY_SHUTDOWN_TIMEOUT, w.flush()).await;
        let _ = tokio::time::timeout(RELAY_SHUTDOWN_TIMEOUT, w.shutdown()).await;
    }

    /// Waits for a Linux `TcpStream` to become readable/writable under the shared idle deadline.
    #[cfg(target_os = "linux")]
    async fn wait_io<F, Fut>(&self, mut wait_fn: F) -> io::Result<()>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = io::Result<()>>,
    {
        loop {
            let Some(left) = self.remaining() else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay idle timeout",
                ));
            };
            let slice = left.min(RELAY_HALF_CLOSE_TIMEOUT);
            if let Ok(res) = tokio::time::timeout(slice, wait_fn()).await {
                return res;
            }
        }
    }

    /// Waits for a Linux `TcpStream` to become writable with a hard per-step `RELAY_WRITE_TIMEOUT`
    /// cap (matching `write_all`), so a `WIN=0` stalled peer cannot pin `splice` indefinitely
    /// even when reverse-direction traffic keeps refreshing `last_ms`.
    #[cfg(target_os = "linux")]
    async fn wait_write<F, Fut>(&self, mut wait_fn: F) -> io::Result<()>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = io::Result<()>>,
    {
        let Some(left) = self.remaining() else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "relay write idle timeout",
            ));
        };
        let step = left.min(RELAY_WRITE_TIMEOUT);
        tokio::time::timeout(step, wait_fn())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay write timeout"))?
    }

    #[cfg(target_os = "linux")]
    fn touch(&self) {
        self.last_ms.store(self.now_ms(), Ordering::Relaxed);
    }
}
const EARLY_DATA_WAIT: Duration = Duration::from_millis(50);

pub struct InboundRuntime {
    pub router: Arc<Router>,
    pub outbounds: Arc<OutboundRegistry>,
    pub stats: Arc<StatsRegistry>,
    pub dns: Option<Arc<DnsServer>>,
}

/// Parses a sing-box `listen` string (supporting unbracketed IPv6 like `::` or `::1`) + port.
pub fn parse_listen_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = clean
        .parse()
        .with_context(|| format!("invalid listen IP '{host}'"))?;
    Ok(SocketAddr::new(ip, port))
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) from dual-stack `[::]` listeners
/// into native `SocketAddr::V4` so CIDR rules, FakeIP lookups, and SOCKS5 replies work uniformly.
pub fn normalize_sockaddr(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => sa,
        },
        SocketAddr::V4(_) => sa,
    }
}

/// Canonicalizes an inbound `TargetAddr` so IP literals (including bracketed IPv6 like `"[::1]"`
/// and trailing-dot IPv4 like `"192.168.90.1."`) sent as `TargetAddr::Domain` are converted into
/// normalized `TargetAddr::Ip`, preventing IP CIDR/private ACL, FakeIP, and sniffing bypasses.
pub(crate) fn canonicalize_inbound_target(target: TargetAddr) -> Result<TargetAddr> {
    match target {
        TargetAddr::Ip(sa) => Ok(TargetAddr::Ip(normalize_sockaddr(sa))),
        TargetAddr::Domain(raw, port) => {
            if raw.is_empty()
                || raw.len() > 255
                || raw.bytes().any(|b| {
                    b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\')
                })
            {
                anyhow::bail!("invalid target domain");
            }
            if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let ip: IpAddr = inner
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid bracketed IP target"))?;
                return Ok(TargetAddr::Ip(normalize_sockaddr(SocketAddr::new(
                    ip, port,
                ))));
            }
            let no_dot = raw.trim_end_matches('.');
            if no_dot.is_empty() {
                anyhow::bail!("empty target domain");
            }
            if let Ok(ip) = no_dot.parse::<IpAddr>() {
                return Ok(TargetAddr::Ip(normalize_sockaddr(SocketAddr::new(
                    ip, port,
                ))));
            }
            if no_dot.bytes().any(|b| matches!(b, b':' | b'[' | b']')) {
                anyhow::bail!("invalid characters in target domain");
            }
            Ok(TargetAddr::Domain(no_dot.to_ascii_lowercase(), port))
        }
    }
}

/// Returns `true` when `orig_dst` targets a local address of the transparent/redirect listener
/// itself (including cross-interface router IPs when bound to `0.0.0.0` / `[::]`), preventing
/// recursive self-dial loops until FD exhaustion.
pub(crate) fn is_self_listen_target(orig_dst: SocketAddr, bind_addr: SocketAddr) -> bool {
    if orig_dst.port() != bind_addr.port() {
        return false;
    }
    let ip = normalize_sockaddr(orig_dst).ip();
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    let bind_ip = normalize_sockaddr(bind_addr).ip();
    if !bind_ip.is_unspecified() {
        return ip == bind_ip;
    }
    is_local_interface_ip(ip)
}

#[cfg(target_os = "linux")]
fn is_local_interface_ip(ip: IpAddr) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a heap list we free below with freeifaddrs.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return false;
    }
    let mut found = false;
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` walks the list returned by getifaddrs until the null terminator.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: family read decides which sockaddr layout is valid for the pointer.
            let fam = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            let addr = if fam == libc::AF_INET {
                // SAFETY: AF_INET entries point at sockaddr_in.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))))
            } else if fam == libc::AF_INET6 {
                // SAFETY: AF_INET6 entries point at sockaddr_in6.
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
            } else {
                None
            };
            if addr == Some(ip) {
                found = true;
                break;
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `head` came from a successful getifaddrs call.
    unsafe { libc::freeifaddrs(head) };
    found
}

#[cfg(not(target_os = "linux"))]
fn is_local_interface_ip(_ip: IpAddr) -> bool {
    false
}

struct ConnGuard {
    stats: Arc<StatsRegistry>,
    id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.stats.unregister(self.id);
    }
}

/// Routes, dials, tracks, and relays a TCP connection with 64 KiB buffers.
#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    mut client: S,
    mut target: TargetAddr,
    initial_data: Option<Vec<u8>>,
    sniff: bool,
    sniff_override: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut pre_buf = initial_data.unwrap_or_default();
    let mut sniffed_proto: Option<String> = None;
    let mut sniffed_domain: Option<String> = None;

    let rule_sniff = rt.router.sniff_config(inbound_tag, Network::Tcp);
    let effective_sniff = sniff || rule_sniff.is_some();
    let effective_override = rule_sniff.and_then(|(_, ov)| ov).unwrap_or(sniff_override);
    let sniff_timeout = rule_sniff
        .map(|(d, _)| d)
        .unwrap_or(Duration::from_millis(300));

    if effective_sniff && target.domain().is_none() {
        if !read_sniff_prefix(&mut client, &mut pre_buf, sniff_timeout).await? {
            return Ok(());
        }
        if !pre_buf.is_empty() {
            if let Some(sni) = sniff_tls_sni(&pre_buf) {
                sniffed_proto = Some("tls".to_string());
                sniffed_domain = Some(sni.clone());
                if effective_override {
                    target = TargetAddr::Domain(sni, target.port());
                }
            } else if let Some(host) = sniff_http_host(&pre_buf) {
                sniffed_proto = Some("http".to_string());
                sniffed_domain = Some(host.clone());
                if effective_override {
                    target = TargetAddr::Domain(host, target.port());
                }
            }
        }
    }

    let decision = rt.router.route(&MatchContext {
        inbound: inbound_tag.to_string(),
        network: Network::Tcp,
        source_ip: Some(peer_addr.ip()),
        target: target.clone(),
        protocol: sniffed_proto,
        sniffed_domain,
    });

    match decision.action {
        RouteAction::Reject => {
            log::debug!(
                "rejected tcp {} -> {} ({})",
                peer_addr,
                target,
                decision.rule_name
            );
            return Ok(());
        }
        RouteAction::HijackDns => {
            if let Some(dns) = &rt.dns {
                return handle_hijacked_tcp_dns(client, pre_buf, dns, Some(peer_addr.ip())).await;
            }
            log::debug!(
                "hijack-dns matched tcp {} -> {} but no DnsServer configured; dropping",
                peer_addr,
                target
            );
            return Ok(());
        }
        RouteAction::Route => {}
    }

    let dial_target = if let Some(real_domain) = decision.resolved_domain.as_ref() {
        TargetAddr::Domain(real_domain.clone(), target.port())
    } else {
        target.clone()
    };

    relay_tcp_inner(
        rt,
        inbound_tag,
        inbound_type,
        peer_addr,
        client,
        target,
        dial_target,
        pre_buf,
        &decision.outbound,
        decision.rule_name,
        decision.rule_payload,
    )
    .await
}

/// Dials a forced outbound directly (used by `tun-mux`), resolving FakeIP domains and
/// sharing `relay_tcp`'s 50ms early-data header flush + `StatsRegistry` tracking.
pub async fn relay_tcp_forced<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    peer_addr: SocketAddr,
    client: S,
    target: TargetAddr,
    outbound_tag: &str,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let dial_target = if let Some(ip) = target.ip() {
        rt.router
            .fakeip()
            .and_then(|p| p.lookup_domain(ip))
            .map(|d| TargetAddr::Domain(d, target.port()))
            .unwrap_or_else(|| target.clone())
    } else {
        target.clone()
    };

    relay_tcp_inner(
        rt,
        inbound_tag,
        "tun-mux",
        peer_addr,
        client,
        target,
        dial_target,
        Vec::new(),
        outbound_tag,
        "tun-mux".to_string(),
        outbound_tag.to_string(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn relay_tcp_inner<S>(
    rt: Arc<InboundRuntime>,
    inbound_tag: &str,
    inbound_type: &str,
    peer_addr: SocketAddr,
    mut client: S,
    target: TargetAddr,
    dial_target: TargetAddr,
    mut pre_buf: Vec<u8>,
    outbound_tag: &str,
    rule_name: String,
    rule_payload: String,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ob = rt
        .outbounds
        .get(outbound_tag)
        .ok_or_else(|| anyhow::anyhow!("outbound '{outbound_tag}' not found"))?;

    let mut upstream: ProxyStream =
        awgm_proto::scope_client_ip(peer_addr.ip(), ob.dial_tcp(&dial_target)).await?;

    let chains = rt.outbounds.resolve_chain(outbound_tag);
    let (dst_ip, host) = match &dial_target {
        TargetAddr::Ip(sa) => (sa.ip().to_string(), String::new()),
        TargetAddr::Domain(d, _) => (
            target.ip().map(|ip| ip.to_string()).unwrap_or_default(),
            d.clone(),
        ),
    };
    let meta = ConnectionMeta {
        network: "tcp".to_string(),
        conn_type: format!("{inbound_type}/{inbound_tag}"),
        source_ip: peer_addr.ip().to_string(),
        source_port: peer_addr.port().to_string(),
        destination_ip: dst_ip,
        destination_port: dial_target.port().to_string(),
        host,
    };

    let conn = rt.stats.register(meta, chains, rule_name, rule_payload);
    let _guard = ConnGuard {
        stats: Arc::clone(&rt.stats),
        id: conn.id,
    };

    // Fast path on Linux: when both sides are raw TCP sockets (direct / AWG bind_interface),
    // skip the 50ms proxy-header bundling wait when `pre_buf` is empty and use in-kernel
    // zero-copy `splice(2)` (no userspace copies, no 128 KiB per-connection heap buffers).
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut pre_flushed = false;
    #[cfg(target_os = "linux")]
    if (&client as &dyn Any).is::<TcpStream>()
        && upstream.as_ref().as_any().is::<TcpStream>()
        && let Ok((up_pipe, down_pipe)) = PipePair::new_pair()
    {
        if !pre_buf.is_empty() {
            tokio::time::timeout(RELAY_WRITE_TIMEOUT, async {
                upstream.write_all(&pre_buf).await?;
                upstream.flush().await
            })
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "relay initial write timeout")
            })??;
            rt.stats.add_upload(&conn, pre_buf.len() as u64);
            pre_buf.clear();
            pre_flushed = true;
        }
        if let (Some(c_tcp), Some(u_tcp)) = (
            (&client as &dyn Any).downcast_ref::<TcpStream>(),
            upstream.as_ref().as_any().downcast_ref::<TcpStream>(),
        ) {
            match splice_bidirectional_tracked(c_tcp, u_tcp, up_pipe, down_pipe, &rt.stats, &conn)
                .await
            {
                Ok(()) | Err(SpliceOutcome::Io) => return Ok(()),
                Err(SpliceOutcome::UnsupportedBeforeMove) => {
                    // Fall back losslessly to userspace relay without re-sending `pre_buf`
                }
            }
        }
    }

    // H11: Wait briefly (50ms) for client's first write so client-speaks-first protocols (HTTP/TLS)
    // still bundle proxy request headers + first payload in 1 RTT (preserving Vision camouflage),
    // while server-speaks-first protocols (SSH/SMTP/MySQL) flush the proxy header automatically after 50ms!
    let mut client_eof = false;
    if pre_buf.is_empty() && !pre_flushed {
        let mut first = vec![0u8; 8192];
        match tokio::time::timeout(EARLY_DATA_WAIT, client.read(&mut first)).await {
            Ok(Ok(n)) if n > 0 => {
                first.truncate(n);
                pre_buf = first;
            }
            Ok(Ok(_)) => {
                client_eof = true;
                tokio::time::timeout(RELAY_WRITE_TIMEOUT, upstream.flush())
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "relay initial flush timeout")
                    })??;
                let _ = tokio::time::timeout(RELAY_SHUTDOWN_TIMEOUT, upstream.shutdown()).await;
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                // Server-speaks-first: flush proxy request header alone so upstream dials immediately.
                tokio::time::timeout(RELAY_WRITE_TIMEOUT, upstream.flush())
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "relay header flush timeout")
                    })??;
            }
        }
    }

    if !pre_buf.is_empty() {
        tokio::time::timeout(RELAY_WRITE_TIMEOUT, async {
            upstream.write_all(&pre_buf).await?;
            upstream.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "relay initial write timeout"))??;
        rt.stats.add_upload(&conn, pre_buf.len() as u64);
    }

    if client_eof {
        let _ = copy_downstream_only(&mut client, &mut upstream, &rt.stats, &conn).await;
    } else {
        let _ = copy_bidirectional_tracked(&mut client, &mut upstream, &rt.stats, &conn).await;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
enum SpliceOutcome {
    UnsupportedBeforeMove,
    Io,
}

#[cfg(target_os = "linux")]
struct PipePair {
    r: std::os::fd::RawFd,
    w: std::os::fd::RawFd,
}

#[cfg(target_os = "linux")]
impl PipePair {
    fn new() -> io::Result<Self> {
        let mut fds: [libc::c_int; 2] = [-1, -1];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // Keep the default 64 KiB kernel pipe size (matches RELAY_BUF_SIZE without inflating
        // `pipe-user-pages-soft` quota on low-RAM MIPS routers).
        Ok(Self {
            r: fds[0],
            w: fds[1],
        })
    }

    fn new_pair() -> io::Result<(Self, Self)> {
        let a = Self::new()?;
        let b = Self::new()?;
        Ok((a, b))
    }
}

#[cfg(target_os = "linux")]
impl Drop for PipePair {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.r);
            libc::close(self.w);
        }
    }
}

#[cfg(target_os = "linux")]
fn is_splice_unsupported_err(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP | libc::EPERM)
    )
}

#[cfg(target_os = "linux")]
fn splice_once(
    fd_in: std::os::fd::RawFd,
    fd_out: std::os::fd::RawFd,
    len: usize,
) -> io::Result<usize> {
    loop {
        let rc = unsafe {
            libc::splice(
                fd_in,
                std::ptr::null_mut(),
                fd_out,
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(target_os = "linux")]
async fn splice_one_direction<F>(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: PipePair,
    any_moved: &AtomicBool,
    idle: &RelayIdle,
    on_bytes: F,
) -> Result<(), SpliceOutcome>
where
    F: Fn(u64),
{
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut in_pipe = 0usize;
    let mut eof = false;

    loop {
        // Invariant: `in_pipe == 0` before reading `src` -> pipe is empty, so EAGAIN means `src`
        // is not readable (never that the pipe is full).
        while in_pipe == 0 && !eof {
            idle.wait_io(|| src.readable())
                .await
                .map_err(|_| SpliceOutcome::Io)?;
            match src.try_io(Interest::READABLE, || {
                splice_once(src_fd, pipe.w, RELAY_BUF_SIZE)
            }) {
                Ok(0) => {
                    any_moved.store(true, Ordering::Release);
                    idle.touch();
                    idle.half_closed.store(true, Ordering::Relaxed);
                    eof = true;
                }
                Ok(n) => {
                    any_moved.store(true, Ordering::Release);
                    idle.touch();
                    in_pipe = n;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if is_splice_unsupported_err(&e) && !any_moved.load(Ordering::Acquire) => {
                    return Err(SpliceOutcome::UnsupportedBeforeMove);
                }
                Err(_) => return Err(SpliceOutcome::Io),
            }
        }

        // Invariant: `in_pipe > 0` before writing `dst` -> pipe is non-empty, so EAGAIN means `dst`
        // is not writable (never that the pipe is empty).
        while in_pipe > 0 {
            idle.wait_write(|| dst.writable())
                .await
                .map_err(|_| SpliceOutcome::Io)?;
            match dst.try_io(Interest::WRITABLE, || splice_once(pipe.r, dst_fd, in_pipe)) {
                Ok(0) => return Err(SpliceOutcome::Io),
                Ok(n) => {
                    in_pipe -= n;
                    idle.touch();
                    on_bytes(n as u64);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(_) => return Err(SpliceOutcome::Io),
            }
        }

        if eof {
            let _ = unsafe { libc::shutdown(dst_fd, libc::SHUT_WR) };
            return Ok(());
        }
    }
}

#[cfg(target_os = "linux")]
async fn splice_bidirectional_tracked(
    client: &TcpStream,
    upstream: &TcpStream,
    up_pipe: PipePair,
    down_pipe: PipePair,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
) -> Result<(), SpliceOutcome> {
    let any_moved = AtomicBool::new(false);
    let idle = RelayIdle::new();
    let up_fut = splice_one_direction(client, upstream, up_pipe, &any_moved, &idle, |n| {
        stats.add_upload(conn, n);
    });
    let down_fut = splice_one_direction(upstream, client, down_pipe, &any_moved, &idle, |n| {
        stats.add_download(conn, n);
    });

    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = async { tokio::try_join!(up_fut, down_fut) } => {
            res.map(|_| ())
        }
    }
}

async fn copy_downstream_only<A, B>(
    client: &mut A,
    upstream: &mut B,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
) -> io::Result<()>
where
    A: AsyncWrite + Unpin,
    B: AsyncRead + Unpin,
{
    let idle = RelayIdle::new_half_closed();
    let down_fut = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = idle.read(upstream, &mut buf).await?;
            if n == 0 {
                idle.shutdown(client).await;
                return Ok::<(), io::Error>(());
            }
            idle.write_all(client, &buf[..n]).await?;
            idle.flush(client).await?;
            stats.add_download(conn, n as u64);
        }
    };
    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = down_fut => res,
    }
}

async fn copy_bidirectional_tracked<A, B>(
    client: &mut A,
    upstream: &mut B,
    stats: &StatsRegistry,
    conn: &ActiveConnection,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);

    let idle = RelayIdle::new();

    // H2: Always flush after write_all so buffered outbounds (Tls13Stream, Shadowsocks, Vision)
    // never leave encrypted record tail bytes stuck in userspace when TCP send buffers transiently fill.
    let up_fut = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = idle.read(&mut cr, &mut buf).await?;
            if n == 0 {
                idle.half_closed.store(true, Ordering::Relaxed);
                idle.shutdown(&mut uw).await;
                return Ok::<(), io::Error>(());
            }
            idle.write_all(&mut uw, &buf[..n]).await?;
            idle.flush(&mut uw).await?;
            stats.add_upload(conn, n as u64);
        }
    };

    let down_fut = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = idle.read(&mut ur, &mut buf).await?;
            if n == 0 {
                idle.half_closed.store(true, Ordering::Relaxed);
                idle.shutdown(&mut cw).await;
                return Ok::<(), io::Error>(());
            }
            idle.write_all(&mut cw, &buf[..n]).await?;
            idle.flush(&mut cw).await?;
            stats.add_download(conn, n as u64);
        }
    };

    // M2: try_join! immediately cancels the sibling direction on transport error while still
    // allowing clean TCP half-close when one side returns Ok(()).
    tokio::select! {
        _ = conn.wait_closed() => Ok(()),
        res = async { tokio::try_join!(up_fut, down_fut) } => {
            res.map(|_| ())
        }
    }
}

const SNIFF_MAX_BYTES: usize = 8192;

fn looks_like_http_method_prefix(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    METHODS.iter().any(|m| {
        if buf.len() <= m.len() {
            m.starts_with(buf)
        } else {
            buf.starts_with(m)
        }
    })
}

/// Buffers the initial client handshake prefix for TLS SNI / HTTP Host sniffing.
///
/// Reassembles multi-segment PQ TLS 1.3 ClientHellos (up to 8 KiB) within `timeout`.
/// Returns `Ok(false)` if the client closed cleanly before sending any bytes.
async fn read_sniff_prefix<S: AsyncRead + Unpin>(
    client: &mut S,
    pre_buf: &mut Vec<u8>,
    timeout: Duration,
) -> Result<bool> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut chunk = vec![0u8; 2048];
    loop {
        if pre_buf.len() >= SNIFF_MAX_BYTES {
            break;
        }
        if !pre_buf.is_empty() {
            if pre_buf[0] == 0x16 {
                if pre_buf.len() >= 5 {
                    let rec_len = u16::from_be_bytes([pre_buf[3], pre_buf[4]]) as usize;
                    let target_len = 5usize.saturating_add(rec_len).min(SNIFF_MAX_BYTES);
                    if pre_buf.len() >= target_len {
                        break;
                    }
                }
            } else if looks_like_http_method_prefix(pre_buf) {
                if sniff_http_host(pre_buf).is_some()
                    || pre_buf.windows(4).any(|w| w == b"\r\n\r\n")
                {
                    break;
                }
            } else {
                // Non-TLS, non-HTTP payload: no reason to wait for more bytes.
                break;
            }
        }
        let now = tokio::time::Instant::now();
        let Some(rem) = deadline.checked_duration_since(now) else {
            break;
        };
        if rem.is_zero() {
            break;
        }
        let max_read = (SNIFF_MAX_BYTES - pre_buf.len()).min(chunk.len());
        match tokio::time::timeout(rem, client.read(&mut chunk[..max_read])).await {
            Ok(Ok(0)) => {
                if pre_buf.is_empty() {
                    return Ok(false);
                }
                break;
            }
            Ok(Ok(n)) => {
                pre_buf.extend_from_slice(&chunk[..n]);
            }
            Ok(Err(e)) => {
                if pre_buf.is_empty() {
                    return Err(e.into());
                }
                break;
            }
            Err(_) => break,
        }
    }
    Ok(true)
}

/// Extracts TLS ClientHello SNI hostname if `data` starts with a TLS Handshake ClientHello.
pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 43 || data[0] != 0x16 || data[5] != 0x01 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = (5 + rec_len).min(data.len());
    let mut pos = 5 + 4 + 2 + 32;
    if pos >= end {
        return None;
    }
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= end {
        return None;
    }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    let exts_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let exts_end = (pos + exts_len).min(end);
    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let elen = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > exts_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let sni = &data[pos..pos + elen];
            let list_len = u16::from_be_bytes([sni[0], sni[1]]) as usize;
            if list_len + 2 <= sni.len() && sni[2] == 0x00 {
                let hlen = u16::from_be_bytes([sni[3], sni[4]]) as usize;
                if 5 + hlen <= sni.len()
                    && let Ok(host) = std::str::from_utf8(&sni[5..5 + hlen])
                {
                    return validate_sniffed_hostname(host);
                }
            }
        }
        pos += elen;
    }
    None
}

/// Answers RFC 1035 TCP DNS (2-byte BE length-prefixed messages) via `DnsServer`.
async fn handle_hijacked_tcp_dns<S>(
    mut client: S,
    mut buf: Vec<u8>,
    dns: &DnsServer,
    client_ip: Option<std::net::IpAddr>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tmp = vec![0u8; 4096];
    loop {
        while buf.len() >= 2 {
            let msg_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if msg_len == 0 || msg_len > 4096 {
                return Ok(());
            }
            if buf.len() < 2 + msg_len {
                break;
            }
            let query = buf[2..2 + msg_len].to_vec();
            buf.drain(..2 + msg_len);
            if let Some(reply) = dns.handle_query_with_client(&query, client_ip).await
                && reply.len() <= u16::MAX as usize
            {
                let mut frame = Vec::with_capacity(2 + reply.len());
                frame.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                frame.extend_from_slice(&reply);
                tokio::time::timeout(Duration::from_secs(10), async {
                    client.write_all(&frame).await?;
                    client.flush().await
                })
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "hijacked TCP DNS write timeout")
                })??;
            }
        }
        match tokio::time::timeout(Duration::from_secs(10), client.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => return Ok(()),
            Ok(Ok(n)) => {
                if buf.len() + n > 8192 {
                    return Ok(());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Err(e)) => return Err(e.into()),
        }
    }
}

/// Validates a sniffed hostname so empty strings, >255-byte strings, control/whitespace/URI bytes,
/// and IPv4/IPv6 literals (including trailing-dot IPv4) never pollute `TargetAddr::Domain` when
/// `sniff_override_destination` is enabled.
fn validate_sniffed_hostname(raw: &str) -> Option<String> {
    let no_dot = raw.trim_end_matches('.');
    if no_dot.is_empty() || no_dot.len() > 255 {
        return None;
    }
    if !no_dot
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    if no_dot.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(no_dot.to_ascii_lowercase())
}

/// Extracts HTTP/1.x `Host:` header value if `data` begins with an HTTP method.
/// Scans only the header section (up to `\r\n\r\n`) at byte level so binary POST/PUT bodies
/// inside the initial peek buffer never break UTF-8 decoding.
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    let methods: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    if !methods.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let header_bytes = match data.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(end) => &data[..end],
        None => data,
    };
    let mut lines = header_bytes.split(|&b| b == b'\n');
    lines.next()?;
    for raw_line in lines {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':')
            && line[..colon].eq_ignore_ascii_case(b"host")
            && let Ok(val) = std::str::from_utf8(&line[colon + 1..])
        {
            let host = val.trim_matches([' ', '\t']);
            // Bracketed or unbracketed IPv6 literal (`[2001:db8::1]` or `2001:db8::1`) is not a domain.
            if host.starts_with('[') || host.bytes().filter(|&b| b == b':').count() > 1 {
                return None;
            }
            let clean = match host.rsplit_once(':') {
                Some((h, p)) => {
                    if p.is_empty()
                        || !p.bytes().all(|b| b.is_ascii_digit())
                        || !p.parse::<u16>().is_ok_and(|port| port != 0)
                    {
                        return None;
                    }
                    h
                }
                None => host,
            };
            return validate_sniffed_hostname(clean);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniff_http_host_handles_binary_post_body() {
        let mut req =
            b"POST /upload HTTP/1.1\r\nHost: api.example.com:8080\r\nContent-Length: 4\r\n\r\n"
                .to_vec();
        req.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x80]); // non-UTF-8 binary body
        assert_eq!(sniff_http_host(&req).as_deref(), Some("api.example.com"));

        // L2: Reject bracketed IPv6, IPv4 literals, empty, and >255-byte hostnames
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: 1.2.3.4:80\r\n\r\n"),
            None
        );
        let long_host = format!("GET / HTTP/1.1\r\nHost: {}.com\r\n\r\n", "a".repeat(256));
        assert_eq!(sniff_http_host(long_host.as_bytes()), None);

        // Trailing-dot IP literals, unbracketed IPv6, and invalid port/colon characters must be rejected.
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: 192.168.90.1.\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: 2001:db8::1\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: example.com:99999\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: example.com:+80\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: example.com:0\r\n\r\n"),
            None
        );
        assert_eq!(
            sniff_http_host(b"GET / HTTP/1.1\r\nHost: example.com :80\r\n\r\n"),
            None
        );
        assert_eq!(validate_sniffed_hostname("192.168.90.1."), None);
        assert_eq!(validate_sniffed_hostname("evil.com:443"), None);
        assert_eq!(validate_sniffed_hostname(" allowed.example "), None);
        assert_eq!(
            validate_sniffed_hostname("Example.COM."),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn canonicalize_inbound_target_normalizes_ip_literals_and_rejects_malformed() {
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("192.168.90.1.".into(), 80)).unwrap(),
            TargetAddr::Ip("192.168.90.1:80".parse().unwrap())
        );
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("127.0.0.1".into(), 443)).unwrap(),
            TargetAddr::Ip("127.0.0.1:443".parse().unwrap())
        );
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("[::1]".into(), 8080)).unwrap(),
            TargetAddr::Ip("[::1]:8080".parse().unwrap())
        );
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("[::ffff:192.168.90.1]".into(), 80))
                .unwrap(),
            TargetAddr::Ip("192.168.90.1:80".parse().unwrap())
        );
        assert_eq!(
            canonicalize_inbound_target(TargetAddr::Domain("Example.COM.".into(), 443)).unwrap(),
            TargetAddr::Domain("example.com".into(), 443)
        );
        assert!(canonicalize_inbound_target(TargetAddr::Domain("...".into(), 80)).is_err());
        assert!(canonicalize_inbound_target(TargetAddr::Domain("a@b.com".into(), 80)).is_err());
        assert!(canonicalize_inbound_target(TargetAddr::Domain("a.com:443".into(), 80)).is_err());
        assert!(
            canonicalize_inbound_target(TargetAddr::Domain("\r\nexample.com".into(), 80)).is_err()
        );
        assert!(
            canonicalize_inbound_target(TargetAddr::Domain(" example.com ".into(), 80)).is_err()
        );
    }

    #[tokio::test]
    async fn read_sniff_prefix_reassembles_multi_segment_pq_client_hello() {
        // Build a synthetic ~2100-byte PQ TLS 1.3 ClientHello where SNI sits past 1460 bytes.
        let sni_host = b"pq.example.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        let sni_body_len = 2 + 1 + 2 + sni_host.len();
        sni_ext.extend_from_slice(&(sni_body_len as u16).to_be_bytes());
        sni_ext.extend_from_slice(&((1 + 2 + sni_host.len()) as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_host);

        // Large fake key_share extension (~1800 bytes) before SNI so SNI is in TCP segment 2.
        let mut ks_ext = Vec::new();
        ks_ext.extend_from_slice(&0x0033u16.to_be_bytes());
        ks_ext.extend_from_slice(&1800u16.to_be_bytes());
        ks_ext.resize(ks_ext.len() + 1800, 0xAB);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1); // comp_methods_len
        body.push(0);
        let exts_len = ks_ext.len() + sni_ext.len();
        body.extend_from_slice(&(exts_len as u16).to_be_bytes());
        body.extend_from_slice(&ks_ext);
        body.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let blen = body.len();
        hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        assert!(rec.len() > 1800);

        let (mut cli_wr, mut srv_rd) = tokio::io::duplex(4096);
        let rec_clone = rec.clone();
        let sender = tokio::spawn(async move {
            cli_wr.write_all(&rec_clone[..1400]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            cli_wr.write_all(&rec_clone[1400..]).await.unwrap();
        });

        let mut pre_buf = Vec::new();
        let alive = read_sniff_prefix(&mut srv_rd, &mut pre_buf, Duration::from_secs(2))
            .await
            .unwrap();
        sender.await.unwrap();
        assert!(alive);
        assert_eq!(pre_buf.len(), rec.len());
        assert_eq!(sniff_tls_sni(&pre_buf).as_deref(), Some("pq.example.com"));
    }

    #[tokio::test]
    async fn read_sniff_prefix_returns_false_on_immediate_eof() {
        let (cli_wr, mut srv_rd) = tokio::io::duplex(64);
        drop(cli_wr);
        let mut pre_buf = Vec::new();
        let alive = read_sniff_prefix(&mut srv_rd, &mut pre_buf, Duration::from_millis(200))
            .await
            .unwrap();
        assert!(!alive);
        assert!(pre_buf.is_empty());
    }

    #[tokio::test]
    async fn read_sniff_prefix_does_not_drop_bytes_straddling_cap() {
        // Oversized TLS record (> SNIFF_MAX_BYTES = 8192) split so the final read straddles 8192.
        let rec_body_len: usize = 9500;
        let mut full = Vec::with_capacity(5 + rec_body_len);
        full.extend_from_slice(&[
            0x16,
            0x03,
            0x01,
            (rec_body_len >> 8) as u8,
            (rec_body_len & 0xff) as u8,
        ]);
        for i in 0..rec_body_len {
            full.push((i % 251) as u8);
        }

        let (mut cli_wr, mut srv_rd) = tokio::io::duplex(16 * 1024);
        let full_c = full.clone();
        let writer = tokio::spawn(async move {
            // 7000 bytes first (< 8192), then remaining 2505 bytes in one write (straddles 8192).
            cli_wr.write_all(&full_c[..7000]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            cli_wr.write_all(&full_c[7000..]).await.unwrap();
            cli_wr.shutdown().await.unwrap();
        });

        let mut pre_buf = Vec::new();
        let alive = read_sniff_prefix(&mut srv_rd, &mut pre_buf, Duration::from_millis(500))
            .await
            .unwrap();
        assert!(alive);
        assert_eq!(pre_buf.len(), SNIFF_MAX_BYTES);

        let mut rest = Vec::new();
        srv_rd.read_to_end(&mut rest).await.unwrap();
        writer.await.unwrap();

        let mut reassembled = pre_buf;
        reassembled.extend_from_slice(&rest);
        assert_eq!(reassembled, full);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn splice_tcp_bidirectional_transfers_payload_and_half_closes() {
        use tokio::net::TcpListener;

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut s, _) = echo_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_listener.local_addr().unwrap();
        let stats = StatsRegistry::new();
        let stats_c = Arc::clone(&stats);
        let relay_task = tokio::spawn(async move {
            #[allow(unused_imports)]
            use awgm_proto::AsyncReadWrite;
            let (cli, _) = front_listener.accept().await.unwrap();
            let up = TcpStream::connect(echo_addr).await.unwrap();
            // Verify `as_ref().as_any()` downcasts cleanly even with `AsyncReadWrite` in scope!
            let boxed: ProxyStream = Box::new(up);
            assert!(boxed.as_ref().as_any().is::<TcpStream>());
            let u_tcp = boxed.as_ref().as_any().downcast_ref::<TcpStream>().unwrap();
            let (up_pipe, down_pipe) = PipePair::new_pair().unwrap();
            let conn = stats_c.register(
                ConnectionMeta {
                    network: "tcp".into(),
                    conn_type: "test".into(),
                    source_ip: "127.0.0.1".into(),
                    source_port: "1".into(),
                    destination_ip: "127.0.0.1".into(),
                    destination_port: echo_addr.port().to_string(),
                    host: String::new(),
                },
                vec!["direct".into()],
                "Match".into(),
                String::new(),
            );
            splice_bidirectional_tracked(&cli, u_tcp, up_pipe, down_pipe, &stats_c, &conn)
                .await
                .map_err(|_| io::Error::other("splice failed"))
                .unwrap();
            stats_c.unregister(conn.id);
        });

        let client = TcpStream::connect(front_addr).await.unwrap();
        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let payload_clone = payload.clone();
        let (mut rd, mut wr) = client.into_split();
        let writer = tokio::spawn(async move {
            wr.write_all(&payload_clone).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut echoed = Vec::new();
        rd.read_to_end(&mut echoed).await.unwrap();
        writer.await.unwrap();
        relay_task.await.unwrap();
        echo_task.await.unwrap();
        assert_eq!(echoed, payload);
    }
}
