use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use portable_atomic::AtomicU64;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc};

use awgm_proto::config::InboundConfig;
use awgm_proto::{Network, TargetAddr};
use awgm_router::{MatchContext, RouteAction};

use crate::relay::{
    InboundRuntime, is_self_listen_target, normalize_sockaddr, parse_listen_addr, relay_tcp,
};

#[cfg(target_pointer_width = "32")]
const MAX_TPROXY_TCP_CONNS: usize = 256;
#[cfg(not(target_pointer_width = "32"))]
const MAX_TPROXY_TCP_CONNS: usize = 2048;
#[cfg(target_pointer_width = "32")]
const MAX_TPROXY_UDP_SESSIONS: usize = 256;
#[cfg(not(target_pointer_width = "32"))]
const MAX_TPROXY_UDP_SESSIONS: usize = 512;
#[cfg(target_pointer_width = "32")]
const TPROXY_UDP_CHAN_CAP: usize = 16;
#[cfg(not(target_pointer_width = "32"))]
const TPROXY_UDP_CHAN_CAP: usize = 32;
#[cfg(target_pointer_width = "32")]
const TPROXY_UDP_BUF_SIZE: usize = 4096;
#[cfg(not(target_pointer_width = "32"))]
const TPROXY_UDP_BUF_SIZE: usize = 8192;
const TPROXY_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(target_os = "linux")]
const TPROXY_UDP_SEND_TIMEOUT: Duration = Duration::from_secs(10);

fn parse_inbound_udp_timeout(raw: Option<&str>) -> Duration {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return TPROXY_UDP_IDLE_TIMEOUT;
    };
    let parsed = if let Some(v) = s.strip_suffix("ms") {
        v.trim().parse::<u64>().ok().map(Duration::from_millis)
    } else if let Some(v) = s.strip_suffix('s') {
        v.trim().parse::<u64>().ok().map(Duration::from_secs)
    } else if let Some(v) = s.strip_suffix('m') {
        v.trim()
            .parse::<u64>()
            .ok()
            .map(|m| Duration::from_secs(m.saturating_mul(60)))
    } else if let Some(v) = s.strip_suffix('h') {
        v.trim()
            .parse::<u64>()
            .ok()
            .map(|h| Duration::from_secs(h.saturating_mul(3600)))
    } else {
        s.parse::<u64>().ok().map(Duration::from_secs)
    };
    parsed
        .unwrap_or(TPROXY_UDP_IDLE_TIMEOUT)
        .clamp(Duration::from_secs(10), Duration::from_secs(1800))
}
#[cfg(target_os = "linux")]
const TPROXY_UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// `true` when `orig_dst` is the TPROXY listener itself (a client connecting straight to the
/// router's tproxy port, or a rule without a local-address bypass). Relaying such traffic dials
/// the listener again and recurses until FDs/ports are exhausted.
fn is_tproxy_self_target(orig_dst: SocketAddr, bind_addr: SocketAddr) -> bool {
    is_self_listen_target(orig_dst, bind_addr)
}

pub(crate) struct BoundTproxy {
    bind_addr: SocketAddr,
    tcp: Option<TcpListener>,
    udp: Option<UdpSocket>,
}

pub(crate) fn bind_tproxy_inbound(cfg: &InboundConfig, rt: &InboundRuntime) -> Result<BoundTproxy> {
    let host = cfg
        .listen
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("0.0.0.0");
    let port = cfg
        .listen_port
        .ok_or_else(|| anyhow::anyhow!("tproxy inbound '{}' missing listen_port", cfg.tag))?;
    let bind_addr = parse_listen_addr(host, port)?;

    let net = cfg
        .network
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let want_tcp = net.is_empty() || net.contains("tcp");
    let want_udp = net.is_empty() || net.contains("udp");

    if !want_tcp && !want_udp {
        bail!(
            "tproxy inbound '{}': invalid network filter '{}' (expected tcp, udp, or empty)",
            cfg.tag,
            net
        );
    }

    let reply_mark = cfg.routing_mark.or_else(|| rt.router.default_mark());
    let tcp = if want_tcp {
        Some(bind_tproxy_tcp_listener(bind_addr, reply_mark)?)
    } else {
        None
    };
    let udp = if want_udp {
        Some(bind_tproxy_udp_listener(bind_addr)?)
    } else {
        None
    };

    Ok(BoundTproxy {
        bind_addr,
        tcp,
        udp,
    })
}

pub async fn run_tproxy_inbound(cfg: InboundConfig, rt: Arc<InboundRuntime>) -> Result<()> {
    let bound = bind_tproxy_inbound(&cfg, &rt)?;
    serve_bound_tproxy(bound, cfg, rt).await
}

pub(crate) async fn serve_bound_tproxy(
    bound: BoundTproxy,
    cfg: InboundConfig,
    rt: Arc<InboundRuntime>,
) -> Result<()> {
    let cfg = Arc::new(cfg);
    match (bound.tcp, bound.udp) {
        (Some(tcp), Some(udp)) => {
            tokio::try_join!(
                serve_tproxy_tcp(bound.bind_addr, tcp, Arc::clone(&cfg), Arc::clone(&rt)),
                serve_tproxy_udp(bound.bind_addr, udp, cfg, rt),
            )?;
            Ok(())
        }
        (Some(tcp), None) => serve_tproxy_tcp(bound.bind_addr, tcp, cfg, rt).await,
        (None, Some(udp)) => serve_tproxy_udp(bound.bind_addr, udp, cfg, rt).await,
        (None, None) => unreachable!(),
    }
}

fn bind_tproxy_tcp_listener(
    bind_addr: SocketAddr,
    #[allow(unused_variables)] reply_mark: Option<u32>,
) -> Result<TcpListener> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    if let Some(m) = reply_mark
        && m != 0
    {
        sock.set_mark(m)?;
    }
    set_ip_transparent(&sock, bind_addr.is_ipv6())?;
    sock.bind(&bind_addr.into())?;
    sock.listen(1024)?;

    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

async fn serve_tproxy_tcp(
    bind_addr: SocketAddr,
    listener: TcpListener,
    cfg: Arc<InboundConfig>,
    rt: Arc<InboundRuntime>,
) -> Result<()> {
    log::info!(
        "TPROXY TCP inbound '{}' listening on {}",
        cfg.tag,
        bind_addr
    );

    let conn_sem = Arc::new(Semaphore::new(MAX_TPROXY_TCP_CONNS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => match e.kind() {
                io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset => continue,
                _ => {
                    log::debug!("TPROXY TCP '{}' accept error: {e}", cfg.tag);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let orig_dst = match stream.local_addr() {
            Ok(addr) => normalize_sockaddr(addr),
            Err(e) => {
                log::debug!("TPROXY TCP '{}' local_addr error for {peer}: {e}", cfg.tag);
                continue;
            }
        };
        if is_tproxy_self_target(orig_dst, bind_addr) {
            log::debug!(
                "TPROXY TCP '{}' dropped self-loop {peer} -> {orig_dst}",
                cfg.tag
            );
            continue;
        }
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        tokio::spawn(async move {
            let _permit = permit;
            let target = TargetAddr::Ip(orig_dst);
            if let Err(e) = relay_tcp(
                rt_c,
                &cfg_c.tag,
                "tproxy",
                peer,
                stream,
                target,
                None,
                cfg_c.sniff,
                cfg_c.sniff_override_destination,
            )
            .await
            {
                log::debug!("tproxy {} -> {} error: {e:#}", peer, orig_dst);
            }
        });
    }
}

#[cfg(target_os = "linux")]
fn bind_tproxy_udp_listener(bind_addr: SocketAddr) -> Result<UdpSocket> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    // Do NOT set SO_REUSEPORT: on Linux <4.19.79 (e.g. Keenetic Linux 4.9), SO_REUSEPORT
    // groups trigger hash-based socket selection ignoring 4-tuple connect() bindings.
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    set_ip_transparent(&sock, bind_addr.is_ipv6())?;
    set_recv_orig_dst_addr(&sock, bind_addr.is_ipv6())?;
    if bind_addr.is_ipv6() && bind_addr.ip().is_unspecified() {
        // Best-effort enable IPv4 transparent + origdst on dual-stack `[::]` socket.
        let _ = set_ip_transparent(&sock, false);
        let _ = set_recv_orig_dst_addr(&sock, false);
    }
    sock.bind(&bind_addr.into())?;

    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

#[cfg(not(target_os = "linux"))]
fn bind_tproxy_udp_listener(_bind_addr: SocketAddr) -> Result<UdpSocket> {
    bail!("TPROXY UDP is only supported on Linux")
}

#[cfg(target_os = "linux")]
struct AbortOnDrop(tokio::task::JoinHandle<()>);

#[cfg(target_os = "linux")]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(target_os = "linux")]
struct TproxyUdpSession {
    tx: mpsc::Sender<Vec<u8>>,
    /// Dropped on eviction/shutdown to immediately cancel the spawned session task across
    /// `dial_udp`, `handle_query_with_client`, and `send_to`.
    _evict_tx: tokio::sync::oneshot::Sender<()>,
    /// Seconds elapsed since `serve_tproxy_udp` start, shared with the spawned session task
    /// so packets arriving directly via connected `reply_sock` or downstream replies keep the session alive.
    last_active_secs: Arc<AtomicU64>,
}

#[cfg(target_os = "linux")]
async fn serve_tproxy_udp(
    bind_addr: SocketAddr,
    listener: UdpSocket,
    cfg: Arc<InboundConfig>,
    rt: Arc<InboundRuntime>,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    use tokio::io::Interest;

    let reply_mark = cfg.routing_mark.or_else(|| rt.router.default_mark());
    log::info!(
        "TPROXY UDP inbound '{}' listening on {} (reply_mark={:?})",
        cfg.tag,
        bind_addr,
        reply_mark
    );

    let mut sessions: HashMap<(SocketAddr, SocketAddr), TproxyUdpSession> = HashMap::new();
    let session_sem = Arc::new(Semaphore::new(MAX_TPROXY_UDP_SESSIONS));
    let start_instant = Instant::now();
    let mut last_sweep = Instant::now();
    let mut buf = vec![0u8; TPROXY_UDP_BUF_SIZE];
    let udp_idle_timeout = parse_inbound_udp_timeout(cfg.udp_timeout.as_deref());
    let idle_secs = udp_idle_timeout.as_secs();

    loop {
        let (n, peer, orig_dst) = loop {
            listener.readable().await?;
            match listener.try_io(Interest::READABLE, || {
                recv_tproxy_udp(listener.as_raw_fd(), &mut buf)
            }) {
                Ok(v) => break v,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::InvalidData
                    ) =>
                {
                    continue;
                }
                Err(e) if e.raw_os_error() == Some(libc::EBADF) => {
                    return Err(e).context("tproxy udp listener fd closed");
                }
                Err(e) => {
                    log::debug!("tproxy udp recvmsg error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            }
        };

        let peer = normalize_sockaddr(peer);
        let orig_dst = normalize_sockaddr(orig_dst);
        if peer.is_ipv6() != orig_dst.is_ipv6() {
            continue;
        }
        if is_tproxy_self_target(orig_dst, bind_addr) {
            log::debug!("tproxy udp dropped self-loop {peer} -> {orig_dst}");
            continue;
        }
        let payload = buf[..n].to_vec();
        let key = (peer, orig_dst);
        let now_secs = start_instant.elapsed().as_secs();

        if last_sweep.elapsed() >= Duration::from_secs(10) {
            sessions.retain(|_, s| {
                !s.tx.is_closed()
                    && now_secs.saturating_sub(s.last_active_secs.load(Ordering::Relaxed))
                        < idle_secs
            });
            last_sweep = Instant::now();
        }

        if let Some(entry) = sessions.get_mut(&key) {
            if !entry.tx.is_closed() {
                entry.last_active_secs.store(now_secs, Ordering::Relaxed);
                let _ = entry.tx.try_send(payload);
                continue;
            }
            sessions.remove(&key);
        }

        // Route synchronously BEFORE evicting live sessions or spawning tasks so rejected
        // (e.g. QUIC UDP/443) or unsupported flows never churn the NAT table or allocate tasks.
        let target = TargetAddr::Ip(orig_dst);
        let dec = rt.router.route(&MatchContext {
            inbound: cfg.tag.clone(),
            network: Network::Udp,
            source_ip: Some(peer.ip()),
            target: target.clone(),
            protocol: None,
            sniffed_domain: None,
        });
        let resolved_ob = match dec.action {
            RouteAction::Reject => continue,
            RouteAction::HijackDns => {
                if rt.dns.is_none() {
                    continue;
                }
                None
            }
            RouteAction::Route => {
                let Some(ob) = rt.outbounds.get(&dec.outbound) else {
                    continue;
                };
                if !ob.supports_udp() {
                    continue;
                }
                Some(ob)
            }
        };

        // Reap finished/idle sessions and acquire a hard concurrency permit.
        let permit = match session_sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                let before_len = sessions.len();
                sessions.retain(|_, s| {
                    !s.tx.is_closed()
                        && now_secs.saturating_sub(s.last_active_secs.load(Ordering::Relaxed))
                            < idle_secs
                });
                let mut evicted_any = sessions.len() < before_len;
                if let Ok(p) = session_sem.clone().try_acquire_owned() {
                    p
                } else {
                    // Only evict one oldest live entry when no eviction is already in flight
                    // (`sessions.len() >= MAX_TPROXY_UDP_SESSIONS`), preventing a queued burst
                    // from wiping out the entire NAT table before unwinding tasks release permits.
                    if sessions.len() >= MAX_TPROXY_UDP_SESSIONS
                        && let Some(oldest_key) = sessions
                            .iter()
                            .min_by_key(|(_, v)| v.last_active_secs.load(Ordering::Relaxed))
                            .map(|(k, _)| *k)
                    {
                        sessions.remove(&oldest_key);
                        evicted_any = true;
                    }
                    if evicted_any {
                        tokio::task::yield_now().await;
                    }
                    let Ok(p) = session_sem.clone().try_acquire_owned() else {
                        // An evicted task is still unwinding; drop this packet rather than
                        // evicting additional live sessions or exceeding MAX_TPROXY_UDP_SESSIONS.
                        continue;
                    };
                    p
                }
            }
        };

        if sessions.len() >= MAX_TPROXY_UDP_SESSIONS {
            sessions.retain(|_, s| {
                !s.tx.is_closed()
                    && now_secs.saturating_sub(s.last_active_secs.load(Ordering::Relaxed))
                        < idle_secs
            });
            if sessions.len() >= MAX_TPROXY_UDP_SESSIONS
                && let Some(oldest_key) = sessions
                    .iter()
                    .min_by_key(|(_, v)| v.last_active_secs.load(Ordering::Relaxed))
                    .map(|(k, _)| *k)
            {
                sessions.remove(&oldest_key);
            }
        }

        let (tx, rx) = mpsc::channel::<Vec<u8>>(TPROXY_UDP_CHAN_CAP);
        let (evict_tx, evict_rx) = tokio::sync::oneshot::channel::<()>();
        let _ = tx.try_send(payload);
        let last_active_secs = Arc::new(AtomicU64::new(now_secs));
        sessions.insert(
            key,
            TproxyUdpSession {
                tx,
                _evict_tx: evict_tx,
                last_active_secs: Arc::clone(&last_active_secs),
            },
        );

        let rt_c = Arc::clone(&rt);
        let dial_target = dec
            .resolved_domain
            .map(|d| TargetAddr::Domain(d, orig_dst.port()))
            .unwrap_or(target);
        tokio::spawn(async move {
            let _permit = permit;
            let mut rx = rx;
            let mut evict_rx = evict_rx;
            if dec.action == RouteAction::HijackDns {
                let Some(dns) = &rt_c.dns else {
                    return;
                };
                let reply_sock = tokio::select! {
                    biased;
                    _ = &mut evict_rx => return,
                    res = bind_tproxy_reply_socket(orig_dst, peer, reply_mark) => match res {
                        Ok(s) => s,
                        Err(e) => {
                            log::debug!(
                                "tproxy udp bind DNS reply socket {orig_dst} -> {peer} failed: {e:#}"
                            );
                            return;
                        }
                    }
                };
                let mut direct_buf = vec![0u8; TPROXY_UDP_BUF_SIZE];
                let dns_deadline = tokio::time::sleep(Duration::from_secs(10));
                tokio::pin!(dns_deadline);
                loop {
                    let pkt = tokio::select! {
                        biased;
                        _ = &mut evict_rx => break,
                        _ = &mut dns_deadline => break,
                        res = rx.recv() => {
                            match res {
                                Some(d) => d,
                                None => break,
                            }
                        }
                        res = recv_reply_sock_checked(&reply_sock, &mut direct_buf, peer) => {
                            match res {
                                Ok(Some(rn)) => direct_buf[..rn].to_vec(),
                                Ok(None) => continue,
                                Err(_) => break,
                            }
                        }
                    };
                    last_active_secs.store(start_instant.elapsed().as_secs(), Ordering::Relaxed);
                    dns_deadline
                        .as_mut()
                        .reset(tokio::time::Instant::now() + Duration::from_secs(10));
                    let reply_opt = tokio::select! {
                        biased;
                        _ = &mut evict_rx => break,
                        r = dns.handle_query_with_client(&pkt, Some(peer.ip())) => r,
                    };
                    if let Some(reply) = reply_opt {
                        let wire = awgm_router::dns::truncate_dns_reply_for_udp(&pkt, &reply);
                        if reply_sock.send(&wire).await.is_err() {
                            break;
                        }
                    }
                }
                return;
            }

            let Some(ob) = resolved_ob else {
                return;
            };
            // Bound the upstream dial and abort immediately if evicted.
            let dial_res = tokio::select! {
                biased;
                _ = &mut evict_rx => return,
                r = tokio::time::timeout(
                    TPROXY_UDP_DIAL_TIMEOUT,
                    awgm_proto::scope_client_ip(peer.ip(), ob.dial_udp(&dial_target)),
                ) => r,
            };
            let Ok(Ok(pkt_stream)) = dial_res else {
                return;
            };

            // Bind the transparent reply socket only after the upstream exists.
            let reply_sock = tokio::select! {
                biased;
                _ = &mut evict_rx => return,
                res = bind_tproxy_reply_socket(orig_dst, peer, reply_mark) => match res {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        log::debug!(
                            "tproxy udp bind reply socket {orig_dst} -> {peer} failed: {e:#}"
                        );
                        return;
                    }
                }
            };
            let pkt_arc = Arc::new(pkt_stream);
            let pkt_rx = Arc::clone(&pkt_arc);
            let reply_rx = Arc::clone(&reply_sock);
            let expected_target = dial_target.clone();
            let (down_act_tx, mut down_act_rx) = mpsc::channel::<()>(8);

            let mut rx_task = AbortOnDrop(tokio::spawn(async move {
                let mut rbuf = vec![0u8; TPROXY_UDP_BUF_SIZE];
                while let Ok((rn, from_addr)) = pkt_rx.recv_from(&mut rbuf).await {
                    if !sender_matches_expected(&expected_target, &from_addr) {
                        continue;
                    }
                    let _ = down_act_tx.try_send(());
                    if reply_rx.send(&rbuf[..rn]).await.is_err() {
                        break;
                    }
                }
            }));

            // Poll BOTH the listener channel (`rx`) and the 4-tuple connected transparent `reply_sock`
            // so packets diverted directly to `reply_sock` under Linux `-m socket` / `DIVERT` rules
            // are forwarded seamlessly without blackholing or stealing other clients' flows.
            let mut direct_buf = vec![0u8; TPROXY_UDP_BUF_SIZE];
            let deadline = tokio::time::sleep(udp_idle_timeout);
            tokio::pin!(deadline);

            loop {
                tokio::select! {
                    biased;
                    _ = &mut evict_rx => break,
                    _ = &mut rx_task.0 => break,
                    _ = &mut deadline => break,
                    act = down_act_rx.recv() => {
                        if act.is_none() {
                            break;
                        }
                        last_active_secs.store(start_instant.elapsed().as_secs(), Ordering::Relaxed);
                        deadline.as_mut().reset(tokio::time::Instant::now() + udp_idle_timeout);
                    }
                    res = rx.recv() => {
                        let Some(data) = res else {
                            break;
                        };
                        last_active_secs.store(start_instant.elapsed().as_secs(), Ordering::Relaxed);
                        deadline.as_mut().reset(tokio::time::Instant::now() + udp_idle_timeout);
                        let sent = tokio::select! {
                            biased;
                            _ = &mut evict_rx => false,
                            r = tokio::time::timeout(
                                TPROXY_UDP_SEND_TIMEOUT,
                                pkt_arc.send_to(&data, &dial_target)
                            ) => matches!(r, Ok(Ok(_))),
                        };
                        if !sent {
                            break;
                        }
                    }
                    res = recv_reply_sock_checked(&reply_sock, &mut direct_buf, peer) => {
                        let rn = match res {
                            Ok(Some(n)) => n,
                            Ok(None) => continue,
                            Err(_) => break,
                        };
                        last_active_secs.store(start_instant.elapsed().as_secs(), Ordering::Relaxed);
                        deadline.as_mut().reset(tokio::time::Instant::now() + udp_idle_timeout);
                        let sent = tokio::select! {
                            biased;
                            _ = &mut evict_rx => false,
                            r = tokio::time::timeout(
                                TPROXY_UDP_SEND_TIMEOUT,
                                pkt_arc.send_to(&direct_buf[..rn], &dial_target)
                            ) => matches!(r, Ok(Ok(_))),
                        };
                        if !sent {
                            break;
                        }
                    }
                }
            }
            drop(rx_task);
        });
    }
}

#[cfg(not(target_os = "linux"))]
async fn serve_tproxy_udp(
    _bind_addr: SocketAddr,
    _listener: UdpSocket,
    _cfg: Arc<InboundConfig>,
    _rt: Arc<InboundRuntime>,
) -> Result<()> {
    bail!("TPROXY UDP is only supported on Linux")
}

#[cfg(any(target_os = "linux", test))]
fn sender_matches_expected(expected: &TargetAddr, from: &TargetAddr) -> bool {
    match expected {
        TargetAddr::Ip(exp) => match from {
            TargetAddr::Ip(got) => normalize_sockaddr(*got) == normalize_sockaddr(*exp),
            TargetAddr::Domain(_, p) => *p == exp.port(),
        },
        TargetAddr::Domain(exp_d, exp_p) => match from {
            TargetAddr::Domain(got_d, p) => *p == *exp_p && got_d.eq_ignore_ascii_case(exp_d),
            TargetAddr::Ip(got) => got.port() == *exp_p,
        },
    }
}

#[cfg(target_os = "linux")]
async fn bind_tproxy_reply_socket(
    orig_dst: SocketAddr,
    peer: SocketAddr,
    routing_mark: Option<u32>,
) -> Result<UdpSocket> {
    let domain = if orig_dst.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    // Do NOT set SO_REUSEPORT: on Linux <4.19.79 (including Keenetic Linux 4.9), SO_REUSEPORT
    // hashes across all sockets bound to `orig_dst` and delivers packets to the wrong client's
    // connected `reply_sock` (Kernel Bugzilla #200755). SO_REUSEADDR alone permits sharing `orig_dst`.
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    if orig_dst.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    if let Some(m) = routing_mark
        && m != 0
    {
        sock.set_mark(m)?;
    }
    set_ip_transparent(&sock, orig_dst.is_ipv6())?;
    sock.bind(&orig_dst.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    let udp = UdpSocket::from_std(std_udp)?;
    // Connect to the exact client 4-tuple so Linux `-m socket` / `DIVERT` matches only this flow.
    udp.connect(peer).await?;
    Ok(udp)
}

#[cfg(target_os = "linux")]
#[repr(C, align(16))]
struct AlignedCmsgBuf([u8; 256]);

#[cfg(target_os = "linux")]
fn recv_tproxy_udp(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, SocketAddr)> {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::read_unaligned;

    let mut name: libc::sockaddr_storage = unsafe { zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 256]);
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_name = (&mut name as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.0.len() as _;

    let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT | libc::MSG_TRUNC) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    if (msg.msg_flags & libc::MSG_TRUNC) != 0 || (rc as usize) > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized truncated TPROXY UDP datagram",
        ));
    }

    let peer = sockaddr_storage_to_std(&name, msg.msg_namelen)?;

    let mut orig_dst: Option<SocketAddr> = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let hdr = read_unaligned(cmsg);
            let data = libc::CMSG_DATA(cmsg);
            if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == libc::IP_ORIGDSTADDR {
                let min_len = libc::CMSG_LEN(size_of::<libc::sockaddr_in>() as u32) as usize;
                if (hdr.cmsg_len as usize) >= min_len {
                    let sin = read_unaligned(data.cast::<libc::sockaddr_in>());
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let port = u16::from_be(sin.sin_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V4(ip), port));
                    break;
                }
            } else if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == libc::IPV6_ORIGDSTADDR {
                let min_len = libc::CMSG_LEN(size_of::<libc::sockaddr_in6>() as u32) as usize;
                if (hdr.cmsg_len as usize) >= min_len {
                    let sin6 = read_unaligned(data.cast::<libc::sockaddr_in6>());
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let port = u16::from_be(sin6.sin6_port);
                    orig_dst = Some(SocketAddr::new(IpAddr::V6(ip), port));
                    break;
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    let orig_dst = orig_dst.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing IP_ORIGDSTADDR / IPV6_ORIGDSTADDR control message",
        )
    })?;
    Ok((rc as usize, peer, orig_dst))
}

#[cfg(target_os = "linux")]
fn recvfrom_checked(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, bool)> {
    use std::mem::{size_of, zeroed};

    let mut name: libc::sockaddr_storage = unsafe { zeroed() };
    let mut namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            (&mut name as *mut libc::sockaddr_storage).cast(),
            &mut namelen,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let from = sockaddr_storage_to_std(&name, namelen)?;
    let raw_len = rc as usize;
    let truncated = raw_len > buf.len();
    Ok((raw_len.min(buf.len()), from, truncated))
}

/// Cancel-safe read from a connected TPROXY `reply_sock` that verifies the sender matches
/// `expected_peer` (eliminating `bind()`->`connect()` race stray packets) and drops any
/// `MSG_TRUNC`-truncated datagrams rather than forwarding corrupted bytes.
#[cfg(target_os = "linux")]
async fn recv_reply_sock_checked(
    sock: &UdpSocket,
    buf: &mut [u8],
    expected_peer: SocketAddr,
) -> std::io::Result<Option<usize>> {
    use std::os::unix::io::AsRawFd;
    use tokio::io::Interest;

    loop {
        sock.readable().await?;
        match sock.try_io(Interest::READABLE, || {
            recvfrom_checked(sock.as_raw_fd(), buf)
        }) {
            Ok((n, from, truncated)) => {
                if truncated || n == 0 || normalize_sockaddr(from) != expected_peer {
                    return Ok(None);
                }
                return Ok(Some(n));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(target_os = "linux")]
fn sockaddr_storage_to_std(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> std::io::Result<SocketAddr> {
    use std::io;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::read_unaligned;

    let fam = storage.ss_family as libc::c_int;
    if fam == libc::AF_INET && (len as usize) >= size_of::<libc::sockaddr_in>() {
        let sin = unsafe {
            read_unaligned((storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>())
        };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        let port = u16::from_be(sin.sin_port);
        Ok(SocketAddr::new(IpAddr::V4(ip), port))
    } else if fam == libc::AF_INET6 && (len as usize) >= size_of::<libc::sockaddr_in6>() {
        let sin6 = unsafe {
            read_unaligned((storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>())
        };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Ok(SocketAddr::new(IpAddr::V6(ip), port))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported sockaddr family {fam}"),
        ))
    }
}

#[cfg(target_os = "linux")]
fn set_ip_transparent(sock: &Socket, ipv6: bool) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let opt: libc::c_int = 1;
    let (level, name) = if ipv6 {
        (libc::SOL_IPV6, libc::IPV6_TRANSPARENT)
    } else {
        (libc::SOL_IP, libc::IP_TRANSPARENT)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&opt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("setsockopt IP_TRANSPARENT failed");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_recv_orig_dst_addr(sock: &Socket, ipv6: bool) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = sock.as_raw_fd();
    let opt: libc::c_int = 1;
    let (level, name) = if ipv6 {
        (libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)
    } else {
        (libc::SOL_IP, libc::IP_RECVORIGDSTADDR)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&opt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .context("setsockopt IP_RECVORIGDSTADDR failed");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn set_ip_transparent(_sock: &Socket, _ipv6: bool) -> Result<()> {
    bail!("TPROXY IP_TRANSPARENT is only supported on Linux")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_matches_expected_handles_v4_v6_and_domain() {
        let exp_ip = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        assert!(sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("8.8.8.8:53".parse().unwrap())
        ));
        assert!(sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("[::ffff:8.8.8.8]:53".parse().unwrap())
        ));
        assert!(!sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("1.1.1.1:53".parse().unwrap())
        ));
        assert!(!sender_matches_expected(
            &exp_ip,
            &TargetAddr::Ip("8.8.8.8:5353".parse().unwrap())
        ));

        let exp_dom = TargetAddr::Domain("dns.google".to_string(), 53);
        assert!(sender_matches_expected(
            &exp_dom,
            &TargetAddr::Domain("DNS.GOOGLE".to_string(), 53)
        ));
        assert!(!sender_matches_expected(
            &exp_dom,
            &TargetAddr::Domain("evil.test".to_string(), 53)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sockaddr_storage_to_std_decodes_network_byte_order() {
        use std::mem::{size_of, zeroed};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 53u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(Ipv4Addr::new(192, 0, 2, 10)).to_be(),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            std::ptr::write_unaligned(
                (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                sin,
            );
        }
        let sa = sockaddr_storage_to_std(&storage, size_of::<libc::sockaddr_in>() as _).unwrap();
        assert_eq!(
            sa,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 53)
        );

        let mut storage6: libc::sockaddr_storage = unsafe { zeroed() };
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let sin6 = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 443u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: v6.octets(),
            },
            sin6_scope_id: 0,
        };
        unsafe {
            std::ptr::write_unaligned(
                (&mut storage6 as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                sin6,
            );
        }
        let sa6 = sockaddr_storage_to_std(&storage6, size_of::<libc::sockaddr_in6>() as _).unwrap();
        assert_eq!(sa6, SocketAddr::new(IpAddr::V6(v6), 443));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn recv_reply_sock_checked_filters_wrong_peer_and_drops_truncated_datagrams() {
        let rx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx_addr = rx_sock.local_addr().unwrap();
        let good_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_peer.local_addr().unwrap();
        let stray_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut buf = [0u8; 16];

        // 1. Stray packet from another peer (simulating bind->connect race) -> ignored (Ok(None)).
        stray_peer.send_to(b"stray", rx_addr).await.unwrap();
        assert_eq!(
            recv_reply_sock_checked(&rx_sock, &mut buf, good_addr)
                .await
                .unwrap(),
            None
        );

        // 2. Oversized packet (> buf.len()) -> MSG_TRUNC detected and dropped (Ok(None)).
        good_peer.send_to(&[0xABu8; 32], rx_addr).await.unwrap();
        assert_eq!(
            recv_reply_sock_checked(&rx_sock, &mut buf, good_addr)
                .await
                .unwrap(),
            None
        );

        // 3. Valid packet from expected peer within buffer bounds -> returned intact.
        good_peer.send_to(b"hello-ok", rx_addr).await.unwrap();
        assert_eq!(
            recv_reply_sock_checked(&rx_sock, &mut buf, good_addr)
                .await
                .unwrap(),
            Some(8)
        );
        assert_eq!(&buf[..8], b"hello-ok");
    }
}
