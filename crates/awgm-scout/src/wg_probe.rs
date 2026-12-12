use std::collections::HashSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time::{Instant as TokioInstant, sleep_until};
use tokio_util::sync::CancellationToken;

use crate::ScoutExitCode;
use crate::config::{AwgConfig, Endpoint4, ScoutConfig, WgCandidate};
use crate::crypto::{
    SplitMix64, Tai64nClock, WG_DATA_OVERHEAD, WG_INIT_SIZE, WG_RESP_SIZE, WgHandshake, os_random,
};
use crate::events::{ScoutEvent, ScoutEventWriter};
use crate::netpkt::{
    TCPF_ACK, TCPF_FIN, TCPF_PSH, TCPF_RST, TCPF_SYN, TcpReassembler, TraceFields, build_icmp_echo,
    build_tcp, parse_cf_trace_http, parse_ipv4_packet,
};

const PING_PAYLOAD: &[u8; 16] = b"awgm-warpscout!\0";

/// Validate Linux `SO_BINDTODEVICE` / `SO_MARK` options up-front so invalid interface names or
/// missing capabilities fail fast before emitting `start`.
pub fn validate_socket_options(ifname: &str, fwmark: u32) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| format!("socket() failed: {e}"))?;
        apply_udp_sockopts(&sock, ifname, fwmark)
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !ifname.is_empty() || fwmark != 0 {
            return Err("ifname/fwmark are only supported on Linux".to_string());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn apply_udp_sockopts(sock: &Socket, ifname: &str, fwmark: u32) -> Result<(), String> {
    if !ifname.is_empty() {
        sock.bind_device(Some(ifname.as_bytes()))
            .map_err(|e| format!("SO_BINDTODEVICE({ifname}) failed: {e}"))?;
    }
    if fwmark != 0 {
        sock.set_mark(fwmark)
            .map_err(|e| format!("SO_MARK({fwmark}) failed: {e}"))?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_udp_sockopts(_sock: &Socket, ifname: &str, fwmark: u32) -> Result<(), String> {
    if !ifname.is_empty() || fwmark != 0 {
        return Err("ifname/fwmark are only supported on Linux".to_string());
    }
    Ok(())
}

fn is_fd_exhausted(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = err;
        false
    }
}

enum OpenSocketResult {
    Ready(UdpSocket),
    SocketError,
    OutOfDescriptors,
    Fatal(String),
}

fn open_connected_udp(ep: Endpoint4, ifname: &str, fwmark: u32) -> OpenSocketResult {
    let sock = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
        Ok(s) => s,
        Err(e) => {
            return if is_fd_exhausted(&e) {
                OpenSocketResult::OutOfDescriptors
            } else {
                OpenSocketResult::SocketError
            };
        }
    };
    if let Err(msg) = apply_udp_sockopts(&sock, ifname, fwmark) {
        return OpenSocketResult::Fatal(msg);
    }
    if sock.set_nonblocking(true).is_err() {
        return OpenSocketResult::SocketError;
    }
    let sa = SocketAddrV4::new(ep.ip, ep.port);
    if sock.connect(&sa.into()).is_err() {
        return OpenSocketResult::SocketError;
    }
    let std_sock: std::net::UdpSocket = sock.into();
    match UdpSocket::from_std(std_sock) {
        Ok(u) => OpenSocketResult::Ready(u),
        Err(_) => OpenSocketResult::SocketError,
    }
}

struct IdxRegistry {
    active: Mutex<HashSet<u32>>,
}

struct IdxGuard {
    reg: Arc<IdxRegistry>,
    idx: u32,
}

impl Drop for IdxGuard {
    fn drop(&mut self) {
        let mut g = self.reg.active.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&self.idx);
    }
}

impl IdxRegistry {
    fn new() -> Self {
        Self {
            active: Mutex::new(HashSet::new()),
        }
    }

    fn allocate(self: &Arc<Self>) -> Result<IdxGuard, ()> {
        let mut buf = [0u8; 4];
        for _ in 0..64 {
            if os_random(&mut buf).is_err() {
                return Err(());
            }
            let idx = u32::from_le_bytes(buf);
            if idx == 0 {
                continue;
            }
            let mut g = self.active.lock().unwrap_or_else(|e| e.into_inner());
            if g.insert(idx) {
                return Ok(IdxGuard {
                    reg: Arc::clone(self),
                    idx,
                });
            }
        }
        Err(())
    }
}

struct SharedProbeCtx {
    ping_ip: Ipv4Addr,
    probe_trace: bool,
    trace_ip: Ipv4Addr,
    probe_tg: bool,
    tg_ip: Ipv4Addr,
    exclude_colos: Vec<String>,
    allowed_countries: Vec<String>,
    max_rtt_ms: u64,
    require_trace: bool,
    require_tg: bool,
    timeout_ms: u64,
    durability_pings: usize,
    durability_interval_ms: u64,
    awg: AwgConfig,
    trace_req: Vec<u8>,
    tai64n: Tai64nClock,
    port_ctr: AtomicU16,
    icmp_ctr: AtomicU16,
}

impl SharedProbeCtx {
    fn from_config(cfg: &ScoutConfig) -> Self {
        let pad = "a".repeat(320);
        let trace_req = format!(
            "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {}\r\nUser-Agent: awgm-warpscout\r\nX-Pad: {pad}\r\nConnection: close\r\n\r\n",
            cfg.trace_host
        )
        .into_bytes();
        let mut r = [0u8; 4];
        let _ = os_random(&mut r);
        let port_init = u16::from_le_bytes([r[0], r[1]]);
        let icmp_init = u16::from_le_bytes([r[2], r[3]]);
        Self {
            ping_ip: cfg.ping_ip,
            probe_trace: cfg.probe_trace,
            trace_ip: cfg.trace_ip,
            probe_tg: cfg.probe_tg,
            tg_ip: cfg.tg_ip,
            exclude_colos: cfg.exclude_colos.clone(),
            allowed_countries: cfg.allowed_countries.clone(),
            max_rtt_ms: cfg.max_rtt_ms,
            require_trace: cfg.require_trace,
            require_tg: cfg.require_tg,
            timeout_ms: cfg.timeout_ms,
            durability_pings: cfg.durability_pings,
            durability_interval_ms: cfg.durability_interval_ms,
            awg: cfg.awg.clone(),
            trace_req,
            tai64n: Tai64nClock::new(),
            port_ctr: AtomicU16::new(port_init),
            icmp_ctr: AtomicU16::new(icmp_init),
        }
    }

    fn retx_interval(&self) -> Duration {
        Duration::from_millis((self.timeout_ms / 4).max(150))
    }

    fn alloc_port(&self) -> u16 {
        let mut cur = self.port_ctr.load(Ordering::Relaxed);
        loop {
            let mut next = cur.wrapping_add(1);
            if !(20_000..60_000).contains(&next) {
                next = 20_000;
            }
            match self.port_ctr.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    fn alloc_icmp_id(&self) -> u16 {
        self.icmp_ctr
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    fn is_colo_excluded(&self, colo: &str) -> bool {
        let up = colo.to_ascii_uppercase();
        self.exclude_colos.iter().any(|c| c == &up)
    }

    fn is_country_allowed(&self, loc: &str) -> bool {
        if self.allowed_countries.is_empty() {
            return true;
        }
        if loc.is_empty() {
            return false;
        }
        let up = loc.to_ascii_uppercase();
        self.allowed_countries.iter().any(|c| c == &up)
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate(
        &self,
        ping_ok: bool,
        ping_ms: i64,
        trace_done: bool,
        trace_ok: bool,
        trace: &TraceFields,
        tg_ok: bool,
        final_eval: bool,
    ) -> Option<&'static str> {
        if !ping_ok {
            return final_eval.then_some("no_ping");
        }
        if self.max_rtt_ms > 0 && ping_ms > self.max_rtt_ms as i64 {
            return Some("rtt");
        }
        if trace_done || final_eval {
            if self.probe_trace && !trace_ok && self.require_trace {
                return Some("no_trace");
            }
            if !trace.colo.is_empty() && self.is_colo_excluded(&trace.colo) {
                return Some("colo_excluded");
            }
            if !self.allowed_countries.is_empty()
                && (trace.loc.is_empty() || !self.is_country_allowed(&trace.loc))
            {
                return Some("country");
            }
        }
        if final_eval && self.require_tg && !tg_ok {
            return Some("no_tg");
        }
        None
    }
}

enum ProbeResult {
    Cancelled,
    HandshakeFailed,
    Hit {
        endpoint: Endpoint4,
        label: Option<String>,
        handshake_ms: i64,
        ping_ms: i64,
        trace: TraceFields,
        tg_ok: bool,
    },
    Reject {
        endpoint: Endpoint4,
        label: Option<String>,
        reason: &'static str,
        handshake_ms: i64,
        ping_ms: i64,
        trace: TraceFields,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    Idle,
    SynSent,
    Est,
    Done,
}

struct TcpConn {
    state: TcpState,
    sport: u16,
    dport: u16,
    dst: Ipv4Addr,
    iss: u32,
    irs: u32,
    snd_nxt: u32,
    next_retx: TokioInstant,
}

impl Default for TcpConn {
    fn default() -> Self {
        Self {
            state: TcpState::Idle,
            sport: 0,
            dport: 0,
            dst: Ipv4Addr::UNSPECIFIED,
            iss: 0,
            irs: 0,
            snd_nxt: 0,
            next_retx: TokioInstant::now(),
        }
    }
}

async fn send_handshake_burst(
    sock: &UdpSocket,
    awg: &AwgConfig,
    init_pkt: &[u8; WG_INIT_SIZE],
    rng: &mut SplitMix64,
) {
    for pkt in awg.init_pkts.iter().flatten() {
        if !pkt.is_empty() {
            let _ = sock.send(pkt).await;
        }
    }
    let mut jmin = awg.jmin.min(1280);
    let mut jmax = awg.jmax.min(1280);
    if jmax < jmin {
        std::mem::swap(&mut jmin, &mut jmax);
    }
    if awg.jc > 0 && jmax > 0 {
        let mut junk = [0u8; 1280];
        let span = u64::from(jmax - jmin) + 1;
        for _ in 0..awg.jc {
            let len = usize::from(jmin) + (rng.next_u64() % span) as usize;
            if len == 0 {
                continue;
            }
            rng.fill_bytes(&mut junk[..len]);
            let _ = sock.send(&junk[..len]).await;
        }
    }
    let _ = sock.send(init_pkt).await;
}

async fn send_inner(
    sock: &UdpSocket,
    hs: &mut WgHandshake,
    reserved: [u8; 3],
    plain: &[u8],
    tx_buf: &mut Vec<u8>,
) {
    if hs.encrypt_transport(reserved, plain, tx_buf).is_ok() {
        let _ = sock.send(tx_buf).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn tcp_send(
    sock: &UdpSocket,
    hs: &mut WgHandshake,
    reserved: [u8; 3],
    tunnel_ip: Ipv4Addr,
    ip_id: &mut u16,
    t: &TcpConn,
    ack: u32,
    seq: u32,
    flags: u8,
    mss: u16,
    data: &[u8],
    tx_buf: &mut Vec<u8>,
) {
    let mut pkt = [0u8; 1500];
    *ip_id = ip_id.wrapping_add(1);
    let n = build_tcp(
        &mut pkt, tunnel_ip, t.dst, *ip_id, t.sport, t.dport, seq, ack, flags, mss, data,
    );
    send_inner(sock, hs, reserved, &pkt[..n], tx_buf).await;
}

#[allow(clippy::too_many_arguments)]
async fn tcp_reset(
    sock: &UdpSocket,
    hs: &mut WgHandshake,
    reserved: [u8; 3],
    tunnel_ip: Ipv4Addr,
    ip_id: &mut u16,
    t: &mut TcpConn,
    ack: u32,
    tx_buf: &mut Vec<u8>,
) {
    if matches!(t.state, TcpState::SynSent | TcpState::Est) {
        let seq = if t.state == TcpState::Est {
            t.snd_nxt
        } else {
            t.iss.wrapping_add(1)
        };
        let flags = TCPF_RST
            | if t.state == TcpState::Est {
                TCPF_ACK
            } else {
                0
            };
        tcp_send(
            sock,
            hs,
            reserved,
            tunnel_ip,
            ip_id,
            t,
            ack,
            seq,
            flags,
            0,
            &[],
            tx_buf,
        )
        .await;
    }
    t.state = TcpState::Done;
}

fn rand_u32(rng: &mut SplitMix64) -> u32 {
    let mut b = [0u8; 4];
    if os_random(&mut b).is_ok() {
        u32::from_le_bytes(b)
    } else {
        rng.next_u64() as u32
    }
}

async fn probe_single_wg(
    sock: UdpSocket,
    cand: WgCandidate,
    idx_guard: IdxGuard,
    ctx: Arc<SharedProbeCtx>,
    mut rng: SplitMix64,
    cancel: CancellationToken,
) -> ProbeResult {
    let tai = ctx.tai64n.now();
    let (mut hs, init_pkt) =
        match WgHandshake::initiate(&cand.identity, idx_guard.idx, cand.reserved, &tai) {
            Ok(pair) => pair,
            Err(_) => {
                return ProbeResult::Reject {
                    endpoint: cand.endpoint,
                    label: cand.label,
                    reason: "socket_error",
                    handshake_ms: 0,
                    ping_ms: -1,
                    trace: TraceFields::default(),
                };
            }
        };

    let icmp_id = ctx.alloc_icmp_id();
    let mut ip_id = (rand_u32(&mut rng) & 0xffff) as u16;
    let timeout = Duration::from_millis(ctx.timeout_ms);
    let retx = ctx.retx_interval();
    let mut rx_buf = vec![0u8; 2048];
    let mut pt_buf = vec![0u8; 2048];
    let mut tx_buf = Vec::with_capacity(1536);

    // ---- Stage 1: CS_HS ----
    let handshake_ms: i64 = {
        send_handshake_burst(&sock, &ctx.awg, &init_pkt, &mut rng).await;
        let mut t_hs_sent = Instant::now();
        let mut prev_hs: Option<(WgHandshake, Instant)> = None;
        let hs_deadline = TokioInstant::now() + timeout;
        let mut hs_retx_at = Some(TokioInstant::now() + timeout / 2);

        loop {
            let next_wake = match hs_retx_at {
                Some(r) if r < hs_deadline => r,
                _ => hs_deadline,
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return ProbeResult::Cancelled,
                _ = sleep_until(next_wake) => {
                    let now = TokioInstant::now();
                    if now >= hs_deadline {
                        return ProbeResult::HandshakeFailed;
                    }
                    if let Some(r) = hs_retx_at
                        && now >= r
                    {
                        hs_retx_at = None;
                        // Build a fresh Message 1 with a strictly newer TAI64N timestamp so strict
                        // WireGuard responders do not drop the retry as a timestamp replay, while
                        // retaining the prior handshake state + timestamp for a delayed first reply.
                        let retry_tai = ctx.tai64n.now();
                        if let Ok((retry_hs, retry_init_pkt)) = WgHandshake::initiate(
                            &cand.identity,
                            idx_guard.idx,
                            cand.reserved,
                            &retry_tai,
                        ) {
                            prev_hs = Some((std::mem::replace(&mut hs, retry_hs), t_hs_sent));
                            send_handshake_burst(&sock, &ctx.awg, &retry_init_pkt, &mut rng).await;
                            t_hs_sent = Instant::now();
                        } else {
                            send_handshake_burst(&sock, &ctx.awg, &init_pkt, &mut rng).await;
                        }
                    }
                }
                res = sock.recv(&mut rx_buf) => {
                    match res {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => return ProbeResult::HandshakeFailed,
                        Ok(n) => {
                            if n == WG_RESP_SIZE && rx_buf[0] == 2 {
                                if hs.consume_response(&cand.identity, &rx_buf[..n]).is_ok() {
                                    break t_hs_sent.elapsed().as_millis() as i64;
                                }
                                if let Some((mut old_hs, old_t)) = prev_hs.take() {
                                    if old_hs.consume_response(&cand.identity, &rx_buf[..n]).is_ok() {
                                        hs = old_hs;
                                        break old_t.elapsed().as_millis() as i64;
                                    }
                                    prev_hs = Some((old_hs, old_t));
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    // ---- Stage 2: CS_PING ----
    let mut ping_seq: u16 = 0;
    let mut ping_sent = [Instant::now(); 8];
    let ping_ok: bool;
    let mut ping_ms: i64;

    let ping_deadline = TokioInstant::now() + timeout;
    let mut ping_next_retx: TokioInstant;
    {
        let seq = ping_seq;
        ping_seq = ping_seq.wrapping_add(1);
        ping_sent[(seq & 7) as usize] = Instant::now();
        ip_id = ip_id.wrapping_add(1);
        let mut pkt = [0u8; 64];
        let n = build_icmp_echo(
            &mut pkt,
            cand.tunnel_ip,
            ctx.ping_ip,
            ip_id,
            icmp_id,
            seq,
            PING_PAYLOAD,
        );
        send_inner(&sock, &mut hs, cand.reserved, &pkt[..n], &mut tx_buf).await;
        ping_next_retx = TokioInstant::now() + retx;
    }

    loop {
        let next_wake = ping_deadline.min(ping_next_retx);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return ProbeResult::Cancelled,
            _ = sleep_until(next_wake) => {
                let now = TokioInstant::now();
                if now >= ping_deadline {
                    return ProbeResult::Reject {
                        endpoint: cand.endpoint,
                        label: cand.label,
                        reason: "no_ping",
                        handshake_ms,
                        ping_ms: -1,
                        trace: TraceFields::default(),
                    };
                }
                if now >= ping_next_retx {
                    let seq = ping_seq;
                    ping_seq = ping_seq.wrapping_add(1);
                    ping_sent[(seq & 7) as usize] = Instant::now();
                    ip_id = ip_id.wrapping_add(1);
                    let mut pkt = [0u8; 64];
                    let n = build_icmp_echo(
                        &mut pkt,
                        cand.tunnel_ip,
                        ctx.ping_ip,
                        ip_id,
                        icmp_id,
                        seq,
                        PING_PAYLOAD,
                    );
                    send_inner(&sock, &mut hs, cand.reserved, &pkt[..n], &mut tx_buf).await;
                    ping_next_retx = TokioInstant::now() + retx;
                }
            }
            res = sock.recv(&mut rx_buf) => {
                match res {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        return ProbeResult::Reject {
                            endpoint: cand.endpoint,
                            label: cand.label,
                            reason: "no_ping",
                            handshake_ms,
                            ping_ms: -1,
                            trace: TraceFields::default(),
                        };
                    }
                    Ok(n) if n >= WG_DATA_OVERHEAD && rx_buf[0] == 4 => {
                        if let Ok(m) = hs.decrypt_transport(&rx_buf[..n], &mut pt_buf)
                            && let Some(pi) = parse_ipv4_packet(&pt_buf[..m])
                            && pi.proto == 1
                            && pi.icmp_type == 0
                            && pi.icmp_id == icmp_id
                            && pi.src == ctx.ping_ip
                            && pi.icmp_seq < ping_seq
                        {
                            ping_ms = ping_sent[(pi.icmp_seq & 7) as usize].elapsed().as_millis() as i64;
                            ping_ok = true;
                            break;
                        }
                    }
                    Ok(_) => {}
                }
            }
        }
    }

    let mut trace = TraceFields::default();
    let mut trace_done = !ctx.probe_trace;
    let mut trace_ok = false;
    let mut tg_done = !ctx.probe_tg;
    let mut tg_ok = false;

    // Fast-fail on RTT before allocating TCP probe buffers.
    if let Some(reason) = ctx.evaluate(ping_ok, ping_ms, trace_done, trace_ok, &trace, tg_ok, false)
    {
        return ProbeResult::Reject {
            endpoint: cand.endpoint,
            label: cand.label,
            reason,
            handshake_ms,
            ping_ms,
            trace,
        };
    }

    // ---- Stage 3: CS_PROBE ----
    if ctx.probe_trace || ctx.probe_tg {
        let probe_deadline = TokioInstant::now() + timeout * 2;
        let mut trace_tcp = TcpConn::default();
        let mut tg_tcp = TcpConn::default();
        let mut reasm: Option<Box<TcpReassembler>> = None;

        if ctx.probe_trace {
            trace_tcp = TcpConn {
                state: TcpState::SynSent,
                sport: ctx.alloc_port(),
                dport: 80,
                dst: ctx.trace_ip,
                iss: rand_u32(&mut rng),
                irs: 0,
                snd_nxt: 0,
                next_retx: TokioInstant::now() + retx,
            };
            tcp_send(
                &sock,
                &mut hs,
                cand.reserved,
                cand.tunnel_ip,
                &mut ip_id,
                &trace_tcp,
                0,
                trace_tcp.iss,
                TCPF_SYN,
                1200,
                &[],
                &mut tx_buf,
            )
            .await;
        }
        if ctx.probe_tg {
            tg_tcp = TcpConn {
                state: TcpState::SynSent,
                sport: ctx.alloc_port(),
                dport: 443,
                dst: ctx.tg_ip,
                iss: rand_u32(&mut rng),
                irs: 0,
                snd_nxt: 0,
                next_retx: TokioInstant::now() + retx,
            };
            tcp_send(
                &sock,
                &mut hs,
                cand.reserved,
                cand.tunnel_ip,
                &mut ip_id,
                &tg_tcp,
                0,
                tg_tcp.iss,
                TCPF_SYN,
                1200,
                &[],
                &mut tx_buf,
            )
            .await;
        }

        loop {
            if trace_done && tg_done {
                break;
            }
            let mut next_wake = probe_deadline;
            if ctx.probe_trace && !trace_done && trace_tcp.next_retx < next_wake {
                next_wake = trace_tcp.next_retx;
            }
            if ctx.probe_tg
                && !tg_done
                && tg_tcp.state == TcpState::SynSent
                && tg_tcp.next_retx < next_wake
            {
                next_wake = tg_tcp.next_retx;
            }

            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    let ack_t = reasm.as_ref().map(|r| r.ack_seq()).unwrap_or(0);
                    tcp_reset(&sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id, &mut trace_tcp, ack_t, &mut tx_buf).await;
                    tcp_reset(&sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id, &mut tg_tcp, 0, &mut tx_buf).await;
                    return ProbeResult::Cancelled;
                }
                _ = sleep_until(next_wake) => {
                    let now = TokioInstant::now();
                    if now >= probe_deadline {
                        if ctx.probe_trace && !trace_done {
                            if let Some(r) = reasm.as_ref()
                                && let Some(parsed) = parse_cf_trace_http(r.contiguous())
                            {
                                trace = parsed;
                            }
                            trace_done = true;
                            trace_ok = !trace.colo.is_empty();
                        }
                        break;
                    }
                    if ctx.probe_trace && !trace_done && now >= trace_tcp.next_retx {
                        if trace_tcp.state == TcpState::SynSent {
                            tcp_send(
                                &sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id,
                                &trace_tcp, 0, trace_tcp.iss, TCPF_SYN, 1200, &[], &mut tx_buf,
                            ).await;
                        } else if trace_tcp.state == TcpState::Est
                            && reasm.as_ref().is_none_or(|r| r.contiguous().is_empty())
                        {
                            let ack = reasm.as_ref().map(|r| r.ack_seq()).unwrap_or(trace_tcp.irs.wrapping_add(1));
                            tcp_send(
                                &sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id,
                                &trace_tcp, ack, trace_tcp.iss.wrapping_add(1), TCPF_PSH | TCPF_ACK, 0, &ctx.trace_req, &mut tx_buf,
                            ).await;
                        }
                        trace_tcp.next_retx = TokioInstant::now() + retx;
                    }
                    if ctx.probe_tg && !tg_done && tg_tcp.state == TcpState::SynSent && now >= tg_tcp.next_retx {
                        tcp_send(
                            &sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id,
                            &tg_tcp, 0, tg_tcp.iss, TCPF_SYN, 1200, &[], &mut tx_buf,
                        ).await;
                        tg_tcp.next_retx = TokioInstant::now() + retx;
                    }
                }
                res = sock.recv(&mut rx_buf) => {
                    let n = match res {
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            if ctx.probe_trace && !trace_done {
                                if let Some(r) = reasm.as_ref()
                                    && let Some(parsed) = parse_cf_trace_http(r.contiguous())
                                {
                                    trace = parsed;
                                }
                                trace_done = true;
                                trace_ok = !trace.colo.is_empty();
                            }
                            break;
                        }
                    };
                    if n < WG_DATA_OVERHEAD || rx_buf[0] != 4 {
                        continue;
                    }
                    let Ok(m) = hs.decrypt_transport(&rx_buf[..n], &mut pt_buf) else {
                        continue;
                    };
                    let Some(pi) = parse_ipv4_packet(&pt_buf[..m]) else {
                        continue;
                    };
                    if pi.proto != 6 {
                        continue;
                    }

                    // Trace TCP input
                    if ctx.probe_trace
                        && !trace_done
                        && trace_tcp.state != TcpState::Idle
                        && pi.dport == trace_tcp.sport
                        && pi.src == trace_tcp.dst
                        && pi.sport == trace_tcp.dport
                    {
                        if (pi.flags & TCPF_RST) != 0 {
                            if let Some(r) = reasm.as_ref()
                                && let Some(parsed) = parse_cf_trace_http(r.contiguous())
                            {
                                trace = parsed;
                            }
                            trace_tcp.state = TcpState::Done;
                            trace_done = true;
                            trace_ok = !trace.colo.is_empty();
                        } else if trace_tcp.state == TcpState::SynSent {
                            if (pi.flags & (TCPF_SYN | TCPF_ACK)) == (TCPF_SYN | TCPF_ACK)
                                && pi.ack == trace_tcp.iss.wrapping_add(1)
                            {
                                trace_tcp.irs = pi.seq;
                                trace_tcp.state = TcpState::Est;
                                trace_tcp.snd_nxt = trace_tcp
                                    .iss
                                    .wrapping_add(1)
                                    .wrapping_add(ctx.trace_req.len() as u32);
                                let base = trace_tcp.irs.wrapping_add(1);
                                reasm = Some(Box::new(TcpReassembler::new(base)));
                                tcp_send(
                                    &sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id,
                                    &trace_tcp, base, trace_tcp.iss.wrapping_add(1), TCPF_PSH | TCPF_ACK, 0, &ctx.trace_req, &mut tx_buf,
                                ).await;
                                trace_tcp.next_retx = TokioInstant::now() + retx;
                            }
                        } else if trace_tcp.state == TcpState::Est {
                            if (pi.flags & TCPF_SYN) != 0 {
                                let ack = reasm.as_ref().map(|r| r.ack_seq()).unwrap_or(trace_tcp.irs.wrapping_add(1));
                                tcp_send(
                                    &sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id,
                                    &trace_tcp, ack, trace_tcp.iss.wrapping_add(1), TCPF_PSH | TCPF_ACK, 0, &ctx.trace_req, &mut tx_buf,
                                ).await;
                            } else if (!pi.data.is_empty() || (pi.flags & TCPF_FIN) != 0)
                                && let Some(r) = reasm.as_mut()
                            {
                                r.push(pi.seq, pi.data, (pi.flags & TCPF_FIN) != 0);
                                let ack = r.ack_seq();
                                tcp_send(
                                    &sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id,
                                    &trace_tcp, ack, trace_tcp.snd_nxt, TCPF_ACK, 0, &[], &mut tx_buf,
                                ).await;
                                let complete = r.is_complete();
                                if let Some(parsed) = parse_cf_trace_http(r.contiguous()) {
                                    trace = parsed;
                                    if trace.has_all() || complete {
                                        trace_done = true;
                                        trace_ok = !trace.colo.is_empty();
                                    }
                                } else if complete {
                                    trace_done = true;
                                    trace_ok = false;
                                }
                                if trace_done {
                                    tcp_reset(
                                        &sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id,
                                        &mut trace_tcp, ack, &mut tx_buf,
                                    ).await;
                                }
                            }
                        }
                    } else if ctx.probe_tg
                        && !tg_done
                        && tg_tcp.state == TcpState::SynSent
                        && pi.dport == tg_tcp.sport
                        && pi.src == tg_tcp.dst
                        && pi.sport == tg_tcp.dport
                    {
                        if (pi.flags & TCPF_RST) != 0 {
                            tg_tcp.state = TcpState::Done;
                            tg_done = true;
                        } else if (pi.flags & (TCPF_SYN | TCPF_ACK)) == (TCPF_SYN | TCPF_ACK)
                            && pi.ack == tg_tcp.iss.wrapping_add(1)
                        {
                            tg_tcp.irs = pi.seq;
                            tg_ok = true;
                            tg_done = true;
                            tcp_send(
                                &sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id,
                                &tg_tcp, 0, tg_tcp.iss.wrapping_add(1), TCPF_RST, 0, &[], &mut tx_buf,
                            ).await;
                            tg_tcp.state = TcpState::Done;
                        }
                    }

                    if let Some(reason) = ctx.evaluate(ping_ok, ping_ms, trace_done, trace_ok, &trace, tg_ok, false) {
                        let ack_t = reasm.as_ref().map(|r| r.ack_seq()).unwrap_or(0);
                        tcp_reset(&sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id, &mut trace_tcp, ack_t, &mut tx_buf).await;
                        tcp_reset(&sock, &mut hs, cand.reserved, cand.tunnel_ip, &mut ip_id, &mut tg_tcp, 0, &mut tx_buf).await;
                        return ProbeResult::Reject {
                            endpoint: cand.endpoint,
                            label: cand.label,
                            reason,
                            handshake_ms,
                            ping_ms,
                            trace,
                        };
                    }
                }
            }
        }

        // Cleanly reset any remaining active probe TCP sessions before entering durability.
        let ack_t = reasm.as_ref().map(|r| r.ack_seq()).unwrap_or(0);
        tcp_reset(
            &sock,
            &mut hs,
            cand.reserved,
            cand.tunnel_ip,
            &mut ip_id,
            &mut trace_tcp,
            ack_t,
            &mut tx_buf,
        )
        .await;
        tcp_reset(
            &sock,
            &mut hs,
            cand.reserved,
            cand.tunnel_ip,
            &mut ip_id,
            &mut tg_tcp,
            0,
            &mut tx_buf,
        )
        .await;
    }

    if let Some(reason) = ctx.evaluate(ping_ok, ping_ms, trace_done, trace_ok, &trace, tg_ok, true)
    {
        return ProbeResult::Reject {
            endpoint: cand.endpoint,
            label: cand.label,
            reason,
            handshake_ms,
            ping_ms,
            trace,
        };
    }

    // ---- Stage 4: CS_DURABILITY ----
    if ctx.durability_pings > 0 {
        let mut dur_payload = [0u8; 512];
        for (i, b) in dur_payload.iter_mut().enumerate() {
            *b = b'a' + (i % 26) as u8;
        }
        let dur_interval = Duration::from_millis(ctx.durability_interval_ms);
        let drain_dur = Duration::from_millis(ctx.timeout_ms.min(650));
        let mut round: u16 = 0;
        let mut dur_target = ctx.durability_pings.min(16);

        'dur_rounds: loop {
            let mut dur_sent: usize = 0;
            let mut dur_got_cnt: usize = 0;
            let mut dur_rtt_sum: i64 = 0;
            let mut dur_got_mask: u32 = 0;
            let mut dur_sent_at = [Instant::now(); 16];
            let mut dur_draining = false;

            // Send first ping immediately.
            let base_seq: u16 = 100 + round * 32;
            {
                let idx = dur_sent;
                dur_sent += 1;
                dur_sent_at[idx] = Instant::now();
                ip_id = ip_id.wrapping_add(1);
                let mut pkt = [0u8; 600];
                let n = build_icmp_echo(
                    &mut pkt,
                    cand.tunnel_ip,
                    ctx.ping_ip,
                    ip_id,
                    icmp_id,
                    base_seq + idx as u16,
                    &dur_payload,
                );
                send_inner(&sock, &mut hs, cand.reserved, &pkt[..n], &mut tx_buf).await;
            }

            let now_t = TokioInstant::now();
            let mut dur_next_send = now_t + dur_interval;
            let mut dur_deadline = if dur_sent >= dur_target {
                dur_draining = true;
                now_t + drain_dur
            } else {
                now_t
                    + Duration::from_millis(
                        (dur_target as u64) * ctx.durability_interval_ms + ctx.timeout_ms,
                    )
            };

            loop {
                let next_wake = if !dur_draining && dur_next_send < dur_deadline {
                    dur_next_send
                } else {
                    dur_deadline
                };

                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return ProbeResult::Cancelled,
                    _ = sleep_until(next_wake) => {
                        let now = TokioInstant::now();
                        if !dur_draining && now >= dur_next_send {
                            if dur_sent < dur_target {
                                let idx = dur_sent;
                                dur_sent += 1;
                                dur_sent_at[idx] = Instant::now();
                                ip_id = ip_id.wrapping_add(1);
                                let mut pkt = [0u8; 600];
                                let n = build_icmp_echo(
                                    &mut pkt,
                                    cand.tunnel_ip,
                                    ctx.ping_ip,
                                    ip_id,
                                    icmp_id,
                                    base_seq + idx as u16,
                                    &dur_payload,
                                );
                                send_inner(&sock, &mut hs, cand.reserved, &pkt[..n], &mut tx_buf).await;
                            }
                            if dur_sent >= dur_target {
                                dur_draining = true;
                                dur_deadline = TokioInstant::now() + drain_dur;
                            } else {
                                dur_next_send = TokioInstant::now() + dur_interval;
                            }
                        }
                        if TokioInstant::now() >= dur_deadline {
                            let mut tail_miss = 0usize;
                            for k in (0..dur_target).rev() {
                                if (dur_got_mask & (1u32 << k)) != 0 {
                                    break;
                                }
                                tail_miss += 1;
                            }
                            let tail_lim = if dur_target >= 6 {
                                3
                            } else if dur_target >= 3 {
                                2
                            } else {
                                1
                            };
                            let torn = dur_got_cnt == 0
                                || tail_miss >= tail_lim
                                || dur_got_cnt * 2 < dur_target;
                            if !torn {
                                ping_ms = dur_rtt_sum / dur_got_cnt as i64;
                                break 'dur_rounds;
                            }
                            if round == 0 && dur_got_cnt > 0 && dur_target >= 4 {
                                round = 1;
                                dur_target = 4;
                                continue 'dur_rounds;
                            }
                            return ProbeResult::Reject {
                                endpoint: cand.endpoint,
                                label: cand.label,
                                reason: "torn_down",
                                handshake_ms,
                                ping_ms,
                                trace,
                            };
                        }
                    }
                    res = sock.recv(&mut rx_buf) => {
                        let n = match res {
                            Ok(n) => n,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => {
                                return ProbeResult::Reject {
                                    endpoint: cand.endpoint,
                                    label: cand.label,
                                    reason: "torn_down",
                                    handshake_ms,
                                    ping_ms,
                                    trace,
                                };
                            }
                        };
                        if n >= WG_DATA_OVERHEAD
                            && rx_buf[0] == 4
                            && let Ok(m) = hs.decrypt_transport(&rx_buf[..n], &mut pt_buf)
                            && let Some(pi) = parse_ipv4_packet(&pt_buf[..m])
                            && pi.proto == 1
                            && pi.icmp_type == 0
                            && pi.icmp_id == icmp_id
                            && pi.src == ctx.ping_ip
                            && pi.icmp_seq >= base_seq
                        {
                            let idx = usize::from(pi.icmp_seq - base_seq);
                            if idx < dur_sent && idx < 16 {
                                let bit = 1u32 << idx;
                                if (dur_got_mask & bit) == 0 {
                                    dur_got_mask |= bit;
                                    dur_got_cnt += 1;
                                    dur_rtt_sum += dur_sent_at[idx].elapsed().as_millis() as i64;
                                    if dur_got_cnt >= dur_target {
                                        ping_ms = dur_rtt_sum / dur_got_cnt as i64;
                                        break 'dur_rounds;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(reason) =
            ctx.evaluate(ping_ok, ping_ms, trace_done, trace_ok, &trace, tg_ok, true)
        {
            return ProbeResult::Reject {
                endpoint: cand.endpoint,
                label: cand.label,
                reason,
                handshake_ms,
                ping_ms,
                trace,
            };
        }
    }

    ProbeResult::Hit {
        endpoint: cand.endpoint,
        label: cand.label,
        handshake_ms,
        ping_ms,
        trace,
        tg_ok,
    }
}

/// Run the WG/AWG/Proton scan loop, emitting NDJSON events to `writer`.
pub async fn run_wg_scan(
    cfg: &ScoutConfig,
    writer: &ScoutEventWriter,
    cancel: CancellationToken,
) -> ScoutExitCode {
    let mut rng = if cfg.seed != 0 {
        SplitMix64::new(cfg.seed)
    } else {
        match SplitMix64::from_os_random() {
            Ok(r) => r,
            Err(e) => {
                if writer.emit_error(&e.to_string()).is_err() {
                    return ScoutExitCode::StdoutErr;
                }
                return ScoutExitCode::RuntimeErr;
            }
        }
    };

    let candidates = match cfg.build_wg_candidates_async(&mut rng, &cancel).await {
        Ok(c) => c,
        Err(e) => {
            if writer.emit_error(&e.to_string()).is_err() {
                return ScoutExitCode::StdoutErr;
            }
            return ScoutExitCode::ConfigErr;
        }
    };

    if let Err(msg) = validate_socket_options(&cfg.ifname, cfg.fwmark) {
        if writer.emit_error(&msg).is_err() {
            return ScoutExitCode::StdoutErr;
        }
        return ScoutExitCode::RuntimeErr;
    }

    if cancel.is_cancelled() {
        return ScoutExitCode::Ok;
    }

    let total = candidates.len() as u64;
    if writer.emit_start(total).is_err() {
        return ScoutExitCode::StdoutErr;
    }

    let ctx = Arc::new(SharedProbeCtx::from_config(cfg));
    let idx_reg = Arc::new(IdxRegistry::new());
    let scan_cancel = cancel.child_token();

    let t0 = Instant::now();
    let t0_tokio = TokioInstant::now();
    let deadline_at = if cfg.deadline_ms > 0 {
        Some(t0_tokio + Duration::from_millis(cfg.deadline_ms))
    } else {
        None
    };

    let mut join_set: JoinSet<ProbeResult> = JoinSet::new();
    let mut next_idx: usize = 0;
    let mut started: u64 = 0;
    let mut scanned: u64 = 0;
    let mut hits: u64 = 0;
    let mut last_done_reported: u64 = u64::MAX;
    let mut last_progress: Option<Instant> = None;
    let mut aborted = false;
    let mut fatal_err = false;
    let mut stdout_err = false;

    loop {
        if cancel.is_cancelled() {
            aborted = true;
            break;
        }
        if let Some(dl) = deadline_at
            && TokioInstant::now() >= dl
        {
            break;
        }
        if hits >= cfg.max_hits as u64 {
            break;
        }

        // Launch new candidates respecting concurrency and PPS limits.
        let mut pps_wait_until: Option<TokioInstant> = None;
        while join_set.len() < cfg.concurrency && next_idx < candidates.len() {
            if cfg.pps > 0 {
                let elapsed_ms = t0.elapsed().as_millis() as u64;
                let allowed = elapsed_ms.saturating_mul(u64::from(cfg.pps)) / 1000 + 1;
                if started >= allowed {
                    let wait_ms = (started.saturating_mul(1000)) / u64::from(cfg.pps) + 1;
                    pps_wait_until = Some(t0_tokio + Duration::from_millis(wait_ms));
                    break;
                }
            }
            let cand = candidates[next_idx].clone();
            match open_connected_udp(cand.endpoint, &cfg.ifname, cfg.fwmark) {
                OpenSocketResult::Ready(sock) => {
                    next_idx += 1;
                    started += 1;
                    match idx_reg.allocate() {
                        Ok(idx_guard) => {
                            let child_rng = SplitMix64::new(rng.next_u64());
                            let c_ctx = Arc::clone(&ctx);
                            let c_cancel = scan_cancel.child_token();
                            join_set.spawn(async move {
                                probe_single_wg(sock, cand, idx_guard, c_ctx, child_rng, c_cancel)
                                    .await
                            });
                        }
                        Err(()) => {
                            scanned += 1;
                            if cfg.emit_rejects {
                                let ep_s = cand.endpoint.to_string();
                                if writer
                                    .emit(&ScoutEvent::Reject {
                                        endpoint: &ep_s,
                                        reason: "socket_error",
                                        colo: "",
                                        loc: "",
                                        ping_ms: -1,
                                        handshake_ms: 0,
                                        label: cand.label.as_deref(),
                                        transport: None,
                                        sni: None,
                                    })
                                    .is_err()
                                {
                                    stdout_err = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                OpenSocketResult::OutOfDescriptors => {
                    if join_set.is_empty() {
                        if writer
                            .emit_error("socket() failed: too many open files")
                            .is_err()
                        {
                            stdout_err = true;
                        }
                        fatal_err = true;
                    }
                    break;
                }
                OpenSocketResult::SocketError => {
                    next_idx += 1;
                    started += 1;
                    scanned += 1;
                    if cfg.emit_rejects {
                        let ep_s = cand.endpoint.to_string();
                        if writer
                            .emit(&ScoutEvent::Reject {
                                endpoint: &ep_s,
                                reason: "socket_error",
                                colo: "",
                                loc: "",
                                ping_ms: -1,
                                handshake_ms: 0,
                                label: cand.label.as_deref(),
                                transport: None,
                                sni: None,
                            })
                            .is_err()
                        {
                            stdout_err = true;
                            break;
                        }
                    }
                }
                OpenSocketResult::Fatal(msg) => {
                    if writer.emit_error(&msg).is_err() {
                        stdout_err = true;
                    }
                    fatal_err = true;
                    break;
                }
            }
        }

        if stdout_err || fatal_err {
            break;
        }
        if join_set.is_empty() && next_idx >= candidates.len() {
            break;
        }

        // Compute next wakeup time (progress timer, PPS slot, or overall deadline).
        let now_t = TokioInstant::now();
        let mut wake = now_t + Duration::from_millis(50);
        if let Some(p) = pps_wait_until
            && p < wake
        {
            wake = p;
        }
        if let Some(dl) = deadline_at
            && dl < wake
        {
            wake = dl;
        }

        if join_set.is_empty() {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    aborted = true;
                    break;
                }
                _ = sleep_until(wake) => {}
            }
        } else {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    aborted = true;
                    break;
                }
                res = join_set.join_next() => {
                    if let Some(Ok(outcome)) = res {
                        match outcome {
                            ProbeResult::Cancelled => {}
                            ProbeResult::HandshakeFailed => {
                                scanned += 1;
                            }
                            ProbeResult::Hit { endpoint, label, handshake_ms, ping_ms, trace, tg_ok } => {
                                scanned += 1;
                                if hits < cfg.max_hits as u64 {
                                    hits += 1;
                                    let ep_s = endpoint.to_string();
                                    if writer.emit(&ScoutEvent::Hit {
                                        endpoint: &ep_s,
                                        handshake_ms,
                                        ping_ms,
                                        colo: &trace.colo,
                                        loc: &trace.loc,
                                        warp: &trace.warp,
                                        tg_ok,
                                        label: label.as_deref(),
                                        transport: None,
                                        sni: None,
                                    }).is_err() {
                                        stdout_err = true;
                                        break;
                                    }
                                }
                            }
                            ProbeResult::Reject { endpoint, label, reason, handshake_ms, ping_ms, trace } => {
                                scanned += 1;
                                if cfg.emit_rejects {
                                    let ep_s = endpoint.to_string();
                                    if writer.emit(&ScoutEvent::Reject {
                                        endpoint: &ep_s,
                                        reason,
                                        colo: &trace.colo,
                                        loc: &trace.loc,
                                        ping_ms,
                                        handshake_ms,
                                        label: label.as_deref(),
                                        transport: None,
                                        sni: None,
                                    }).is_err() {
                                        stdout_err = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                _ = sleep_until(wake) => {}
            }
        }

        if scanned != last_done_reported
            && last_progress.is_none_or(|t| t.elapsed() >= Duration::from_millis(200))
        {
            if writer.emit_progress(scanned, total, hits).is_err() {
                stdout_err = true;
                break;
            }
            last_done_reported = scanned;
            last_progress = Some(Instant::now());
        }
    }

    // Cancel and cleanly drain all in-flight candidate tasks (sending TCP RST and wiping keys).
    scan_cancel.cancel();
    while join_set.join_next().await.is_some() {}

    if stdout_err {
        return ScoutExitCode::StdoutErr;
    }
    if fatal_err {
        return ScoutExitCode::RuntimeErr;
    }
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if writer
        .emit_done(scanned, hits, elapsed_ms, aborted)
        .is_err()
    {
        return ScoutExitCode::StdoutErr;
    }
    ScoutExitCode::Ok
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::SocketAddr;

    use base64::Engine;

    use super::*;
    use crate::config::parse_config_bytes;
    use crate::crypto::{
        aead_open_nonce, aead_seal_nonce, blake2s128_mac, blake2s256, blake2s256_pair, wg_kdf1,
        wg_kdf2, wg_kdf3, wg_nonce, x25519_dh, x25519_public,
    };
    use crate::netpkt::build_icmp_echo_reply;

    struct SharedSink(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct MockResponderConfig {
        server_priv: [u8; 32],
        client_pub: [u8; 32],
        psk: [u8; 32],
        colo: String,
        loc: String,
        warp: String,
        tg_accept: bool,
        drop_durability_after: Option<usize>,
        drop_round0_tail: bool,
        drop_first_init_require_newer_tai: bool,
        rst_after_trace_body: bool,
    }

    /// Minimal Noise_IKpsk2 WireGuard responder for deterministic localhost end-to-end tests.
    async fn spawn_mock_wg_server(
        cfg: MockResponderConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let server_pub = x25519_public(&cfg.server_priv);
            let mut buf = [0u8; 2048];
            let mut tx = [0u8; 2048];
            let mut send_key = [0u8; 32];
            let mut recv_key = [0u8; 32];
            let mut client_idx = 0u32;
            let server_idx = 0x55AA_1234u32;
            let mut send_ctr = 0u64;
            let mut established = false;
            let mut dur_replied = 0usize;
            let mut dropped_first_tai: Option<[u8; 12]> = None;

            let warp_line = if cfg.warp.is_empty() {
                String::new()
            } else {
                format!("warp={}\n", cfg.warp)
            };
            let trace_body = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nfl=1f1\nh=cp.cloudflare.com\ncolo={}\nloc={}\n{warp_line}",
                cfg.colo, cfg.loc
            );

            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if n == WG_INIT_SIZE && buf[0] == 1 {
                    // Verify Noise_IKpsk2 Message 1 (ignoring WARP reserved bytes [1..4]).
                    let mut init = [0u8; WG_INIT_SIZE];
                    init.copy_from_slice(&buf[..WG_INIT_SIZE]);
                    init[1..4].fill(0);

                    let mac1_key = blake2s256_pair(b"mac1----", &server_pub);
                    let expected_mac1 = blake2s128_mac(&mac1_key, &init[..116]);
                    if init[116..132] != expected_mac1 {
                        continue;
                    }

                    client_idx = u32::from_le_bytes([init[4], init[5], init[6], init[7]]);
                    let mut e_pub = [0u8; 32];
                    e_pub.copy_from_slice(&init[8..40]);

                    let c0 = blake2s256(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
                    let h_id = blake2s256_pair(&c0, b"WireGuard v1 zx2c4 Jason@zx2c4.com");
                    let h0 = blake2s256_pair(&h_id, &server_pub);

                    let c = wg_kdf1(&c0, &e_pub);
                    let h = blake2s256_pair(&h0, &e_pub);

                    let Some(es) = x25519_dh(&cfg.server_priv, &e_pub) else {
                        continue;
                    };
                    let (c, k1) = wg_kdf2(&c, &es);
                    let mut got_static = [0u8; 32];
                    if aead_open_nonce(&k1, &wg_nonce(0), &init[40..88], &h, &mut got_static)
                        .is_err()
                        || got_static != cfg.client_pub
                    {
                        continue;
                    }
                    let h = blake2s256_pair(&h, &init[40..88]);

                    let Some(ss) = x25519_dh(&cfg.server_priv, &cfg.client_pub) else {
                        continue;
                    };
                    let (c, k2) = wg_kdf2(&c, &ss);
                    let mut tai = [0u8; 12];
                    if aead_open_nonce(&k2, &wg_nonce(0), &init[88..116], &h, &mut tai).is_err() {
                        continue;
                    }
                    if cfg.drop_first_init_require_newer_tai {
                        match dropped_first_tai {
                            None => {
                                dropped_first_tai = Some(tai);
                                continue;
                            }
                            Some(first_tai) if tai <= first_tai => {
                                // Strict WireGuard replay check: drop duplicate/stale TAI64N.
                                continue;
                            }
                            Some(_) => {}
                        }
                    }
                    let h = blake2s256_pair(&h, &init[88..116]);

                    // Build Message 2 response
                    let mut resp_e_priv = [0u8; 32];
                    os_random(&mut resp_e_priv).unwrap();
                    let resp_e_pub = x25519_public(&resp_e_priv);

                    let c = wg_kdf1(&c, &resp_e_pub);
                    let h = blake2s256_pair(&h, &resp_e_pub);

                    let ee = x25519_dh(&resp_e_priv, &e_pub).unwrap();
                    let c = wg_kdf1(&c, &ee);
                    let se = x25519_dh(&resp_e_priv, &cfg.client_pub).unwrap();
                    let c = wg_kdf1(&c, &se);
                    let (c, tau, k) = wg_kdf3(&c, &cfg.psk);
                    let h = blake2s256_pair(&h, &tau);

                    let mut resp = [0u8; WG_RESP_SIZE];
                    resp[0] = 2;
                    resp[4..8].copy_from_slice(&server_idx.to_le_bytes());
                    resp[8..12].copy_from_slice(&client_idx.to_le_bytes());
                    resp[12..44].copy_from_slice(&resp_e_pub);
                    aead_seal_nonce(&k, &wg_nonce(0), &[], &h, &mut resp[44..60]).unwrap();
                    let mac1_client = blake2s256_pair(b"mac1----", &cfg.client_pub);
                    let m1 = blake2s128_mac(&mac1_client, &resp[..60]);
                    resp[60..76].copy_from_slice(&m1);

                    // Responder's recv_key = initiator's send_key; responder's send_key = initiator's recv_key.
                    let (init_send, init_recv) = wg_kdf2(&c, &[]);
                    recv_key = init_send;
                    send_key = init_recv;
                    send_ctr = 0;
                    established = true;
                    let _ = sock.send_to(&resp, peer).await;
                } else if established && n >= WG_DATA_OVERHEAD && buf[0] == 4 {
                    let ctr = u64::from_le_bytes([
                        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
                    ]);
                    let mut pt = [0u8; 2048];
                    let Ok(m) =
                        aead_open_nonce(&recv_key, &wg_nonce(ctr), &buf[16..n], &[], &mut pt)
                    else {
                        continue;
                    };
                    let Some(pi) = parse_ipv4_packet(&pt[..m]) else {
                        continue;
                    };

                    let mut replies: Vec<Vec<u8>> = Vec::new();
                    if pi.proto == 1 && pi.icmp_type == 8 {
                        if pi.icmp_seq >= 100 {
                            if cfg.drop_round0_tail && (102..132).contains(&pi.icmp_seq) {
                                continue;
                            }
                            if let Some(limit) = cfg.drop_durability_after
                                && dur_replied >= limit
                            {
                                continue;
                            }
                            dur_replied += 1;
                        }
                        let mut out = vec![0u8; 20 + 8 + pi.data.len()];
                        let len = build_icmp_echo_reply(
                            &mut out,
                            pi.dst,
                            pi.src,
                            1,
                            pi.icmp_id,
                            pi.icmp_seq,
                            pi.data,
                        );
                        out.truncate(len);
                        replies.push(out);
                    } else if pi.proto == 6 {
                        if (pi.flags & TCPF_SYN) != 0 && (pi.flags & TCPF_ACK) == 0 {
                            if pi.dport == 443 {
                                let flags = if cfg.tg_accept {
                                    TCPF_SYN | TCPF_ACK
                                } else {
                                    TCPF_RST | TCPF_ACK
                                };
                                let mut out = vec![0u8; 64];
                                let len = build_tcp(
                                    &mut out,
                                    pi.dst,
                                    pi.src,
                                    2,
                                    pi.dport,
                                    pi.sport,
                                    5000,
                                    pi.seq.wrapping_add(1),
                                    flags,
                                    0,
                                    &[],
                                );
                                out.truncate(len);
                                replies.push(out);
                            } else if pi.dport == 80 {
                                let mut out = vec![0u8; 64];
                                let len = build_tcp(
                                    &mut out,
                                    pi.dst,
                                    pi.src,
                                    3,
                                    pi.dport,
                                    pi.sport,
                                    7000,
                                    pi.seq.wrapping_add(1),
                                    TCPF_SYN | TCPF_ACK,
                                    0,
                                    &[],
                                );
                                out.truncate(len);
                                replies.push(out);
                            }
                        } else if !pi.data.is_empty() && pi.dport == 80 {
                            // Split HTTP trace response into 2 segments sent out-of-order to test TcpReassembler!
                            let body = trace_body.as_bytes();
                            let mid = body.len() / 2;
                            let mut seg2 = vec![0u8; 512];
                            let tail_flags = if cfg.rst_after_trace_body {
                                TCPF_PSH | TCPF_ACK
                            } else {
                                TCPF_PSH | TCPF_ACK | TCPF_FIN
                            };
                            let l2 = build_tcp(
                                &mut seg2,
                                pi.dst,
                                pi.src,
                                4,
                                pi.dport,
                                pi.sport,
                                7001 + mid as u32,
                                pi.seq.wrapping_add(pi.data.len() as u32),
                                tail_flags,
                                0,
                                &body[mid..],
                            );
                            seg2.truncate(l2);
                            let mut seg1 = vec![0u8; 512];
                            let l1 = build_tcp(
                                &mut seg1,
                                pi.dst,
                                pi.src,
                                5,
                                pi.dport,
                                pi.sport,
                                7001,
                                pi.seq.wrapping_add(pi.data.len() as u32),
                                TCPF_PSH | TCPF_ACK,
                                0,
                                &body[..mid],
                            );
                            seg1.truncate(l1);
                            replies.push(seg2);
                            replies.push(seg1);
                            if cfg.rst_after_trace_body {
                                let mut rst = vec![0u8; 64];
                                let lr = build_tcp(
                                    &mut rst,
                                    pi.dst,
                                    pi.src,
                                    6,
                                    pi.dport,
                                    pi.sport,
                                    7001 + body.len() as u32,
                                    pi.seq.wrapping_add(pi.data.len() as u32),
                                    TCPF_RST | TCPF_ACK,
                                    0,
                                    &[],
                                );
                                rst.truncate(lr);
                                replies.push(rst);
                            }
                        }
                    }

                    for plain in replies {
                        let padded_len = plain.len().div_ceil(16) * 16;
                        let mut padded = vec![0u8; padded_len];
                        padded[..plain.len()].copy_from_slice(&plain);
                        let c = send_ctr;
                        send_ctr += 1;
                        tx[0] = 4;
                        tx[1..4].fill(0);
                        tx[4..8].copy_from_slice(&client_idx.to_le_bytes());
                        tx[8..16].copy_from_slice(&c.to_le_bytes());
                        aead_seal_nonce(
                            &send_key,
                            &wg_nonce(c),
                            &padded,
                            &[],
                            &mut tx[16..16 + padded_len + 16],
                        )
                        .unwrap();
                        let _ = sock.send_to(&tx[..16 + padded_len + 16], peer).await;
                    }
                }
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn full_four_stage_wg_awg_probe_e2e_hit_and_rejects() {
        let client_priv = [0x11u8; 32];
        let client_pub = x25519_public(&client_priv);
        let server_priv = [0x22u8; 32];
        let server_pub = x25519_public(&server_priv);
        let psk = [0x33u8; 32];

        let (addr_good, h1) = spawn_mock_wg_server(MockResponderConfig {
            server_priv,
            client_pub,
            psk,
            colo: "FRA".into(),
            loc: "DE".into(),
            warp: "on".into(),
            tg_accept: true,
            drop_durability_after: None,
            drop_round0_tail: false,
            drop_first_init_require_newer_tai: false,
            rst_after_trace_body: false,
        })
        .await;
        let (addr_dme, h2) = spawn_mock_wg_server(MockResponderConfig {
            server_priv,
            client_pub,
            psk,
            colo: "DME".into(),
            loc: "RU".into(),
            warp: "on".into(),
            tg_accept: true,
            drop_durability_after: None,
            drop_round0_tail: false,
            drop_first_init_require_newer_tai: false,
            rst_after_trace_body: false,
        })
        .await;
        let (addr_torn, h3) = spawn_mock_wg_server(MockResponderConfig {
            server_priv,
            client_pub,
            psk,
            colo: "AMS".into(),
            loc: "NL".into(),
            warp: "on".into(),
            tg_accept: true,
            drop_durability_after: Some(0),
            drop_round0_tail: false,
            drop_first_init_require_newer_tai: false,
            rst_after_trace_body: false,
        })
        .await;

        let b64 = |k: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(k);
        let json_cfg = format!(
            r#"{{
                "private_key": "{}",
                "peer_public_key": "{}",
                "preshared_key": "{}",
                "reserved": [7, 8, 9],
                "endpoints": ["{}", "{}", "{}"],
                "awg": {{"jc": 2, "jmin": 16, "jmax": 48, "i": ["deadbeef"]}},
                "probe_trace": true,
                "probe_tg": true,
                "require_tg": true,
                "emit_rejects": true,
                "durability_pings": 3,
                "durability_interval_ms": 40,
                "timeout_ms": 500,
                "concurrency": 4
            }}"#,
            b64(&client_priv),
            b64(&server_pub),
            b64(&psk),
            addr_good,
            addr_dme,
            addr_torn
        );

        let cfg = parse_config_bytes(json_cfg.as_bytes()).unwrap();
        let sink_buf = Arc::new(Mutex::new(Vec::new()));
        let writer = ScoutEventWriter::new(Box::new(SharedSink(Arc::clone(&sink_buf))));

        let exit = run_wg_scan(&cfg, &writer, CancellationToken::new()).await;
        h1.abort();
        h2.abort();
        h3.abort();
        assert_eq!(exit, ScoutExitCode::Ok);

        let raw = String::from_utf8(sink_buf.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        assert_eq!(events.first().unwrap()["type"], "start");
        assert_eq!(events.first().unwrap()["total"], 3);

        let hits: Vec<&serde_json::Value> = events.iter().filter(|e| e["type"] == "hit").collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["endpoint"], addr_good.to_string());
        assert_eq!(hits[0]["colo"], "FRA");
        assert_eq!(hits[0]["loc"], "DE");
        assert_eq!(hits[0]["warp"], "on");
        assert_eq!(hits[0]["tg_ok"], true);

        let rejects: Vec<&serde_json::Value> =
            events.iter().filter(|e| e["type"] == "reject").collect();
        assert_eq!(rejects.len(), 2);
        assert!(
            rejects.iter().any(|r| {
                r["endpoint"] == addr_dme.to_string() && r["reason"] == "colo_excluded"
            })
        );
        assert!(
            rejects
                .iter()
                .any(|r| { r["endpoint"] == addr_torn.to_string() && r["reason"] == "torn_down" })
        );

        let done = events.last().unwrap();
        assert_eq!(done["type"], "done");
        assert_eq!(done["scanned"], 3);
        assert_eq!(done["hits"], 1);
        assert_eq!(done["aborted"], false);
    }

    struct FailingSink;
    impl Write for FailingSink {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    #[tokio::test]
    async fn proton_multi_peer_targets_durability_retry_max_hits_and_stdout_err() {
        let client_priv = [0x41u8; 32];
        let client_pub = x25519_public(&client_priv);
        let srv1_priv = [0x51u8; 32];
        let srv1_pub = x25519_public(&srv1_priv);
        let srv2_priv = [0x61u8; 32];
        let srv2_pub = x25519_public(&srv2_priv);
        let zero_psk = [0u8; 32];

        // Server 1 drops round-0 tail (seqs 102, 103), triggering round-1 retry (seqs 132..135) which passes!
        let (addr1, h1) = spawn_mock_wg_server(MockResponderConfig {
            server_priv: srv1_priv,
            client_pub,
            psk: zero_psk,
            colo: "AMS".into(),
            loc: "NL".into(),
            warp: "off".into(),
            tg_accept: true,
            drop_durability_after: None,
            drop_round0_tail: true,
            drop_first_init_require_newer_tai: false,
            rst_after_trace_body: false,
        })
        .await;
        let (addr2, h2) = spawn_mock_wg_server(MockResponderConfig {
            server_priv: srv2_priv,
            client_pub,
            psk: zero_psk,
            colo: "NRT".into(),
            loc: "JP".into(),
            warp: "off".into(),
            tg_accept: true,
            drop_durability_after: None,
            drop_round0_tail: false,
            drop_first_init_require_newer_tai: false,
            rst_after_trace_body: false,
        })
        .await;

        let b64 = |k: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(k);
        let json_cfg = format!(
            r#"{{
                "private_key": "{}",
                "targets": [
                    {{"endpoint": "{}", "peer_public_key": "{}", "tunnel_ip": "10.2.0.2", "label": "NL-FREE#1"}},
                    {{"endpoint": "{}", "peer_public_key": "{}", "tunnel_ip": "10.2.0.2", "label": "JP-FREE#2"}}
                ],
                "max_hits": 1,
                "durability_pings": 4,
                "durability_interval_ms": 40,
                "timeout_ms": 250,
                "concurrency": 1
            }}"#,
            b64(&client_priv),
            addr1,
            b64(&srv1_pub),
            addr2,
            b64(&srv2_pub),
        );
        let cfg = parse_config_bytes(json_cfg.as_bytes()).unwrap();

        // Broken stdout returns ScoutExitCode::StdoutErr (exit 3)
        let broken_writer = ScoutEventWriter::new(Box::new(FailingSink));
        assert_eq!(
            run_wg_scan(&cfg, &broken_writer, CancellationToken::new()).await,
            ScoutExitCode::StdoutErr
        );

        // Normal run with max_hits=1 and concurrency=1 recovers on durability retry round 1 & stops after 1st target
        let sink_buf = Arc::new(Mutex::new(Vec::new()));
        let writer = ScoutEventWriter::new(Box::new(SharedSink(Arc::clone(&sink_buf))));
        assert_eq!(
            run_wg_scan(&cfg, &writer, CancellationToken::new()).await,
            ScoutExitCode::Ok
        );
        h1.abort();
        h2.abort();

        let raw = String::from_utf8(sink_buf.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let hits: Vec<&serde_json::Value> = events.iter().filter(|e| e["type"] == "hit").collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["label"], "NL-FREE#1");
        assert_eq!(hits[0]["colo"], "AMS");
        let done = events.last().unwrap();
        assert_eq!(done["type"], "done");
        assert_eq!(done["hits"], 1);
        assert_eq!(done["scanned"], 1);
        assert_eq!(done["aborted"], false);
    }

    #[tokio::test]
    async fn wg_scan_cancellation_sets_aborted_true_and_excludes_in_flight_from_scanned() {
        let client_priv = [0x71u8; 32];
        let server_pub = x25519_public(&[0x72u8; 32]);
        let b64 = |k: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(k);
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap();

        let cfg = parse_config_bytes(
            format!(
                r#"{{"private_key":"{}","peer_public_key":"{}","endpoints":["{}"],"timeout_ms":5000}}"#,
                b64(&client_priv),
                b64(&server_pub),
                addr
            )
            .as_bytes(),
        )
        .unwrap();
        let sink_buf = Arc::new(Mutex::new(Vec::new()));
        let writer = ScoutEventWriter::new(Box::new(SharedSink(Arc::clone(&sink_buf))));
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            cancel_bg.cancel();
        });

        assert_eq!(run_wg_scan(&cfg, &writer, cancel).await, ScoutExitCode::Ok);
        drop(silent);

        let raw = String::from_utf8(sink_buf.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let done = events.last().unwrap();
        assert_eq!(done["type"], "done");
        assert_eq!(done["aborted"], true);
        assert_eq!(done["scanned"], 0);
    }

    #[tokio::test]
    async fn send_handshake_burst_clamps_out_of_range_and_inverted_jmin_jmax() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.connect(addr).await.unwrap();

        // 1. Both > 1280 -> clamped to 1280
        let awg_clamped = AwgConfig {
            jc: 2,
            jmin: 2000,
            jmax: 1500,
            init_pkts: Default::default(),
        };
        let init_pkt = [0x5Au8; WG_INIT_SIZE];
        let mut rng = SplitMix64::new(9);
        send_handshake_burst(&cli, &awg_clamped, &init_pkt, &mut rng).await;

        let mut buf = [0u8; 2048];
        for i in 0..3 {
            let n = tokio::time::timeout(Duration::from_secs(1), srv.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if i < 2 {
                assert_eq!(n, 1280);
            } else {
                assert_eq!(n, WG_INIT_SIZE);
                assert_eq!(&buf[..n], &init_pkt);
            }
        }

        // 2. Inverted after clamping (jmin=2000 -> 1280, jmax=100 -> 100) exercises the swap branch
        let awg_inverted = AwgConfig {
            jc: 4,
            jmin: 2000,
            jmax: 100,
            init_pkts: Default::default(),
        };
        send_handshake_burst(&cli, &awg_inverted, &init_pkt, &mut rng).await;
        for i in 0..5 {
            let n = tokio::time::timeout(Duration::from_secs(1), srv.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if i < 4 {
                assert!((100..=1280).contains(&n), "unexpected junk len {n}");
            } else {
                assert_eq!(n, WG_INIT_SIZE);
                assert_eq!(&buf[..n], &init_pkt);
            }
        }
    }

    #[tokio::test]
    async fn stage1_retry_uses_fresh_tai64n_and_stage3_rst_preserves_trace() {
        let client_priv = [0x81u8; 32];
        let client_pub = x25519_public(&client_priv);
        let server_priv = [0x82u8; 32];
        let server_pub = x25519_public(&server_priv);
        let psk = [0x83u8; 32];

        // Omit `warp=` so `trace.has_all()` stays false on body arrival and ONLY the
        // `TCPF_RST` finalization branch sets `trace_done = true; trace_ok = true;`.
        let (addr, h_srv) = spawn_mock_wg_server(MockResponderConfig {
            server_priv,
            client_pub,
            psk,
            colo: "HEL".into(),
            loc: "FI".into(),
            warp: String::new(),
            tg_accept: false,
            drop_durability_after: None,
            drop_round0_tail: false,
            drop_first_init_require_newer_tai: true,
            rst_after_trace_body: true,
        })
        .await;

        let b64 = |k: &[u8; 32]| base64::engine::general_purpose::STANDARD.encode(k);
        let json_cfg = format!(
            r#"{{
                "private_key": "{}",
                "peer_public_key": "{}",
                "preshared_key": "{}",
                "endpoints": ["{}"],
                "timeout_ms": 600,
                "probe_trace": true,
                "require_trace": true,
                "probe_tg": false,
                "durability_pings": 0
            }}"#,
            b64(&client_priv),
            b64(&server_pub),
            b64(&psk),
            addr,
        );
        let cfg = parse_config_bytes(json_cfg.as_bytes()).unwrap();
        let sink_buf = Arc::new(Mutex::new(Vec::new()));
        let writer = ScoutEventWriter::new(Box::new(SharedSink(Arc::clone(&sink_buf))));
        assert_eq!(
            run_wg_scan(&cfg, &writer, CancellationToken::new()).await,
            ScoutExitCode::Ok
        );
        h_srv.abort();

        let raw = String::from_utf8(sink_buf.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let hits: Vec<&serde_json::Value> = events.iter().filter(|e| e["type"] == "hit").collect();
        assert_eq!(hits.len(), 1, "events: {raw}");
        assert_eq!(hits[0]["colo"], "HEL");
        assert_eq!(hits[0]["loc"], "FI");
    }
}
