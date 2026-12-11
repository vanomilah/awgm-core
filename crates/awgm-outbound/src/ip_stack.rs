use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, OwnedPermit};
use tokio::sync::{Mutex, oneshot};

use awgm_proto::{BoxFuture, L3Channel, L3TunnelInfo, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, resolve_target_with_opts};

#[cfg(target_pointer_width = "64")]
const MAX_STACK_TCP_FLOWS: usize = 192;
#[cfg(not(target_pointer_width = "64"))]
const MAX_STACK_TCP_FLOWS: usize = 128;
const MAX_STACK_UDP_PORTS: usize = 1024;
#[cfg(target_pointer_width = "64")]
const TCP_SOCKET_BUF_BYTES: usize = 128 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const TCP_SOCKET_BUF_BYTES: usize = 64 * 1024;
const TCP_FLOW_CHANNEL_CAP: usize = 16;
const TCP_SYN_TIMEOUT_SECS: u64 = 10;
const TCP_ESTABLISHED_TIMEOUT_SECS: u64 = 60;
const EPHEMERAL_PORT_MIN: u16 = 10_000;
const EPHEMERAL_PORT_MAX: u16 = 39_999;
const L3_NAT_PORT_BASE: u16 = 40_000;
const L3_NAT_SLOT_SIZE: u16 = 6_000;
const L3_NAT_SLOTS: usize = 4;
const DEFAULT_ORPHANED_FIN_WAIT2_TIMEOUT: Duration = Duration::from_secs(15);

/// Configuration for the shared userspace virtual IPv4/IPv6 stack used by L3 tunnel
/// outbounds (`wireguard`, `awg`, `masque`).
#[derive(Debug, Clone)]
pub struct VirtualIpConfig {
    pub local_v4: Option<(Ipv4Addr, u8)>,
    pub local_v6: Option<(Ipv6Addr, u8)>,
    pub mtu: usize,
}

impl VirtualIpConfig {
    pub fn ipv4_addr(&self) -> Option<Ipv4Addr> {
        self.local_v4.map(|(ip, _)| ip)
    }

    pub fn ipv6_addr(&self) -> Option<Ipv6Addr> {
        self.local_v6.map(|(ip, _)| ip)
    }
}

/// Shared L3 bypass hub allowing up to `L3_NAT_SLOTS` concurrent `tun` / `tun-mux` inbounds
/// to forward raw IPv4/IPv6 packets straight through a WireGuard / AWG / MASQUE tunnel
/// without double TCP termination, while coexisting cleanly with `VirtualIpStack`
/// (which exclusively uses ports `10_000..=39_999`).
pub struct L3Hub {
    ip_cfg: VirtualIpConfig,
    tx_to_tunnel: mpsc::Sender<Vec<u8>>,
    slots: std::sync::RwLock<[Option<mpsc::Sender<Vec<u8>>>; L3_NAT_SLOTS]>,
    has_any: AtomicBool,
}

impl L3Hub {
    pub fn new(ip_cfg: VirtualIpConfig, tx_to_tunnel: mpsc::Sender<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self {
            ip_cfg,
            tx_to_tunnel,
            slots: std::sync::RwLock::new([const { None }; L3_NAT_SLOTS]),
            has_any: AtomicBool::new(false),
        })
    }

    /// Attaches a new L3 consumer with an exclusive disjoint NAT port range inside `40_000..=63_999`.
    pub fn attach(&self) -> Result<L3Channel> {
        if self.tx_to_tunnel.is_closed() {
            bail!("L3 tunnel outbound channel is closed");
        }
        let mut slots = self.slots.write().unwrap_or_else(|e| e.into_inner());
        for s in slots.iter_mut() {
            if s.as_ref().is_some_and(|tx| tx.is_closed()) {
                *s = None;
            }
        }
        let Some(slot_idx) = slots.iter().position(Option::is_none) else {
            bail!(
                "maximum concurrent L3 TUN attachments ({L3_NAT_SLOTS}) reached for this endpoint"
            );
        };
        let (tx, rx) = mpsc::channel(1024);
        slots[slot_idx] = Some(tx);
        self.has_any.store(true, Ordering::Release);
        let nat_port_min = L3_NAT_PORT_BASE + (slot_idx as u16) * L3_NAT_SLOT_SIZE;
        let nat_port_max = nat_port_min + L3_NAT_SLOT_SIZE - 1;
        Ok(L3Channel {
            info: L3TunnelInfo {
                local_v4: self.ip_cfg.ipv4_addr(),
                local_v6: self.ip_cfg.ipv6_addr(),
                mtu: self.ip_cfg.mtu,
                nat_port_min,
                nat_port_max,
            },
            tx: self.tx_to_tunnel.clone(),
            rx,
        })
    }
}

/// Zero-extra-task inbound L3 packet dispatcher shared by WireGuard/AWG/MASQUE engines.
#[derive(Clone)]
pub struct L3Dispatcher {
    stack_tx: mpsc::Sender<Vec<u8>>,
    hub: Option<Arc<L3Hub>>,
}

impl L3Dispatcher {
    pub fn new(stack_tx: mpsc::Sender<Vec<u8>>, hub: Arc<L3Hub>) -> Self {
        Self {
            stack_tx,
            hub: Some(hub),
        }
    }

    #[cfg(test)]
    pub fn standalone(stack_tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            stack_tx,
            hub: None,
        }
    }

    pub fn dispatch(&self, pkt: Vec<u8>) {
        if let Some(hub) = &self.hub
            && hub.has_any.load(Ordering::Acquire)
            && let Some(port) = extract_inbound_l3_demux_port(&pkt)
            && port >= L3_NAT_PORT_BASE
        {
            let slot_idx = ((port - L3_NAT_PORT_BASE) / L3_NAT_SLOT_SIZE) as usize;
            if slot_idx < L3_NAT_SLOTS {
                let mut closed = false;
                {
                    let slots = hub.slots.read().unwrap_or_else(|e| e.into_inner());
                    if let Some(tx) = &slots[slot_idx]
                        && let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(pkt)
                    {
                        closed = true;
                    }
                }
                if closed {
                    let mut slots = hub.slots.write().unwrap_or_else(|e| e.into_inner());
                    if slots[slot_idx].as_ref().is_some_and(|tx| tx.is_closed()) {
                        slots[slot_idx] = None;
                    }
                    let any = slots.iter().any(Option::is_some);
                    hub.has_any.store(any, Ordering::Release);
                }
                return;
            }
        }
        let _ = self.stack_tx.try_send(pkt);
    }
}

/// Extracts the destination port (TCP/UDP) or ICMP Echo ID (or embedded original source
/// port/ID in ICMP Error replies) used to demux inbound tunnel packets between
/// `VirtualIpStack` (`10_000..=39_999`) and `L3Hub` NAT slots (`40_000..=63_999`).
fn extract_inbound_l3_demux_port(pkt: &[u8]) -> Option<u16> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if ihl < 20 || total_len < ihl || total_len > pkt.len() {
                return None;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag & 0x1fff) != 0 {
                return None;
            }
            match pkt[9] {
                6 | 17 if total_len >= ihl + 4 => {
                    Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]))
                }
                1 if total_len >= ihl + 8 => match pkt[ihl] {
                    0 => Some(u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]])),
                    3 | 11 | 12 if total_len >= ihl + 8 + 20 + 8 => {
                        let inner = &pkt[ihl + 8..total_len];
                        if inner[0] >> 4 != 4 {
                            return None;
                        }
                        let inner_frag = u16::from_be_bytes([inner[6], inner[7]]);
                        if (inner_frag & 0x1fff) != 0 {
                            return None;
                        }
                        let inner_ihl = ((inner[0] & 0x0f) as usize) * 4;
                        if inner_ihl < 20 || inner.len() < inner_ihl + 8 {
                            return None;
                        }
                        match inner[9] {
                            6 | 17 => {
                                Some(u16::from_be_bytes([inner[inner_ihl], inner[inner_ihl + 1]]))
                            }
                            1 if inner[inner_ihl] == 8 => Some(u16::from_be_bytes([
                                inner[inner_ihl + 4],
                                inner[inner_ihl + 5],
                            ])),
                            _ => None,
                        }
                    }
                    _ => None,
                },
                _ => None,
            }
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let total_len = 40 + payload_len;
            if total_len > pkt.len() {
                return None;
            }
            match pkt[6] {
                6 | 17 if total_len >= 44 => Some(u16::from_be_bytes([pkt[42], pkt[43]])),
                58 if total_len >= 48 => match pkt[40] {
                    129 => Some(u16::from_be_bytes([pkt[44], pkt[45]])),
                    1..=4 if total_len >= 48 + 40 + 8 => {
                        let inner = &pkt[48..total_len];
                        if inner[0] >> 4 != 6 || inner.len() < 48 {
                            return None;
                        }
                        match inner[6] {
                            6 | 17 => Some(u16::from_be_bytes([inner[40], inner[41]])),
                            58 if inner[40] == 128 => {
                                Some(u16::from_be_bytes([inner[44], inner[45]]))
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                },
                _ => None,
            }
        }
        _ => None,
    }
}

/// Shared userspace IP/TCP/UDP stack running over any L3 packet transport
/// (`tx_to_tunnel` / `rx_from_tunnel`).
pub struct VirtualIpStack {
    cfg: VirtualIpConfig,
    tx_to_tunnel: mpsc::Sender<Vec<u8>>,
    cmd_tx: mpsc::Sender<StackCommand>,
    wake_tx: mpsc::Sender<()>,
    ip_id: Arc<AtomicU16>,
    active_tcp_flows: Arc<AtomicUsize>,
    _loop_guard: Arc<LoopAbortGuard>,
}

struct LoopAbortGuard(tokio::task::JoinHandle<()>);

impl Drop for LoopAbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum StackCommand {
    ConnectTcp {
        remote: SocketAddr,
        reply: oneshot::Sender<Result<VirtualTcpStream>>,
    },
    BindUdp {
        tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
        reply: oneshot::Sender<Result<u16>>,
    },
    UnbindUdp {
        port: u16,
    },
}

impl VirtualIpStack {
    /// Starts the userspace IP stack background loop wired to `tx_to_tunnel` and `rx_from_tunnel`.
    pub fn spawn(
        cfg: VirtualIpConfig,
        tx_to_tunnel: mpsc::Sender<Vec<u8>>,
        rx_from_tunnel: mpsc::Receiver<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        Self::spawn_inner(
            cfg,
            tx_to_tunnel,
            rx_from_tunnel,
            DEFAULT_ORPHANED_FIN_WAIT2_TIMEOUT,
        )
    }

    fn spawn_inner(
        mut cfg: VirtualIpConfig,
        tx_to_tunnel: mpsc::Sender<Vec<u8>>,
        rx_from_tunnel: mpsc::Receiver<Vec<u8>>,
        fin_wait2_timeout: Duration,
    ) -> Result<Arc<Self>> {
        if cfg.local_v4.is_none() && cfg.local_v6.is_none() {
            bail!("virtual IP stack requires at least one local IPv4 or IPv6 address");
        }
        cfg.mtu = cfg.mtu.clamp(576, 9000);
        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let (wake_tx, wake_rx) = mpsc::channel(128);
        let ip_id = Arc::new(AtomicU16::new(1));
        let active_tcp_flows = Arc::new(AtomicUsize::new(0));

        let loop_cfg = cfg.clone();
        let loop_tx_tunnel = tx_to_tunnel.clone();
        let loop_wake_tx = wake_tx.clone();
        let loop_active_tcp = Arc::clone(&active_tcp_flows);
        let handle = tokio::spawn(async move {
            run_ip_stack_loop(
                loop_cfg,
                loop_tx_tunnel,
                rx_from_tunnel,
                cmd_rx,
                loop_wake_tx,
                wake_rx,
                loop_active_tcp,
                fin_wait2_timeout,
            )
            .await;
        });

        Ok(Arc::new(Self {
            cfg,
            tx_to_tunnel,
            cmd_tx,
            wake_tx,
            ip_id,
            active_tcp_flows,
            _loop_guard: Arc::new(LoopAbortGuard(handle)),
        }))
    }

    pub fn active_tcp_flows(&self) -> usize {
        self.active_tcp_flows.load(Ordering::Relaxed)
    }

    pub fn supports_ipv4(&self) -> bool {
        self.cfg.local_v4.is_some()
    }

    pub fn supports_ipv6(&self) -> bool {
        self.cfg.local_v6.is_some()
    }

    /// Resolves `target` (honoring `dial_opts.domain_resolver`) and opens a TCP stream
    /// through the virtual IP stack, trying all resolved addresses matching our configured IP families.
    pub async fn dial_tcp(
        &self,
        target: &TargetAddr,
        dial_opts: &DialOptions,
    ) -> Result<ProxyStream> {
        let addrs = resolve_target_with_opts(target, dial_opts).await?;
        let mut last_err = None;
        for addr in addrs {
            match addr {
                SocketAddr::V4(_) if !self.supports_ipv4() => continue,
                SocketAddr::V6(_) if !self.supports_ipv6() => continue,
                _ => {}
            }
            match self.dial_tcp_ip(addr, dial_opts.connect_timeout).await {
                Ok(stream) => return Ok(Box::new(stream)),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            anyhow::anyhow!(
                "no compatible IP address family for {target} (v4={}, v6={})",
                self.supports_ipv4(),
                self.supports_ipv6()
            )
        }))
    }

    /// Opens a single TCP connection to a resolved `SocketAddr` through `smoltcp`.
    pub async fn dial_tcp_ip(
        &self,
        remote: SocketAddr,
        connect_timeout: Duration,
    ) -> Result<VirtualTcpStream> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::ConnectTcp {
                remote,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("virtual IP stack stopped"))?;
        let _ = self.wake_tx.try_send(());

        tokio::time::timeout(connect_timeout, reply_rx)
            .await
            .map_err(|_| anyhow::anyhow!("TCP connect timeout to {remote} over virtual IP stack"))?
            .map_err(|_| anyhow::anyhow!("virtual IP stack dropped TCP connect reply"))?
    }

    /// Allocates an ephemeral UDP socket on the virtual IP stack capable of multiplexing
    /// arbitrary IPv4/IPv6 destinations.
    pub async fn dial_udp(&self, dial_opts: DialOptions) -> Result<Box<dyn PacketStream>> {
        let (pkt_tx, pkt_rx) = mpsc::channel(256);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::BindUdp {
                tx: pkt_tx,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("virtual IP stack stopped"))?;
        let _ = self.wake_tx.try_send(());

        let local_port = reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("virtual IP stack dropped UDP bind reply"))??;

        Ok(Box::new(VirtualUdpStream {
            local_port,
            local_v4: self.cfg.ipv4_addr(),
            local_v6: self.cfg.ipv6_addr(),
            tx_to_tunnel: self.tx_to_tunnel.clone(),
            cmd_tx: self.cmd_tx.clone(),
            rx: Mutex::new(pkt_rx),
            ip_id: Arc::clone(&self.ip_id),
            dial_opts,
        }))
    }
}

struct VirtualUdpStream {
    local_port: u16,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    tx_to_tunnel: mpsc::Sender<Vec<u8>>,
    cmd_tx: mpsc::Sender<StackCommand>,
    rx: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    ip_id: Arc<AtomicU16>,
    dial_opts: DialOptions,
}

impl Drop for VirtualUdpStream {
    fn drop(&mut self) {
        // Close `rx` BEFORE enqueuing `UnbindUdp` so `tx.is_closed()` is guaranteed `true`
        // when the stack loop handles `UnbindUdp` on another thread.
        self.rx.get_mut().close();
        let _ = self.cmd_tx.try_send(StackCommand::UnbindUdp {
            port: self.local_port,
        });
    }
}

impl PacketStream for VirtualUdpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let addrs = resolve_target_with_opts(target, &self.dial_opts)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            let remote = addrs
                .into_iter()
                .find(|a| match a {
                    SocketAddr::V4(_) => self.local_v4.is_some(),
                    SocketAddr::V6(_) => self.local_v6.is_some(),
                })
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        format!("no compatible IP family for UDP target {target}"),
                    )
                })?;

            let pkt = match remote {
                SocketAddr::V4(dst) => {
                    let src = self.local_v4.ok_or_else(|| {
                        io::Error::new(io::ErrorKind::AddrNotAvailable, "no local IPv4 address")
                    })?;
                    let id = self.ip_id.fetch_add(1, Ordering::Relaxed);
                    build_ipv4_udp_packet(src, self.local_port, *dst.ip(), dst.port(), data, id)?
                }
                SocketAddr::V6(dst) => {
                    let src = self.local_v6.ok_or_else(|| {
                        io::Error::new(io::ErrorKind::AddrNotAvailable, "no local IPv6 address")
                    })?;
                    build_ipv6_udp_packet(src, self.local_port, *dst.ip(), dst.port(), data)?
                }
            };

            self.tx_to_tunnel
                .send(pkt)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tunnel TX closed"))?;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let Some((payload, src)) = rx.recv().await else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "virtual UDP socket closed",
                ));
            };
            let n = payload.len().min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            Ok((n, TargetAddr::Ip(src)))
        })
    }
}

struct TcpClientFlow {
    handle: SocketHandle,
    local_port: u16,
    connecting: Option<oneshot::Sender<Result<VirtualTcpStream>>>,
    to_app: Option<mpsc::Sender<Vec<u8>>>,
    from_app: Option<mpsc::Receiver<Vec<u8>>>,
    graceful_shutdown: Arc<AtomicBool>,
    pending_up: Vec<u8>,
    up_eof: bool,
    connected_ever: bool,
    orphaned_fin_wait2_since: Option<Instant>,
}

#[allow(clippy::too_many_arguments)]
async fn run_ip_stack_loop(
    cfg: VirtualIpConfig,
    tx_to_tunnel: mpsc::Sender<Vec<u8>>,
    mut rx_from_tunnel: mpsc::Receiver<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<StackCommand>,
    wake_tx: mpsc::Sender<()>,
    mut wake_rx: mpsc::Receiver<()>,
    active_tcp_flows: Arc<AtomicUsize>,
    fin_wait2_timeout: Duration,
) {
    let mut device = VirtualIpDevice::new(cfg.mtu);
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    let mut seed = [0u8; 8];
    let _ = awgm_crypto::random_bytes(&mut seed);
    iface_cfg.random_seed = u64::from_le_bytes(seed);

    let start_instant = Instant::now();
    let mut iface = Interface::new(iface_cfg, &mut device, smol_now(start_instant));
    iface.update_ip_addrs(|ips| {
        if let Some((v4, prefix)) = cfg.local_v4 {
            let _ = ips.push(IpCidr::new(IpAddress::Ipv4(v4), prefix));
        }
        if let Some((v6, prefix)) = cfg.local_v6 {
            let _ = ips.push(IpCidr::new(IpAddress::Ipv6(v6), prefix));
        }
    });
    if let Some((v4, _)) = cfg.local_v4 {
        let _ = iface.routes_mut().add_default_ipv4_route(v4);
    }
    if let Some((v6, _)) = cfg.local_v6 {
        let _ = iface.routes_mut().add_default_ipv6_route(v6);
    }

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: Vec<TcpClientFlow> = Vec::new();
    let mut used_tcp_ports: HashSet<u16> = HashSet::new();
    let mut udp_ports: HashMap<u16, mpsc::Sender<(Vec<u8>, SocketAddr)>> = HashMap::new();
    let mut next_tcp_port: u16 = EPHEMERAL_PORT_MIN;
    let mut next_udp_port: u16 = EPHEMERAL_PORT_MIN;

    loop {
        // 1. Poll smoltcp state machine
        let now = smol_now(start_instant);
        iface.poll(now, &mut device, &mut sockets);

        // 2. Pump all active TCP client flows
        let mut idx = 0;
        while idx < tcp_flows.len() {
            let flow = &mut tcp_flows[idx];
            let sock = sockets.get_mut::<tcp::Socket>(flow.handle);
            let state = sock.state();

            // Check connecting flows
            if let Some(reply) = flow.connecting.take() {
                if reply.is_closed() {
                    // Caller timed out or dropped the connect future
                    sock.abort();
                } else if matches!(state, TcpState::Established | TcpState::CloseWait) {
                    sock.set_timeout(Some(SmolDuration::from_secs(TCP_ESTABLISHED_TIMEOUT_SECS)));
                    let (to_app_tx, to_app_rx) = mpsc::channel(TCP_FLOW_CHANNEL_CAP);
                    let (from_app_tx, from_app_rx) = mpsc::channel(TCP_FLOW_CHANNEL_CAP);
                    let stream = VirtualTcpStream::new(
                        to_app_rx,
                        from_app_tx,
                        wake_tx.clone(),
                        Arc::clone(&flow.graceful_shutdown),
                    );
                    if reply.send(Ok(stream)).is_ok() {
                        flow.to_app = Some(to_app_tx);
                        flow.from_app = Some(from_app_rx);
                        flow.connected_ever = true;
                    } else {
                        sock.abort();
                    }
                } else if state == TcpState::Closed {
                    let _ = reply.send(Err(anyhow::anyhow!(
                        "TCP connection refused or timed out in virtual IP stack"
                    )));
                } else {
                    flow.connecting = Some(reply);
                }
            }

            if flow.connected_ever {
                // Pump app -> smoltcp FIRST so a graceful write_all + shutdown + drop drains
                // queued upload bytes before observing `to_app.is_closed()`.
                while sock.can_send() {
                    if !flow.pending_up.is_empty() {
                        match sock.send_slice(&flow.pending_up) {
                            Ok(sent) if sent > 0 => {
                                flow.pending_up.drain(..sent);
                                if !flow.pending_up.is_empty() {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    let Some(rx) = &mut flow.from_app else {
                        break;
                    };
                    match rx.try_recv() {
                        Ok(chunk) if chunk.is_empty() => {
                            flow.up_eof = true;
                            sock.close();
                            break;
                        }
                        Ok(chunk) => {
                            if let Ok(sent) = sock.send_slice(&chunk)
                                && sent < chunk.len()
                            {
                                flow.pending_up.extend_from_slice(&chunk[sent..]);
                                break;
                            }
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.from_app = None;
                            break;
                        }
                    }
                }

                // smoltcp -> app (download)
                let mut app_rx_closed = false;
                while sock.can_recv() {
                    let mut closed = false;
                    {
                        let Some(sender) = &flow.to_app else {
                            break;
                        };
                        match sender.try_reserve() {
                            Ok(permit) => {
                                let mut tmp = vec![0u8; 16_384];
                                match sock.recv_slice(&mut tmp) {
                                    Ok(n) if n > 0 => {
                                        tmp.truncate(n);
                                        permit.send(tmp);
                                    }
                                    _ => break,
                                }
                            }
                            Err(mpsc::error::TrySendError::Full(())) => break,
                            Err(mpsc::error::TrySendError::Closed(())) => {
                                closed = true;
                            }
                        }
                    }
                    if closed {
                        app_rx_closed = true;
                        flow.to_app = None;
                        break;
                    }
                }
                if !sock.can_recv() && !sock.may_recv() && flow.to_app.is_some() {
                    // Remote peer sent FIN -> signal clean EOF to reader
                    flow.to_app = None;
                }

                // Detect VirtualTcpStream drop even when both `can_recv()` and `can_send()` are false
                // (e.g., idle remote or prior remote FIN + full/zero-windowed TX buffer) so sockets/ports never leak.
                if flow.to_app.as_ref().is_some_and(|tx| tx.is_closed()) {
                    app_rx_closed = true;
                    flow.to_app = None;
                }
                let graceful_shutdown = flow.graceful_shutdown.load(Ordering::Acquire);
                let app_tx_gone = flow.from_app.is_none()
                    || flow.from_app.as_ref().is_some_and(|rx| rx.is_closed());
                let tx_empty = flow.from_app.as_ref().is_none_or(|rx| rx.is_empty());
                let has_unsent_up = !flow.pending_up.is_empty() || !tx_empty;
                if app_rx_closed || app_tx_gone {
                    if !graceful_shutdown
                        && app_rx_closed
                        && !flow.up_eof
                        && (!sock.can_send() || !has_unsent_up)
                    {
                        // Abrupt drop without shutdown while remote may still send (or stalled TX):
                        // abort immediately to free 256 KiB buffers + ephemeral port.
                        flow.pending_up.clear();
                        flow.to_app = None;
                        flow.from_app = None;
                        flow.up_eof = true;
                        sock.abort();
                    } else if (!graceful_shutdown || !sock.may_send())
                        && !sock.can_send()
                        && has_unsent_up
                    {
                        // Ungraceful drop with full TX, or remote already rejected/closed writes:
                        // abort to avoid leaking buffers. Graceful shutdown while `sock.may_send()`
                        // is preserved so uploads > 128 KiB drain cleanly before FIN (bounded by
                        // smoltcp's 60s socket timeout if the peer stops ACKing).
                        flow.pending_up.clear();
                        flow.to_app = None;
                        flow.from_app = None;
                        flow.up_eof = true;
                        sock.abort();
                    } else if app_tx_gone && !flow.up_eof && !has_unsent_up {
                        // All upload data drained (either after graceful shutdown or after clean remote FIN).
                        flow.from_app = None;
                        flow.up_eof = true;
                        sock.close();
                    }
                }

                // Only close in CloseWait after all queued upload bytes are drained
                let from_app_done = flow
                    .from_app
                    .as_ref()
                    .is_none_or(|rx| rx.is_closed() && rx.is_empty());
                if sock.state() == TcpState::CloseWait
                    && flow.pending_up.is_empty()
                    && (flow.up_eof || from_app_done)
                {
                    sock.close();
                }

                // RFC 1122 §4.2.2.13 + bounded FIN_WAIT_2 timeout (Linux tcp_fin_timeout):
                // once the application has both gracefully closed writes (FIN ACKed -> FinWait2)
                // and dropped its reader (`to_app` is None), abort immediately on unread peer data
                // or once `fin_wait2_timeout` elapses while the peer stays silently open, so
                // 256 KiB buffers / ports cannot be pinned indefinitely.
                if flow.to_app.is_none() && flow.up_eof && sock.state() == TcpState::FinWait2 {
                    if sock.can_recv() {
                        sock.abort();
                    } else {
                        let since = *flow
                            .orphaned_fin_wait2_since
                            .get_or_insert_with(Instant::now);
                        if since.elapsed() >= fin_wait2_timeout {
                            sock.abort();
                        }
                    }
                } else {
                    flow.orphaned_fin_wait2_since = None;
                }
            }

            idx += 1;
        }

        // 3. Re-poll smoltcp in a burst to emit full TCP congestion windows (not 1 MSS/tick)
        // and apply backpressure when `tx_to_tunnel` is momentarily full instead of dropping.
        const MAX_EGRESS_BURST_POLLS: usize = 64;
        let poll_ts = smol_now(start_instant);
        let _ = iface.poll(poll_ts, &mut device, &mut sockets);
        for _ in 0..MAX_EGRESS_BURST_POLLS {
            while device.tx_queue.front().is_some() {
                match tx_to_tunnel.try_reserve() {
                    Ok(permit) => {
                        let pkt = device.tx_queue.pop_front().unwrap();
                        permit.send(pkt);
                    }
                    Err(mpsc::error::TrySendError::Full(())) => break,
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        device.tx_queue.clear();
                        break;
                    }
                }
            }
            if !device.tx_queue.is_empty() {
                break;
            }
            if iface.poll_egress(poll_ts, &mut device, &mut sockets)
                == smoltcp::iface::PollResult::None
                && device.tx_queue.is_empty()
            {
                break;
            }
        }
        while device.tx_queue.front().is_some() {
            match tx_to_tunnel.try_reserve() {
                Ok(permit) => {
                    let pkt = device.tx_queue.pop_front().unwrap();
                    permit.send(pkt);
                }
                Err(mpsc::error::TrySendError::Full(())) => break,
                Err(mpsc::error::TrySendError::Closed(())) => {
                    device.tx_queue.clear();
                    break;
                }
            }
        }

        // Reap sockets that transitioned to Closed after smoltcp has emitted any final segments
        // and all remaining buffered download bytes have been drained to the app (or app dropped).
        let mut idx = 0;
        while idx < tcp_flows.len() {
            let sock = sockets.get::<tcp::Socket>(tcp_flows[idx].handle);
            let has_download_sink = tcp_flows[idx]
                .to_app
                .as_ref()
                .is_some_and(|tx| !tx.is_closed());
            if sock.state() == TcpState::Closed
                && tcp_flows[idx].connecting.is_none()
                && !(sock.can_recv() && has_download_sink)
            {
                let removed = tcp_flows.swap_remove(idx);
                sockets.remove(removed.handle);
                used_tcp_ports.remove(&removed.local_port);
            } else {
                idx += 1;
            }
        }
        active_tcp_flows.store(tcp_flows.len(), Ordering::Relaxed);

        // 4. Compute exact sleep duration until next smoltcp timer (idle-friendly when no flows)
        let wait_dur = if !device.tx_queue.is_empty() {
            Duration::from_millis(1)
        } else if tcp_flows.is_empty() {
            Duration::from_secs(60)
        } else {
            match iface.poll_delay(smol_now(start_instant), &sockets) {
                Some(d) if d == SmolDuration::ZERO => {
                    tokio::task::yield_now().await;
                    continue;
                }
                Some(d) => {
                    Duration::from_micros(d.total_micros().max(250)).min(Duration::from_millis(50))
                }
                None => Duration::from_millis(50),
            }
        };

        tokio::select! {
            _ = tokio::time::sleep(wait_dur) => {}
            _ = wake_rx.recv() => {
                while wake_rx.try_recv().is_ok() {}
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                handle_stack_command(
                    cmd,
                    &cfg,
                    &mut iface,
                    &mut sockets,
                    &mut tcp_flows,
                    &mut used_tcp_ports,
                    &mut udp_ports,
                    &mut next_tcp_port,
                    &mut next_udp_port,
                );
                while let Ok(cmd) = cmd_rx.try_recv() {
                    handle_stack_command(
                        cmd,
                        &cfg,
                        &mut iface,
                        &mut sockets,
                        &mut tcp_flows,
                        &mut used_tcp_ports,
                        &mut udp_ports,
                        &mut next_tcp_port,
                        &mut next_udp_port,
                    );
                }
            }
            maybe_pkt = rx_from_tunnel.recv() => {
                let Some(pkt) = maybe_pkt else {
                    break;
                };
                dispatch_inbound_ip_packet(pkt, &cfg, &mut device, &mut udp_ports);
                for _ in 0..64 {
                    match rx_from_tunnel.try_recv() {
                        Ok(p) => dispatch_inbound_ip_packet(p, &cfg, &mut device, &mut udp_ports),
                        Err(_) => break,
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_stack_command(
    cmd: StackCommand,
    cfg: &VirtualIpConfig,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    tcp_flows: &mut Vec<TcpClientFlow>,
    used_tcp_ports: &mut HashSet<u16>,
    udp_ports: &mut HashMap<u16, mpsc::Sender<(Vec<u8>, SocketAddr)>>,
    next_tcp_port: &mut u16,
    next_udp_port: &mut u16,
) {
    match cmd {
        StackCommand::ConnectTcp { remote, reply } => {
            if tcp_flows.len() >= MAX_STACK_TCP_FLOWS {
                let _ = reply.send(Err(anyhow::anyhow!(
                    "virtual IP stack TCP flow limit ({MAX_STACK_TCP_FLOWS}) reached"
                )));
                return;
            }
            let local_ip = match remote {
                SocketAddr::V4(_) => match cfg.ipv4_addr() {
                    Some(v4) => IpAddress::Ipv4(v4),
                    None => {
                        let _ = reply.send(Err(anyhow::anyhow!("no local IPv4 tunnel address")));
                        return;
                    }
                },
                SocketAddr::V6(_) => match cfg.ipv6_addr() {
                    Some(v6) => IpAddress::Ipv6(v6),
                    None => {
                        let _ = reply.send(Err(anyhow::anyhow!("no local IPv6 tunnel address")));
                        return;
                    }
                },
            };
            let Some(local_port) =
                alloc_ephemeral_port(next_tcp_port, |p| used_tcp_ports.contains(&p))
            else {
                let _ = reply.send(Err(anyhow::anyhow!("no free ephemeral TCP ports")));
                return;
            };
            let remote_ep = match remote {
                SocketAddr::V4(v4) => IpEndpoint::new(IpAddress::Ipv4(*v4.ip()), v4.port()),
                SocketAddr::V6(v6) => IpEndpoint::new(IpAddress::Ipv6(*v6.ip()), v6.port()),
            };
            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]);
            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
            sock.set_keep_alive(Some(SmolDuration::from_secs(30)));
            sock.set_timeout(Some(SmolDuration::from_secs(TCP_SYN_TIMEOUT_SECS)));
            if let Err(e) = sock.connect(iface.context(), remote_ep, (local_ip, local_port)) {
                let _ = reply.send(Err(anyhow::anyhow!("smoltcp connect failed: {e:?}")));
                return;
            }
            let handle = sockets.add(sock);
            used_tcp_ports.insert(local_port);
            tcp_flows.push(TcpClientFlow {
                handle,
                local_port,
                connecting: Some(reply),
                to_app: None,
                from_app: None,
                graceful_shutdown: Arc::new(AtomicBool::new(false)),
                pending_up: Vec::new(),
                up_eof: false,
                connected_ever: false,
                orphaned_fin_wait2_since: None,
            });
        }
        StackCommand::BindUdp { tx, reply } => {
            // Reclaim ports whose VirtualUdpStream was dropped while `cmd_tx` was full.
            udp_ports.retain(|_, existing| !existing.is_closed());
            if udp_ports.len() >= MAX_STACK_UDP_PORTS {
                let _ = reply.send(Err(anyhow::anyhow!(
                    "virtual IP stack UDP port limit ({MAX_STACK_UDP_PORTS}) reached"
                )));
                return;
            }
            let Some(port) = alloc_ephemeral_port(next_udp_port, |p| udp_ports.contains_key(&p))
            else {
                let _ = reply.send(Err(anyhow::anyhow!("no free ephemeral UDP ports")));
                return;
            };
            udp_ports.insert(port, tx);
            let _ = reply.send(Ok(port));
        }
        StackCommand::UnbindUdp { port } => {
            if udp_ports.get(&port).is_some_and(|tx| tx.is_closed()) {
                udp_ports.remove(&port);
            }
        }
    }
}

fn alloc_ephemeral_port(cursor: &mut u16, is_used: impl Fn(u16) -> bool) -> Option<u16> {
    for _ in 0..1024 {
        let p = *cursor;
        *cursor = if p >= EPHEMERAL_PORT_MAX {
            EPHEMERAL_PORT_MIN
        } else {
            p + 1
        };
        if !is_used(p) {
            return Some(p);
        }
    }
    None
}

fn dispatch_inbound_ip_packet(
    pkt: Vec<u8>,
    cfg: &VirtualIpConfig,
    device: &mut VirtualIpDevice,
    udp_ports: &mut HashMap<u16, mpsc::Sender<(Vec<u8>, SocketAddr)>>,
) {
    if pkt.is_empty() {
        return;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if ihl < 20 || total_len < ihl || total_len > pkt.len() {
                return;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if pkt[9] == 17 && (frag & 0x3fff) == 0 && total_len >= ihl + 8 {
                let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                if cfg.ipv4_addr() == Some(dst_ip) {
                    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                    let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
                    if udp_len >= 8 && ihl + udp_len <= total_len {
                        let mut remove_port = false;
                        if let Some(tx) = udp_ports.get(&dst_port) {
                            let payload = pkt[ihl + 8..ihl + udp_len].to_vec();
                            let src_sa = SocketAddr::new(IpAddr::V4(src_ip), src_port);
                            if let Err(mpsc::error::TrySendError::Closed(_)) =
                                tx.try_send((payload, src_sa))
                            {
                                remove_port = true;
                            }
                            if remove_port {
                                udp_ports.remove(&dst_port);
                            }
                            return;
                        }
                    }
                }
            }
            device.rx_queue.push_back(pkt[..total_len].to_vec());
        }
        6 => {
            if pkt.len() < 40 {
                return;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let total_len = 40 + payload_len;
            if total_len > pkt.len() {
                return;
            }
            if pkt[6] == 17 && payload_len >= 8 {
                let mut dst_bytes = [0u8; 16];
                dst_bytes.copy_from_slice(&pkt[24..40]);
                let dst_ip = Ipv6Addr::from(dst_bytes);
                if cfg.ipv6_addr() == Some(dst_ip) {
                    let mut src_bytes = [0u8; 16];
                    src_bytes.copy_from_slice(&pkt[8..24]);
                    let src_ip = Ipv6Addr::from(src_bytes);
                    let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
                    let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
                    let udp_len = u16::from_be_bytes([pkt[44], pkt[45]]) as usize;
                    if udp_len >= 8 && 40 + udp_len <= total_len {
                        let mut remove_port = false;
                        if let Some(tx) = udp_ports.get(&dst_port) {
                            let payload = pkt[48..40 + udp_len].to_vec();
                            let src_sa = SocketAddr::new(IpAddr::V6(src_ip), src_port);
                            if let Err(mpsc::error::TrySendError::Closed(_)) =
                                tx.try_send((payload, src_sa))
                            {
                                remove_port = true;
                            }
                            if remove_port {
                                udp_ports.remove(&dst_port);
                            }
                            return;
                        }
                    }
                }
            }
            device.rx_queue.push_back(pkt[..total_len].to_vec());
        }
        _ => {}
    }
}

fn smol_now(start: Instant) -> SmolInstant {
    SmolInstant::from_micros(start.elapsed().as_micros() as i64)
}

// ---- smoltcp Virtual IP Device ----

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct VirtualRxToken(Vec<u8>);

impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VirtualTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VirtualTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        if self.0.len() < 1024 {
            self.0.push_back(buf);
        }
        r
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VirtualRxToken;
    type TxToken<'a> = VirtualTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx_queue
            .pop_front()
            .map(|pkt| (VirtualRxToken(pkt), VirtualTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= 128 {
            return None;
        }
        Some(VirtualTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ---- AsyncRead + AsyncWrite TCP Stream Wrapper ----

type ReserveFut = Pin<Box<dyn Future<Output = Result<OwnedPermit<Vec<u8>>, ()>> + Send>>;

pub struct VirtualTcpStream {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    wake_tx: mpsc::Sender<()>,
    graceful_shutdown: Arc<AtomicBool>,
    read_buf: Vec<u8>,
    read_pos: usize,
    pending_reserve: Option<ReserveFut>,
    shutdown_sent: bool,
}

impl VirtualTcpStream {
    fn new(
        rx: mpsc::Receiver<Vec<u8>>,
        tx: mpsc::Sender<Vec<u8>>,
        wake_tx: mpsc::Sender<()>,
        graceful_shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self {
            rx,
            tx,
            wake_tx,
            graceful_shutdown,
            read_buf: Vec::new(),
            read_pos: 0,
            pending_reserve: None,
            shutdown_sent: false,
        }
    }

    fn poll_permit(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<OwnedPermit<Vec<u8>>>> {
        if let Some(fut) = &mut self.pending_reserve {
            return match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(p)) => {
                    self.pending_reserve = None;
                    Poll::Ready(Ok(p))
                }
                Poll::Ready(Err(())) => {
                    self.pending_reserve = None;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "virtual TCP channel closed",
                    )))
                }
            };
        }
        match self.tx.clone().try_reserve_owned() {
            Ok(p) => Poll::Ready(Ok(p)),
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual TCP channel closed",
            ))),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let tx = self.tx.clone();
                let mut fut: ReserveFut =
                    Box::pin(async move { tx.reserve_owned().await.map_err(|_| ()) });
                match fut.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.pending_reserve = Some(fut);
                        Poll::Pending
                    }
                    Poll::Ready(Ok(p)) => Poll::Ready(Ok(p)),
                    Poll::Ready(Err(())) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "virtual TCP channel closed",
                    ))),
                }
            }
        }
    }
}

impl Drop for VirtualTcpStream {
    fn drop(&mut self) {
        self.rx.close();
        self.pending_reserve = None;
        let _ = self.wake_tx.try_send(());
    }
}

impl AsyncRead for VirtualTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.read_pos < this.read_buf.len() {
            let avail = &this.read_buf[this.read_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.read_pos += n;
            if this.read_pos >= this.read_buf.len() {
                this.read_buf.clear();
                this.read_pos = 0;
            }
            let _ = this.wake_tx.try_send(());
            return Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.read_buf = chunk;
                    this.read_pos = n;
                }
                let _ = this.wake_tx.try_send(());
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for VirtualTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual TCP stream shut down",
            )));
        }
        match this.poll_permit(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(permit)) => {
                let n = buf.len().min(16_384);
                permit.send(buf[..n].to_vec());
                let _ = this.wake_tx.try_send(());
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let _ = self.wake_tx.try_send(());
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        match this.poll_permit(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => {
                this.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(permit)) => {
                this.shutdown_sent = true;
                this.graceful_shutdown.store(true, Ordering::Release);
                permit.send(Vec::new());
                let _ = this.wake_tx.try_send(());
                Poll::Ready(Ok(()))
            }
        }
    }
}

// ---- RFC 791 / RFC 768 / RFC 8200 IP + UDP Packet & Checksum Helpers ----

pub fn internet_checksum_fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn internet_checksum_sum(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for &c in chunks {
        sum += u32::from(u16::from_be_bytes(c));
    }
    if let Some(&rem) = remainder.first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    sum
}

pub fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for (idx, &c) in hdr.as_chunks::<2>().0.iter().enumerate() {
        if idx == 5 {
            continue; // skip checksum field at bytes 10..12
        }
        sum += u32::from(u16::from_be_bytes(c));
    }
    internet_checksum_fold(sum)
}

/// Decrements IPv4 TTL (and recomputes IPv4 header checksum) or IPv6 Hop Limit in place,
/// matching RFC 9484 CONNECT-IP / `connect-ip-go` forwarding semantics.
pub fn decrement_ip_ttl_in_place(pkt: &mut [u8]) -> Result<()> {
    if pkt.is_empty() {
        bail!("empty IP packet");
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                bail!("truncated IPv4 packet");
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ihl > pkt.len() {
                bail!("invalid IPv4 header length");
            }
            if pkt[8] <= 1 {
                bail!("IPv4 TTL <= 1");
            }
            pkt[8] -= 1;
            let csum = ipv4_header_checksum(&pkt[..ihl]);
            pkt[10..12].copy_from_slice(&csum.to_be_bytes());
            Ok(())
        }
        6 => {
            if pkt.len() < 40 {
                bail!("truncated IPv6 packet");
            }
            if pkt[7] <= 1 {
                bail!("IPv6 Hop Limit <= 1");
            }
            pkt[7] -= 1;
            Ok(())
        }
        v => bail!("unknown IP version {v}"),
    }
}

pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
    ip_id: u16,
) -> io::Result<Vec<u8>> {
    let udp_len = 8usize
        .checked_add(payload.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload overflow"))?;
    let total_len = 20usize
        .checked_add(udp_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "IPv4 packet overflow"))?;
    if total_len > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP datagram exceeds IPv4 max length",
        ));
    }

    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
    pkt[6] = 0x40; // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let mut sum = internet_checksum_sum(&src_ip.octets())
        + internet_checksum_sum(&dst_ip.octets())
        + 17u32
        + (udp_len as u32)
        + internet_checksum_sum(&pkt[20..]);
    let mut udp_csum = internet_checksum_fold(sum);
    if udp_csum == 0 {
        udp_csum = 0xffff;
    }
    let _ = &mut sum;
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    Ok(pkt)
}

pub fn build_ipv6_udp_packet(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let udp_len = 8usize
        .checked_add(payload.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload overflow"))?;
    if udp_len > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP datagram exceeds IPv6 payload length",
        ));
    }
    let mut pkt = vec![0u8; 40 + udp_len];
    pkt[0] = 0x60; // IPv6
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = 17; // Next Header = UDP
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());

    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[48..].copy_from_slice(payload);

    let sum = internet_checksum_sum(&src_ip.octets())
        + internet_checksum_sum(&dst_ip.octets())
        + (udp_len as u32)
        + 17u32
        + internet_checksum_sum(&pkt[40..]);
    let mut udp_csum = internet_checksum_fold(sum);
    if udp_csum == 0 {
        udp_csum = 0xffff;
    }
    pkt[46..48].copy_from_slice(&udp_csum.to_be_bytes());
    Ok(pkt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn virtual_ip_stack_udp_roundtrip_v4_and_v6() {
        let (tx_out, mut rx_out) = mpsc::channel(32);
        let (tx_in, rx_in) = mpsc::channel(32);
        let stack = VirtualIpStack::spawn(
            VirtualIpConfig {
                local_v4: Some((Ipv4Addr::new(10, 10, 0, 2), 32)),
                local_v6: Some(("fd01::2".parse().unwrap(), 128)),
                mtu: 1408,
            },
            tx_out,
            rx_in,
        )
        .unwrap();

        let udp = stack.dial_udp(DialOptions::default()).await.unwrap();

        // IPv4 echo
        let target_v4 = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        udp.send_to(b"hello-v4", &target_v4).await.unwrap();
        let raw_v4 = rx_out.recv().await.unwrap();
        assert_eq!(raw_v4[0] >> 4, 4);
        assert_eq!(raw_v4[9], 17);
        let src_port = u16::from_be_bytes([raw_v4[20], raw_v4[21]]);
        assert_eq!(&raw_v4[28..], b"hello-v4");

        let reply_v4 = build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(10, 10, 0, 2),
            src_port,
            b"world-v4",
            42,
        )
        .unwrap();
        tx_in.send(reply_v4).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"world-v4");
        assert_eq!(from, target_v4);

        // IPv6 echo
        let target_v6 = TargetAddr::Ip(SocketAddr::new(
            IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
            53,
        ));
        udp.send_to(b"hello-v6", &target_v6).await.unwrap();
        let raw_v6 = rx_out.recv().await.unwrap();
        assert_eq!(raw_v6[0] >> 4, 6);
        assert_eq!(raw_v6[6], 17);
        assert_eq!(&raw_v6[48..], b"hello-v6");

        let reply_v6 = build_ipv6_udp_packet(
            "2606:4700:4700::1111".parse().unwrap(),
            53,
            "fd01::2".parse().unwrap(),
            src_port,
            b"world-v6",
        )
        .unwrap();
        tx_in.send(reply_v6).await.unwrap();
        let (n, from6) = udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"world-v6");
        assert_eq!(from6, target_v6);
    }

    #[tokio::test]
    async fn virtual_ip_stack_tcp_echo_between_two_smoltcp_peers() {
        // Connect VirtualIpStack (10.20.0.2) to a simulated smoltcp TCP echo server (10.20.0.1:8080)
        let (c_tx, mut s_rx) = mpsc::channel::<Vec<u8>>(64);
        let (s_tx, c_rx) = mpsc::channel::<Vec<u8>>(64);

        let stack = VirtualIpStack::spawn(
            VirtualIpConfig {
                local_v4: Some((Ipv4Addr::new(10, 20, 0, 2), 32)),
                local_v6: None,
                mtu: 1408,
            },
            c_tx,
            c_rx,
        )
        .unwrap();

        let srv_task = tokio::spawn(async move {
            let mut dev = VirtualIpDevice::new(1408);
            let mut icfg = IfaceConfig::new(HardwareAddress::Ip);
            icfg.random_seed = 0x1234_5678;
            let t0 = Instant::now();
            let mut iface = Interface::new(icfg, &mut dev, smol_now(t0));
            iface.update_ip_addrs(|ips| {
                let _ = ips.push(IpCidr::new(IpAddress::v4(10, 20, 0, 1), 32));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Addr::new(10, 20, 0, 1));
            let mut sockets = SocketSet::new(vec![]);
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 65_536]),
                tcp::SocketBuffer::new(vec![0u8; 65_536]),
            );
            sock.listen(8080).unwrap();
            let h = sockets.add(sock);
            let mut echoed = 0usize;
            for _ in 0..400 {
                iface.poll(smol_now(t0), &mut dev, &mut sockets);
                let s = sockets.get_mut::<tcp::Socket>(h);
                if s.can_recv() && s.can_send() {
                    let mut tmp = [0u8; 4096];
                    if let Ok(n) = s.recv_slice(&mut tmp)
                        && n > 0
                    {
                        let _ = s.send_slice(&tmp[..n]);
                        echoed += n;
                    }
                }
                iface.poll(smol_now(t0), &mut dev, &mut sockets);
                while let Some(pkt) = dev.tx_queue.pop_front() {
                    let _ = s_tx.send(pkt).await;
                }
                if echoed >= 16_384 && sockets.get::<tcp::Socket>(h).send_queue() == 0 {
                    sockets.get_mut::<tcp::Socket>(h).close();
                    iface.poll(smol_now(t0), &mut dev, &mut sockets);
                    while let Some(pkt) = dev.tx_queue.pop_front() {
                        let _ = s_tx.send(pkt).await;
                    }
                    break;
                }
                tokio::select! {
                    Some(pkt) = s_rx.recv() => { dev.rx_queue.push_back(pkt); }
                    _ = tokio::time::sleep(Duration::from_millis(2)) => {}
                }
            }
        });

        let mut stream = stack
            .dial_tcp(
                &TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)),
                    8080,
                )),
                &DialOptions::default(),
            )
            .await
            .unwrap();
        let payload: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn dropping_idle_tcp_stream_emits_rst_and_frees_socket() {
        let (c_tx, mut s_rx) = mpsc::channel::<Vec<u8>>(64);
        let (s_tx, c_rx) = mpsc::channel::<Vec<u8>>(64);

        let stack = VirtualIpStack::spawn(
            VirtualIpConfig {
                local_v4: Some((Ipv4Addr::new(10, 21, 0, 2), 32)),
                local_v6: None,
                mtu: 1408,
            },
            c_tx,
            c_rx,
        )
        .unwrap();

        let rst_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rst_flag = Arc::clone(&rst_seen);
        let (probe_tx, mut probe_rx) = oneshot::channel::<()>();
        let srv_task = tokio::spawn(async move {
            let mut dev = VirtualIpDevice::new(1408);
            let mut icfg = IfaceConfig::new(HardwareAddress::Ip);
            icfg.random_seed = 0x9988_7766;
            let t0 = Instant::now();
            let mut iface = Interface::new(icfg, &mut dev, smol_now(t0));
            iface.update_ip_addrs(|ips| {
                let _ = ips.push(IpCidr::new(IpAddress::v4(10, 21, 0, 1), 32));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Addr::new(10, 21, 0, 1));
            let mut sockets = SocketSet::new(vec![]);
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 4096]),
                tcp::SocketBuffer::new(vec![0u8; 4096]),
            );
            sock.listen(9090).unwrap();
            let h = sockets.add(sock);
            let mut probe_sent = false;
            for _ in 0..300 {
                iface.poll(smol_now(t0), &mut dev, &mut sockets);
                if !probe_sent && probe_rx.try_recv().is_ok() {
                    let s = sockets.get_mut::<tcp::Socket>(h);
                    if s.can_send() {
                        let _ = s.send_slice(b"ping");
                        probe_sent = true;
                        iface.poll(smol_now(t0), &mut dev, &mut sockets);
                    }
                }
                while let Some(pkt) = dev.tx_queue.pop_front() {
                    let _ = s_tx.send(pkt).await;
                }
                tokio::select! {
                    Some(pkt) = s_rx.recv() => {
                        if pkt.len() >= 34 && pkt[9] == 6 && (pkt[33] & 0x04) != 0 {
                            rst_flag.store(true, Ordering::Relaxed);
                            break;
                        }
                        dev.rx_queue.push_back(pkt);
                    }
                    _ = tokio::time::sleep(Duration::from_millis(2)) => {}
                }
            }
        });

        let stream = stack
            .dial_tcp(
                &TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(10, 21, 0, 1)),
                    9090,
                )),
                &DialOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(stack.active_tcp_flows(), 1);
        // Drop immediately while peer is completely idle (can_recv == false)
        drop(stream);
        let mut freed = false;
        for _ in 0..50 {
            if stack.active_tcp_flows() == 0 {
                freed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            freed,
            "abrupt drop of idle VirtualTcpStream must immediately free socket and buffers"
        );
        // Now have the remote peer transmit a byte -> stack must reply with TCP RST
        let _ = probe_tx.send(());
        srv_task.await.unwrap();
        assert!(
            rst_seen.load(Ordering::Relaxed),
            "subsequent peer segment after abrupt drop must elicit TCP RST"
        );
    }

    #[test]
    fn ttl_decrement_updates_ipv4_checksum_and_rejects_expired() {
        let mut pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            1234,
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            b"abc",
            1,
        )
        .unwrap();
        assert_eq!(pkt[8], 64);
        decrement_ip_ttl_in_place(&mut pkt).unwrap();
        assert_eq!(pkt[8], 63);
        assert_eq!(
            u16::from_be_bytes([pkt[10], pkt[11]]),
            ipv4_header_checksum(&pkt[..20])
        );
        pkt[8] = 1;
        assert!(decrement_ip_ttl_in_place(&mut pkt).is_err());
    }

    #[tokio::test]
    async fn graceful_shutdown_drains_large_upload_after_drop() {
        // Upload 256 KiB (> 128 KiB smoltcp TX buffer), call shutdown(), then drop stream immediately;
        // verify peer receives all 256 KiB intact and sees clean FIN (no RST).
        let (c_tx, mut s_rx) = mpsc::channel::<Vec<u8>>(256);
        let (s_tx, c_rx) = mpsc::channel::<Vec<u8>>(256);

        let stack = VirtualIpStack::spawn(
            VirtualIpConfig {
                local_v4: Some((Ipv4Addr::new(10, 22, 0, 2), 32)),
                local_v6: None,
                mtu: 1408,
            },
            c_tx,
            c_rx,
        )
        .unwrap();

        let payload_len = TCP_SOCKET_BUF_BYTES + 128 * 1024;
        let payload: Vec<u8> = (0..payload_len).map(|i| ((i * 31) % 251) as u8).collect();
        let expected_len = payload.len();

        let srv_task = tokio::spawn(async move {
            let mut dev = VirtualIpDevice::new(1408);
            let mut icfg = IfaceConfig::new(HardwareAddress::Ip);
            icfg.random_seed = 0x5544_3322;
            let t0 = Instant::now();
            let mut iface = Interface::new(icfg, &mut dev, smol_now(t0));
            iface.update_ip_addrs(|ips| {
                let _ = ips.push(IpCidr::new(IpAddress::v4(10, 22, 0, 1), 32));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Addr::new(10, 22, 0, 1));
            let mut sockets = SocketSet::new(vec![]);
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 32_768]),
                tcp::SocketBuffer::new(vec![0u8; 4096]),
            );
            sock.listen(9191).unwrap();
            let h = sockets.add(sock);

            let mut received = Vec::with_capacity(expected_len);
            let mut saw_rst = false;
            let mut saw_clean_fin = false;
            for _ in 0..3000 {
                iface.poll(smol_now(t0), &mut dev, &mut sockets);
                let s = sockets.get_mut::<tcp::Socket>(h);
                while s.can_recv() {
                    let mut tmp = [0u8; 8192];
                    match s.recv_slice(&mut tmp) {
                        Ok(n) if n > 0 => received.extend_from_slice(&tmp[..n]),
                        _ => break,
                    }
                }
                if s.state() == TcpState::CloseWait && !s.can_recv() {
                    saw_clean_fin = true;
                    s.close();
                    iface.poll(smol_now(t0), &mut dev, &mut sockets);
                    while let Some(pkt) = dev.tx_queue.pop_front() {
                        let _ = s_tx.send(pkt).await;
                    }
                    break;
                }
                iface.poll(smol_now(t0), &mut dev, &mut sockets);
                while let Some(pkt) = dev.tx_queue.pop_front() {
                    let _ = s_tx.send(pkt).await;
                }
                tokio::select! {
                    Some(pkt) = s_rx.recv() => {
                        if pkt.len() >= 34 && pkt[9] == 6 && (pkt[33] & 0x04) != 0 {
                            saw_rst = true;
                        }
                        dev.rx_queue.push_back(pkt);
                        while let Ok(more) = s_rx.try_recv() {
                            if more.len() >= 34 && more[9] == 6 && (more[33] & 0x04) != 0 {
                                saw_rst = true;
                            }
                            dev.rx_queue.push_back(more);
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(2)) => {}
                }
            }
            (received, saw_clean_fin, saw_rst)
        });

        let mut stream = stack
            .dial_tcp(
                &TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(10, 22, 0, 1)),
                    9191,
                )),
                &DialOptions::default(),
            )
            .await
            .unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);

        let (received, saw_clean_fin, saw_rst) = srv_task.await.unwrap();
        assert!(!saw_rst, "graceful shutdown upload must not emit TCP RST");
        assert!(saw_clean_fin, "peer must observe clean FIN after upload");
        assert_eq!(received.len(), payload.len());
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn dropped_fin_wait_2_stream_aborts_on_unread_peer_data() {
        let (c_tx, mut s_rx) = mpsc::channel::<Vec<u8>>(128);
        let (s_tx, c_rx) = mpsc::channel::<Vec<u8>>(128);

        let stack = VirtualIpStack::spawn(
            VirtualIpConfig {
                local_v4: Some((Ipv4Addr::new(10, 23, 0, 2), 32)),
                local_v6: None,
                mtu: 1408,
            },
            c_tx,
            c_rx,
        )
        .unwrap();

        let rst_seen = Arc::new(AtomicBool::new(false));
        let rst_flag = Arc::clone(&rst_seen);
        let srv_task = tokio::spawn(async move {
            let mut dev = VirtualIpDevice::new(1408);
            let mut icfg = IfaceConfig::new(HardwareAddress::Ip);
            icfg.random_seed = 0x7766_5544;
            let t0 = Instant::now();
            let mut iface = Interface::new(icfg, &mut dev, smol_now(t0));
            iface.update_ip_addrs(|ips| {
                let _ = ips.push(IpCidr::new(IpAddress::v4(10, 23, 0, 1), 32));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Addr::new(10, 23, 0, 1));
            let mut sockets = SocketSet::new(vec![]);
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 8192]),
                tcp::SocketBuffer::new(vec![0u8; 8192]),
            );
            sock.listen(9292).unwrap();
            let h = sockets.add(sock);

            let mut sent_first = false;
            let mut sent_probe = false;
            for _ in 0..500 {
                iface.poll(smol_now(t0), &mut dev, &mut sockets);
                let s = sockets.get_mut::<tcp::Socket>(h);
                while s.can_recv() {
                    let mut tmp = [0u8; 1024];
                    if s.recv_slice(&mut tmp).unwrap_or(0) == 0 {
                        break;
                    }
                }
                // Once client FIN is received (CloseWait), send unread data without closing server side
                if s.state() == TcpState::CloseWait && !sent_first && s.can_send() {
                    let _ = s.send_slice(b"HTTP/1.1 200 OK\r\n\r\n");
                    sent_first = true;
                    iface.poll(smol_now(t0), &mut dev, &mut sockets);
                } else if sent_first && !sent_probe && s.can_send() && s.send_queue() == 0 {
                    // Second segment after client aborted socket in FinWait2 must elicit TCP RST
                    let _ = s.send_slice(b"keep-alive-follow-up");
                    sent_probe = true;
                    iface.poll(smol_now(t0), &mut dev, &mut sockets);
                }
                while let Some(pkt) = dev.tx_queue.pop_front() {
                    let _ = s_tx.send(pkt).await;
                }
                tokio::select! {
                    Some(pkt) = s_rx.recv() => {
                        if pkt.len() >= 34 && pkt[9] == 6 && (pkt[33] & 0x04) != 0 {
                            rst_flag.store(true, Ordering::Relaxed);
                            break;
                        }
                        dev.rx_queue.push_back(pkt);
                    }
                    _ = tokio::time::sleep(Duration::from_millis(2)) => {}
                }
            }
        });

        let mut stream = stack
            .dial_tcp(
                &TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(10, 23, 0, 1)),
                    9292,
                )),
                &DialOptions::default(),
            )
            .await
            .unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);

        srv_task.await.unwrap();
        let mut freed = false;
        for _ in 0..50 {
            if stack.active_tcp_flows() == 0 {
                freed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            freed,
            "dropped FinWait2 socket must be aborted and freed on unread peer data"
        );
        assert!(
            rst_seen.load(Ordering::Relaxed),
            "peer must receive TCP RST after dropped FinWait2 socket aborts on unread data"
        );
    }

    #[tokio::test]
    async fn orphaned_silent_fin_wait_2_socket_is_reaped_on_timeout() {
        let (c_tx, mut s_rx) = mpsc::channel::<Vec<u8>>(64);
        let (s_tx, c_rx) = mpsc::channel::<Vec<u8>>(64);

        let stack = VirtualIpStack::spawn_inner(
            VirtualIpConfig {
                local_v4: Some((Ipv4Addr::new(10, 24, 0, 2), 32)),
                local_v6: None,
                mtu: 1408,
            },
            c_tx,
            c_rx,
            Duration::from_millis(60),
        )
        .unwrap();

        let srv_task = tokio::spawn(async move {
            let mut dev = VirtualIpDevice::new(1408);
            let mut icfg = IfaceConfig::new(HardwareAddress::Ip);
            icfg.random_seed = 0x1122_3344;
            let t0 = Instant::now();
            let mut iface = Interface::new(icfg, &mut dev, smol_now(t0));
            iface.update_ip_addrs(|ips| {
                let _ = ips.push(IpCidr::new(IpAddress::v4(10, 24, 0, 1), 32));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Addr::new(10, 24, 0, 1));
            let mut sockets = SocketSet::new(vec![]);
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; 4096]),
                tcp::SocketBuffer::new(vec![0u8; 4096]),
            );
            sock.listen(9393).unwrap();
            let h = sockets.add(sock);

            // Peer ACKs client's data + FIN, then remains silently open in CloseWait (sends no data, no FIN)
            for _ in 0..120 {
                iface.poll(smol_now(t0), &mut dev, &mut sockets);
                let s = sockets.get_mut::<tcp::Socket>(h);
                while s.can_recv() {
                    let mut tmp = [0u8; 256];
                    if s.recv_slice(&mut tmp).unwrap_or(0) == 0 {
                        break;
                    }
                }
                iface.poll(smol_now(t0), &mut dev, &mut sockets);
                while let Some(pkt) = dev.tx_queue.pop_front() {
                    let _ = s_tx.send(pkt).await;
                }
                tokio::select! {
                    Some(pkt) = s_rx.recv() => { dev.rx_queue.push_back(pkt); }
                    _ = tokio::time::sleep(Duration::from_millis(2)) => {}
                }
            }
        });

        let mut stream = stack
            .dial_tcp(
                &TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(10, 24, 0, 1)),
                    9393,
                )),
                &DialOptions::default(),
            )
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);

        let mut freed = false;
        for _ in 0..80 {
            if stack.active_tcp_flows() == 0 {
                freed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            freed,
            "orphaned silent FinWait2 socket must be aborted and reaped after fin_wait2_timeout"
        );
        let _ = srv_task.await;
    }

    #[test]
    fn l3_hub_demuxes_nat_slots_icmp_errors_and_reclaims_closed_slots() {
        let (tx_tun, _rx_tun) = mpsc::channel(16);
        let (stack_tx, mut stack_rx) = mpsc::channel(16);
        let hub = L3Hub::new(
            VirtualIpConfig {
                local_v4: Some((Ipv4Addr::new(10, 0, 0, 2), 32)),
                local_v6: Some(("fd00::2".parse().unwrap(), 128)),
                mtu: 1408,
            },
            tx_tun,
        );
        let disp = L3Dispatcher::new(stack_tx, Arc::clone(&hub));

        // Attach slot 0 (40000..=45999) and slot 1 (46000..=51999)
        let mut ch0 = hub.attach().unwrap();
        let mut ch1 = hub.attach().unwrap();
        assert_eq!(
            (ch0.info.nat_port_min, ch0.info.nat_port_max),
            (40_000, 45_999)
        );
        assert_eq!(
            (ch1.info.nat_port_min, ch1.info.nat_port_max),
            (46_000, 51_999)
        );

        // Packet to VirtualIpStack port 15000 -> stack_rx
        let p_stack = build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            15_000,
            b"stack",
            1,
        )
        .unwrap();
        disp.dispatch(p_stack.clone());
        assert_eq!(stack_rx.try_recv().unwrap(), p_stack);

        // Packet to slot 0 NAT port 40123 -> ch0.rx
        let p_nat0 = build_ipv4_udp_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(10, 0, 0, 2),
            40_123,
            b"nat0",
            2,
        )
        .unwrap();
        disp.dispatch(p_nat0.clone());
        assert_eq!(ch0.rx.try_recv().unwrap(), p_nat0);
        assert!(stack_rx.try_recv().is_err());

        // IPv6 UDP packet to slot 1 NAT port 47000 -> ch1.rx
        let p_nat1 = build_ipv6_udp_packet(
            "2606:4700:4700::1111".parse().unwrap(),
            53,
            "fd00::2".parse().unwrap(),
            47_000,
            b"nat1-v6",
        )
        .unwrap();
        disp.dispatch(p_nat1.clone());
        assert_eq!(ch1.rx.try_recv().unwrap(), p_nat1);

        // ICMPv4 Fragmentation Needed error quoting an inner UDP packet from nat_port 40500 -> ch0.rx
        let inner = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            40_500,
            Ipv4Addr::new(8, 8, 8, 8),
            443,
            b"orig",
            3,
        )
        .unwrap();
        let icmp_len = 8 + inner.len();
        let mut icmp_err = vec![0u8; 20 + icmp_len];
        icmp_err[0] = 0x45;
        icmp_err[2..4].copy_from_slice(&((20 + icmp_len) as u16).to_be_bytes());
        icmp_err[8] = 64;
        icmp_err[9] = 1; // ICMP
        icmp_err[12..16].copy_from_slice(&[8, 8, 8, 8]);
        icmp_err[16..20].copy_from_slice(&[10, 0, 0, 2]);
        icmp_err[20] = 3; // Dest Unreachable
        icmp_err[21] = 4; // Frag Needed
        icmp_err[28..].copy_from_slice(&inner);
        disp.dispatch(icmp_err.clone());
        assert_eq!(ch0.rx.try_recv().unwrap(), icmp_err);

        // Drop slot 0 -> reclaimed cleanly on next attach
        drop(ch0);
        let ch_reclaimed = hub.attach().unwrap();
        assert_eq!(ch_reclaimed.info.nat_port_min, 40_000);
    }
}
