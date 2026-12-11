use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use portable_atomic::AtomicU64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{self, OwnedPermit};
use tokio::sync::{Mutex, oneshot, watch};

use awgm_crypto::mieru_crypto::{
    MIERU_NONCE_LEN, MIERU_TAG_LEN, MieruCipher, derive_time_keys, hash_password, round_time_2min,
    try_decrypt_stateful_init, try_decrypt_stateless,
};
use awgm_crypto::random_bytes;
use awgm_proto::config::{OutboundConfig, parse_port_range, parse_port_spec_item};
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, connect_udp_with_fallback, dial_tcp_stream};

// ---- enfein/mieru v3 wire constants ----

const METADATA_LEN: usize = 32;
const MAX_SESSION_OPEN_PAYLOAD: usize = 1024;
const MAX_TCP_PDU: usize = 32_768;
const PACKET_OVERHEAD: usize = MIERU_NONCE_LEN + METADATA_LEN + MIERU_TAG_LEN + MIERU_TAG_LEN; // 88
const MAX_UDP_WINDOW: u16 = 512;
const MAX_UDP_RECV_BUF: usize = 1024;
const UNDERLAY_IDLE_TTL_SECS: u64 = 60;

#[inline]
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
fn seq_gt(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) < 0
}

#[inline]
fn seq_ge(a: u32, b: u32) -> bool {
    !seq_lt(a, b)
}

const PROTO_OPEN_SESSION_REQ: u8 = 2;
const PROTO_OPEN_SESSION_RESP: u8 = 3;
const PROTO_CLOSE_SESSION_REQ: u8 = 4;
const PROTO_CLOSE_SESSION_RESP: u8 = 5;
const PROTO_DATA_C2S: u8 = 6;
const PROTO_DATA_S2C: u8 = 7;
const PROTO_ACK_C2S: u8 = 8;
const PROTO_ACK_S2C: u8 = 9;
const PROTO_DATA_C2S_LOW_ENTROPY: u8 = 10;
const PROTO_DATA_S2C_LOW_ENTROPY: u8 = 11;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MieruTransport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone)]
enum PortSpec {
    Single(u16),
    Range(u16, u16),
    Ranges(Vec<(u16, u16)>, usize),
}

impl PortSpec {
    fn from_ranges(ranges: Vec<(u16, u16)>) -> Result<Self> {
        if ranges.is_empty() {
            bail!("mieru requires at least one server port");
        }
        if ranges.len() == 1 {
            let (lo, hi) = ranges[0];
            return Ok(if lo == hi {
                PortSpec::Single(lo)
            } else {
                PortSpec::Range(lo, hi)
            });
        }
        let mut total = 0usize;
        for &(lo, hi) in &ranges {
            total = total.saturating_add((hi as usize - lo as usize) + 1);
        }
        Ok(PortSpec::Ranges(ranges, total.max(1)))
    }

    fn pick(&self, seq: usize) -> u16 {
        match self {
            PortSpec::Single(p) => *p,
            PortSpec::Range(lo, hi) => {
                let span = (*hi as usize - *lo as usize) + 1;
                *lo + (seq % span) as u16
            }
            PortSpec::Ranges(ranges, total) => {
                let mut idx = seq % *total;
                for &(lo, hi) in ranges {
                    let span = (hi as usize - lo as usize) + 1;
                    if idx < span {
                        return lo + idx as u16;
                    }
                    idx -= span;
                }
                ranges[0].0
            }
        }
    }
}

/// Pure-Rust `enfein/mieru` v3 outbound supporting BOTH TCP and UDP transports,
/// session multiplexing, Low-Entropy server response decoding, and SOCKS5 TCP + UDP-over-stream.
pub struct MieruOutbound {
    tag: String,
    host: String,
    ports: PortSpec,
    transport: MieruTransport,
    username: String,
    hashed_password: [u8; 32],
    max_sessions_per_underlay: usize,
    mtu: usize,
    dial_opts: DialOptions,
    tcp_underlays: Mutex<Vec<Arc<TcpUnderlay>>>,
    udp_underlays: Mutex<Vec<Arc<UdpUnderlay>>>,
    next_session_id: AtomicU32,
    port_rr: AtomicUsize,
    net_epoch: AtomicU32,
}

enum UnderlayHandle {
    Tcp(Arc<TcpUnderlay>),
    Udp(Arc<UdpUnderlay>),
}

impl UnderlayHandle {
    fn rx_count(&self) -> u64 {
        match self {
            UnderlayHandle::Tcp(u) => u.rx_count(),
            UnderlayHandle::Udp(u) => u.rx_count(),
        }
    }

    fn evict_from_pool(&self) {
        match self {
            UnderlayHandle::Tcp(u) => u.evict_from_pool(),
            UnderlayHandle::Udp(u) => u.evict_from_pool(),
        }
    }
}

impl MieruOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("mieru '{}' missing server", cfg.tag))?
            .to_string();

        let has_port = cfg.server_port.unwrap_or(0) != 0;
        let range_opt = cfg
            .port_range
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_server_ports = !cfg.server_ports.0.is_empty();
        if range_opt.is_some() && (has_port || has_server_ports) {
            bail!(
                "mieru '{}' cannot combine port_range with server_port or server_ports",
                cfg.tag
            );
        }
        let mut port_ranges: Vec<(u16, u16)> = Vec::new();
        if let Some(pr) = range_opt {
            let (lo, hi) =
                parse_port_range(pr).map_err(|e| anyhow::anyhow!("mieru '{}': {e}", cfg.tag))?;
            port_ranges.push((lo, hi));
        } else {
            if let Some(p) = cfg.server_port.filter(|&p| p != 0) {
                port_ranges.push((p, p));
            }
            for item in &cfg.server_ports.0 {
                let r = parse_port_spec_item(item)
                    .map_err(|e| anyhow::anyhow!("mieru '{}': {e}", cfg.tag))?;
                port_ranges.push(r);
            }
        }
        if port_ranges.is_empty() {
            bail!(
                "mieru '{}' requires server_port, port_range, or server_ports",
                cfg.tag
            );
        }
        let ports = PortSpec::from_ranges(port_ranges)?;

        let transport_str = match &cfg.transport {
            None => "TCP",
            Some(tf) => tf.as_name().ok_or_else(|| {
                anyhow::anyhow!("mieru '{}' transport must be \"TCP\" or \"UDP\"", cfg.tag)
            })?,
        };
        let transport = if transport_str.eq_ignore_ascii_case("udp") {
            MieruTransport::Udp
        } else if transport_str.eq_ignore_ascii_case("tcp") {
            MieruTransport::Tcp
        } else {
            bail!(
                "mieru '{}' unsupported transport '{}' (expected TCP or UDP)",
                cfg.tag,
                transport_str
            );
        };

        if transport == MieruTransport::Udp && dial_opts.detour.is_some() {
            bail!("mieru '{}' UDP transport does not support detour", cfg.tag);
        }

        let username = cfg
            .username
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("mieru '{}' missing username", cfg.tag))?
            .to_string();
        let password = cfg
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("mieru '{}' missing password", cfg.tag))?;
        if username.len() > 64 {
            bail!("mieru '{}' username exceeds 64 bytes", cfg.tag);
        }
        let hashed_password = hash_password(password.as_bytes(), username.as_bytes());

        let max_sessions_per_underlay = match cfg
            .multiplexing
            .as_deref()
            .unwrap_or("MULTIPLEXING_LOW")
            .to_ascii_uppercase()
            .as_str()
        {
            "MULTIPLEXING_OFF" | "OFF" | "NONE" => 1,
            "MULTIPLEXING_MIDDLE" | "MIDDLE" | "MEDIUM" => 32,
            "MULTIPLEXING_HIGH" | "HIGH" => 64,
            _ => 16, // MULTIPLEXING_LOW / DEFAULT
        };

        let mtu = cfg.mtu.unwrap_or(1400).clamp(576, 1500) as usize;
        let mut init_sid = [0u8; 4];
        let _ = random_bytes(&mut init_sid);
        let seed_sid = u32::from_be_bytes(init_sid).max(1);

        Ok(Self {
            tag: cfg.tag.clone(),
            host,
            ports,
            transport,
            username,
            hashed_password,
            max_sessions_per_underlay,
            mtu,
            dial_opts,
            tcp_underlays: Mutex::new(Vec::new()),
            udp_underlays: Mutex::new(Vec::new()),
            next_session_id: AtomicU32::new(seed_sid),
            port_rr: AtomicUsize::new(0),
            net_epoch: AtomicU32::new(0),
        })
    }

    fn alloc_session_id(&self) -> u32 {
        loop {
            let id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    fn next_server_target(&self) -> TargetAddr {
        let port = self
            .ports
            .pick(self.port_rr.fetch_add(1, Ordering::Relaxed));
        TargetAddr::from_host_port(&self.host, port)
    }

    async fn open_raw_session(
        &self,
        initial_payload: Vec<u8>,
    ) -> Result<(ProxyStream, UnderlayHandle, u64)> {
        match self.transport {
            MieruTransport::Tcp => self.open_tcp_session(initial_payload).await,
            MieruTransport::Udp => self.open_udp_session(initial_payload).await,
        }
    }

    async fn open_tcp_session(
        &self,
        initial_payload: Vec<u8>,
    ) -> Result<(ProxyStream, UnderlayHandle, u64)> {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        let underlay = if self.max_sessions_per_underlay <= 1 {
            // MULTIPLEXING_OFF: dial directly without holding the pool lock across connect.
            let target = self.next_server_target();
            TcpUnderlay::connect(
                &target,
                &self.dial_opts,
                self.username.clone(),
                self.hashed_password,
                dial_epoch,
            )
            .await?
        } else {
            let candidate = {
                let mut pool = self.tcp_underlays.lock().await;
                let now = unix_now_secs();
                let mut idle_kept = 0usize;
                pool.retain(|u| {
                    if !u.is_pool_eligible() || u.epoch != dial_epoch {
                        return false;
                    }
                    if u.session_count() == 0 {
                        if now.saturating_sub(u.last_rx_secs()) > UNDERLAY_IDLE_TTL_SECS
                            || idle_kept >= 1
                        {
                            return false;
                        }
                        idle_kept += 1;
                    }
                    true
                });
                // Prefer packing onto existing non-full underlays so excess ones drain and get pruned.
                pool.iter()
                    .filter(|u| u.session_count() < self.max_sessions_per_underlay)
                    .max_by_key(|u| u.session_count())
                    .cloned()
            };
            if let Some(u) = candidate {
                u
            } else {
                // Connect outside the pool lock so a cyclic `domain_resolver` detour cannot
                // self-deadlock `tcp_underlays`.
                let target = self.next_server_target();
                let u = TcpUnderlay::connect(
                    &target,
                    &self.dial_opts,
                    self.username.clone(),
                    self.hashed_password,
                    dial_epoch,
                )
                .await?;
                let mut pool = self.tcp_underlays.lock().await;
                let cur_epoch = self.net_epoch.load(Ordering::Acquire);
                pool.retain(|x| x.is_pool_eligible() && x.epoch == cur_epoch);
                if cur_epoch == dial_epoch {
                    pool.push(Arc::clone(&u));
                }
                u
            }
        };

        let rx_before = underlay.rx_count();
        let sid = self.alloc_session_id();
        let sess = match underlay
            .create_session(sid, initial_payload, self.dial_opts.connect_timeout)
            .await
        {
            Ok(s) => s,
            Err(e) => {
                // Evict wedged/blackholed underlay from pool without tearing down live siblings.
                underlay.evict_from_pool();
                return Err(e);
            }
        };
        Ok((
            Box::new(sess) as ProxyStream,
            UnderlayHandle::Tcp(underlay),
            rx_before,
        ))
    }

    async fn open_udp_session(
        &self,
        initial_payload: Vec<u8>,
    ) -> Result<(ProxyStream, UnderlayHandle, u64)> {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        let underlay = if self.max_sessions_per_underlay <= 1 {
            let target = self.next_server_target();
            UdpUnderlay::connect(
                &target,
                &self.dial_opts,
                self.username.clone(),
                self.hashed_password,
                self.mtu,
                dial_epoch,
            )
            .await?
        } else {
            let candidate = {
                let mut pool = self.udp_underlays.lock().await;
                let now = unix_now_secs();
                let mut idle_kept = 0usize;
                pool.retain(|u| {
                    if !u.is_pool_eligible() || u.epoch != dial_epoch {
                        return false;
                    }
                    if u.session_count() == 0 {
                        if now.saturating_sub(u.last_rx_secs()) > UNDERLAY_IDLE_TTL_SECS
                            || idle_kept >= 1
                        {
                            return false;
                        }
                        idle_kept += 1;
                    }
                    true
                });
                pool.iter()
                    .filter(|u| u.session_count() < self.max_sessions_per_underlay)
                    .max_by_key(|u| u.session_count())
                    .cloned()
            };
            if let Some(u) = candidate {
                u
            } else {
                // Connect outside the pool lock so a cyclic `domain_resolver` detour cannot
                // self-deadlock `udp_underlays`.
                let target = self.next_server_target();
                let u = UdpUnderlay::connect(
                    &target,
                    &self.dial_opts,
                    self.username.clone(),
                    self.hashed_password,
                    self.mtu,
                    dial_epoch,
                )
                .await?;
                let mut pool = self.udp_underlays.lock().await;
                let cur_epoch = self.net_epoch.load(Ordering::Acquire);
                pool.retain(|x| x.is_pool_eligible() && x.epoch == cur_epoch);
                if cur_epoch == dial_epoch {
                    pool.push(Arc::clone(&u));
                }
                u
            }
        };

        let rx_before = underlay.rx_count();
        let sid = self.alloc_session_id();
        let sess = underlay.create_session(sid, initial_payload)?;
        Ok((
            Box::new(sess) as ProxyStream,
            UnderlayHandle::Udp(underlay),
            rx_before,
        ))
    }
}

impl Outbound for MieruOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        match self.transport {
            MieruTransport::Tcp => "MieruTCP",
            MieruTransport::Udp => "MieruUDP",
        }
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            // Mieru server uses ClientSideAuthentication=true: send SOCKS5 CONNECT directly
            // without a 3-byte method greeting, piggybacked inside `openSessionRequest` for 0-RTT!
            let mut req = Vec::with_capacity(64);
            req.extend_from_slice(&[0x05, 0x01, 0x00]);
            target.encode_socks5(&mut req)?;

            let (mut stream, handle, rx_before) = self.open_raw_session(req).await?;
            match tokio::time::timeout(
                self.dial_opts.connect_timeout,
                read_socks5_reply(&mut stream),
            )
            .await
            {
                Ok(Ok(())) => Ok(stream),
                Ok(Err(e)) => Err(e),
                Err(_) => {
                    // Evict from pool (without tearing down live sibling streams) only if ZERO
                    // valid decrypted segments arrived since session creation (server unresponsive).
                    if handle.rx_count() == rx_before {
                        handle.evict_from_pool();
                    }
                    bail!("mieru SOCKS5 CONNECT reply timeout");
                }
            }
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            // Mieru UDP Associate: SOCKS5 CMD=0x03 with 0.0.0.0:0, then PacketOverStreamTunnel
            let req = vec![0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            let (mut stream, handle, rx_before) = self.open_raw_session(req).await?;
            match tokio::time::timeout(
                self.dial_opts.connect_timeout,
                read_socks5_reply(&mut stream),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    if handle.rx_count() == rx_before {
                        handle.evict_from_pool();
                    }
                    bail!("mieru SOCKS5 UDP ASSOCIATE reply timeout");
                }
            }

            let (r, w) = tokio::io::split(stream);
            Ok(Box::new(MieruUdpPacketStream {
                reader: Mutex::new(crate::replay::ReplayReader::new(r)),
                writer: Mutex::new(w),
            }) as Box<dyn PacketStream>)
        })
    }
}

async fn read_socks5_reply<S: AsyncRead + Unpin>(stream: &mut S) -> Result<()> {
    let mut hdr = [0u8; 3];
    stream
        .read_exact(&mut hdr)
        .await
        .context("read mieru SOCKS5 reply header")?;
    if hdr[0] != 0x05 {
        bail!("mieru invalid SOCKS5 reply version {}", hdr[0]);
    }
    if hdr[1] != 0x00 {
        bail!("mieru SOCKS5 reply error code {:#04x}", hdr[1]);
    }
    let _bind = TargetAddr::decode_socks5_async(stream)
        .await
        .context("read mieru SOCKS5 reply bind addr")?;
    Ok(())
}

// ---- Mieru UDP Associate PacketOverStreamTunnel (`0x00 + len:u16_be + socks5_udp_pkt + 0xff`) ----

struct MieruUdpPacketStream<R = ReadHalf<ProxyStream>, W = WriteHalf<ProxyStream>> {
    reader: Mutex<crate::replay::ReplayReader<R>>,
    writer: Mutex<W>,
}

impl<R, W> PacketStream for MieruUdpPacketStream<R, W>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let mut inner = Vec::with_capacity(32 + data.len());
            inner.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV + FRAG=0
            target.encode_socks5(&mut inner)?;
            inner.extend_from_slice(data);
            if inner.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mieru UDP datagram exceeds u16::MAX",
                ));
            }
            let mut framed = Vec::with_capacity(4 + inner.len());
            framed.push(0x00);
            framed.extend_from_slice(&(inner.len() as u16).to_be_bytes());
            framed.extend_from_slice(&inner);
            framed.push(0xff);

            let mut w = self.writer.lock().await;
            w.write_all(&framed).await?;
            w.flush().await?;
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut r = self.reader.lock().await;
            r.begin();
            let mut hdr = [0u8; 3];
            r.read_exact(&mut hdr).await?;
            if hdr[0] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("mieru UDP packet prefix {:#04x} != 0x00", hdr[0]),
                ));
            }
            let len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
            let mut pkt = vec![0u8; len + 1];
            r.read_exact(&mut pkt).await?;
            if pkt[len] != 0xff {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("mieru UDP packet suffix {:#04x} != 0xff", pkt[len]),
                ));
            }
            let body = &pkt[..len];
            if body.len() < 4 || body[0] != 0 || body[1] != 0 || body[2] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SOCKS5 UDP header inside mieru tunnel",
                ));
            }
            let (addr, consumed) = TargetAddr::decode_socks5_slice(&body[3..])?;
            let payload = &body[3 + consumed..];
            let n = payload.len().min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            r.commit();
            Ok((n, addr))
        })
    }
}

// ---- Mieru v3 Metadata & Low-Entropy Codec ----

#[derive(Debug, Clone)]
enum SegmentMeta {
    Session(SessionMeta),
    DataAck(DataAckMeta),
}

#[derive(Debug, Clone, Copy)]
struct SessionMeta {
    protocol: u8,
    timestamp: u32,
    session_id: u32,
    seq: u32,
    status_code: u8,
    payload_len: u16,
    suffix_len: u8,
}

#[derive(Debug, Clone, Copy)]
struct DataAckMeta {
    protocol: u8,
    low_entropy_mode: u8,
    timestamp: u32,
    session_id: u32,
    seq: u32,
    unack_seq: u32,
    window_size: u16,
    fragment: u8,
    prefix_len: u8,
    payload_len: u16,
    suffix_len: u8,
    low_entropy_mask: u32,
    extracted_payload_len: u16,
    low_entropy_mask_rotation: u8,
}

#[derive(Debug, Clone)]
struct IncomingSeg {
    meta: SegmentMeta,
    payload: Vec<u8>,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn current_timestamp_min() -> u32 {
    (unix_now_secs() / 60) as u32
}

impl SessionMeta {
    fn marshal(&self) -> [u8; METADATA_LEN] {
        let mut b = [0u8; METADATA_LEN];
        b[0] = self.protocol;
        let ts = if self.timestamp == 0 {
            current_timestamp_min()
        } else {
            self.timestamp
        };
        b[2..6].copy_from_slice(&ts.to_be_bytes());
        b[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        b[10..14].copy_from_slice(&self.seq.to_be_bytes());
        b[14] = self.status_code;
        b[15..17].copy_from_slice(&self.payload_len.to_be_bytes());
        b[17] = self.suffix_len;
        b
    }

    fn unmarshal(b: &[u8]) -> Result<Self> {
        if b.len() != METADATA_LEN {
            bail!("invalid session metadata length {}", b.len());
        }
        let protocol = b[0];
        if !matches!(
            protocol,
            PROTO_OPEN_SESSION_REQ
                | PROTO_OPEN_SESSION_RESP
                | PROTO_CLOSE_SESSION_REQ
                | PROTO_CLOSE_SESSION_RESP
        ) {
            bail!("invalid session protocol {protocol}");
        }
        let ts = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
        if current_timestamp_min().abs_diff(ts) > 2 {
            bail!("mieru session timestamp out of range");
        }
        let payload_len = u16::from_be_bytes([b[15], b[16]]);
        if payload_len as usize > MAX_SESSION_OPEN_PAYLOAD {
            bail!("mieru session payload length {payload_len} exceeds {MAX_SESSION_OPEN_PAYLOAD}");
        }
        Ok(Self {
            protocol,
            timestamp: ts,
            session_id: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
            seq: u32::from_be_bytes([b[10], b[11], b[12], b[13]]),
            status_code: b[14],
            payload_len,
            suffix_len: b[17],
        })
    }
}

impl DataAckMeta {
    fn marshal(&self) -> [u8; METADATA_LEN] {
        let mut b = [0u8; METADATA_LEN];
        b[0] = self.protocol;
        if is_low_entropy_proto(self.protocol) {
            b[1] = self.low_entropy_mode;
        }
        let ts = if self.timestamp == 0 {
            current_timestamp_min()
        } else {
            self.timestamp
        };
        b[2..6].copy_from_slice(&ts.to_be_bytes());
        b[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        b[10..14].copy_from_slice(&self.seq.to_be_bytes());
        b[14..18].copy_from_slice(&self.unack_seq.to_be_bytes());
        b[18..20].copy_from_slice(&self.window_size.to_be_bytes());
        b[20] = self.fragment;
        b[21] = self.prefix_len;
        b[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
        b[24] = self.suffix_len;
        if is_low_entropy_proto(self.protocol) {
            b[25..29].copy_from_slice(&self.low_entropy_mask.to_be_bytes());
            b[29..31].copy_from_slice(&self.extracted_payload_len.to_be_bytes());
            b[31] = self.low_entropy_mask_rotation;
        }
        b
    }

    fn unmarshal(b: &[u8]) -> Result<Self> {
        if b.len() != METADATA_LEN {
            bail!("invalid data/ack metadata length {}", b.len());
        }
        let protocol = b[0];
        if !is_data_ack_proto(protocol) {
            bail!("invalid data/ack protocol {protocol}");
        }
        let ts = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
        if current_timestamp_min().abs_diff(ts) > 2 {
            bail!("mieru data/ack timestamp out of range");
        }
        let (le_mode, le_mask, extracted_len, le_rot) = if is_low_entropy_proto(protocol) {
            (
                b[1],
                u32::from_be_bytes([b[25], b[26], b[27], b[28]]),
                u16::from_be_bytes([b[29], b[30]]),
                b[31],
            )
        } else {
            (0, 0, 0, 0)
        };
        Ok(Self {
            protocol,
            low_entropy_mode: le_mode,
            timestamp: ts,
            session_id: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
            seq: u32::from_be_bytes([b[10], b[11], b[12], b[13]]),
            unack_seq: u32::from_be_bytes([b[14], b[15], b[16], b[17]]),
            window_size: u16::from_be_bytes([b[18], b[19]]),
            fragment: b[20],
            prefix_len: b[21],
            payload_len: u16::from_be_bytes([b[22], b[23]]),
            suffix_len: b[24],
            low_entropy_mask: le_mask,
            extracted_payload_len: extracted_len,
            low_entropy_mask_rotation: le_rot,
        })
    }
}

fn is_session_proto(p: u8) -> bool {
    matches!(
        p,
        PROTO_OPEN_SESSION_REQ
            | PROTO_OPEN_SESSION_RESP
            | PROTO_CLOSE_SESSION_REQ
            | PROTO_CLOSE_SESSION_RESP
    )
}

fn is_low_entropy_proto(p: u8) -> bool {
    p == PROTO_DATA_C2S_LOW_ENTROPY || p == PROTO_DATA_S2C_LOW_ENTROPY
}

fn is_data_proto(p: u8) -> bool {
    p == PROTO_DATA_C2S || p == PROTO_DATA_S2C || is_low_entropy_proto(p)
}

fn is_data_ack_proto(p: u8) -> bool {
    is_data_proto(p) || p == PROTO_ACK_C2S || p == PROTO_ACK_S2C
}

fn decode_metadata(b: &[u8]) -> Result<SegmentMeta> {
    if b.len() != METADATA_LEN {
        bail!("invalid metadata length {}", b.len());
    }
    if is_session_proto(b[0]) {
        Ok(SegmentMeta::Session(SessionMeta::unmarshal(b)?))
    } else if is_data_ack_proto(b[0]) {
        Ok(SegmentMeta::DataAck(DataAckMeta::unmarshal(b)?))
    } else {
        bail!("unknown mieru protocol type {}", b[0])
    }
}

/// Portable pure-Rust `PDEP` (parallel bit deposit) matching `enfein/mieru/v3/pkg/mathext.PDEP`.
fn pdep64(src: u64, mut mask: u64) -> u64 {
    let mut res = 0u64;
    let mut s = src;
    while mask != 0 {
        let lowest = mask.isolate_lowest_one();
        if (s & 1) != 0 {
            res |= lowest;
        }
        s >>= 1;
        mask ^= lowest;
    }
    res
}

/// Portable pure-Rust `PEXT` (parallel bit extract) matching `enfein/mieru/v3/pkg/mathext.PEXT`.
fn pext64(src: u64, mut mask: u64) -> u64 {
    let mut res = 0u64;
    let mut bit = 1u64;
    while mask != 0 {
        let lowest = mask.isolate_lowest_one();
        if (src & lowest) != 0 {
            res |= bit;
        }
        bit <<= 1;
        mask ^= lowest;
    }
    res
}

/// Decodes a `dataServerToClientLowEntropy` wire payload (`encoded_body || tag(16)`) back into
/// standard `ciphertext_body || tag(16)` for XChaCha20-Poly1305 decryption.
fn decode_low_entropy_encrypted_payload(wire: &[u8], das: &DataAckMeta) -> Result<Vec<u8>> {
    if wire.len() < MIERU_TAG_LEN {
        bail!("low-entropy payload shorter than AEAD tag");
    }
    let body = &wire[..wire.len() - MIERU_TAG_LEN];
    let tag = &wire[wire.len() - MIERU_TAG_LEN..];
    let extracted_len = das.extracted_payload_len as usize;
    if extracted_len == 0 {
        if !body.is_empty() {
            bail!("non-empty low-entropy body with extracted_len=0");
        }
        return Ok(tag.to_vec());
    }
    let (src_bytes_per_chunk, half_ones) = match das.low_entropy_mode {
        1 => (4usize, 16u32),
        2 => (5, 20),
        3 => (6, 24),
        4 => (7, 28),
        m => bail!("invalid low-entropy mode {m}"),
    };
    if das.low_entropy_mask.count_ones() != half_ones {
        bail!("invalid low-entropy mask popcount");
    }
    let rot = das.low_entropy_mask_rotation;
    let valid_rot = rot == 0 || rot <= 15 || (rot.is_multiple_of(16) && (rot / 16) <= 15);
    if !valid_rot {
        bail!("invalid low-entropy mask rotation {rot}");
    }
    let expected_chunks = extracted_len.div_ceil(src_bytes_per_chunk);
    if body.len() != expected_chunks * 8 {
        bail!(
            "low-entropy body len {} != expected {}",
            body.len(),
            expected_chunks * 8
        );
    }

    let initial_mask = ((das.low_entropy_mask as u64) << 32) | (das.low_entropy_mask as u64);
    let mut out = Vec::with_capacity(extracted_len + MIERU_TAG_LEN);
    let mut pad_bit: Option<u8> = None;

    for (chunk_idx, chunk_bytes) in body.as_chunks::<8>().0.iter().enumerate() {
        let src_len = src_bytes_per_chunk.min(extracted_len - out.len());
        let chunk = u64::from_be_bytes(*chunk_bytes);
        let chunk_mask = if rot == 0 || chunk_idx == 0 {
            initial_mask
        } else if rot <= 15 {
            initial_mask.rotate_right(((chunk_idx % 64) * (rot as usize)) as u32)
        } else {
            initial_mask.rotate_left(((chunk_idx % 64) * ((rot / 16) as usize)) as u32)
        };
        let low_bits = if src_len * 8 >= 64 {
            u64::MAX
        } else {
            (1u64 << (src_len * 8)) - 1
        };
        let data_mask = pdep64(low_bits, chunk_mask);
        let pad_mask = !data_mask;
        let pad_val = chunk & pad_mask;
        match pad_bit {
            None => {
                if pad_val == 0 {
                    pad_bit = Some(0);
                } else if pad_val == pad_mask {
                    pad_bit = Some(1);
                } else {
                    bail!("mixed padding bits in low-entropy chunk 0");
                }
            }
            Some(0) if pad_val != 0 => bail!("non-uniform 0-padding in low-entropy chunk"),
            Some(1) if pad_val != pad_mask => bail!("non-uniform 1-padding in low-entropy chunk"),
            _ => {}
        }
        let extracted = pext64(chunk, chunk_mask);
        let be = extracted.to_be_bytes();
        out.extend_from_slice(&be[8 - src_len..]);
    }
    out.extend_from_slice(tag);
    Ok(out)
}

fn gen_ascii_padding(max_len: usize) -> Vec<u8> {
    if max_len == 0 {
        return Vec::new();
    }
    let mut r = [0u8; 1];
    let _ = random_bytes(&mut r);
    let len = (r[0] as usize) % (max_len.min(255) + 1);
    if len == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; len];
    let _ = random_bytes(&mut buf);
    for b in &mut buf {
        *b = 0x20 + (*b % 95); // printable ASCII 0x20..=0x7e
    }
    buf
}

// ---- TCP Stream Underlay & Multiplexed Sessions ----

enum TcpOutFrame {
    Session(SessionMeta, Vec<u8>),
    Data(DataAckMeta, Vec<u8>),
    Flush(oneshot::Sender<()>),
}

struct TcpUnderlayWriter<W = WriteHalf<tokio::net::TcpStream>> {
    tx: W,
    cipher: MieruCipher,
}

impl<W: AsyncWrite + Unpin> TcpUnderlayWriter<W> {
    async fn write_session_seg(&mut self, mut meta: SessionMeta, payload: &[u8]) -> Result<()> {
        let pad = gen_ascii_padding(48);
        meta.payload_len = payload.len() as u16;
        meta.suffix_len = pad.len() as u8;
        let plain_meta = meta.marshal();

        let mut wire = Vec::with_capacity(
            MIERU_NONCE_LEN
                + METADATA_LEN
                + MIERU_TAG_LEN
                + payload.len()
                + MIERU_TAG_LEN
                + pad.len(),
        );
        self.cipher.encrypt(&plain_meta, &mut wire)?;
        if !payload.is_empty() {
            self.cipher.encrypt(payload, &mut wire)?;
        }
        wire.extend_from_slice(&pad);
        self.tx.write_all(&wire).await?;
        self.tx.flush().await?;
        Ok(())
    }

    async fn write_data_seg(&mut self, mut meta: DataAckMeta, payload: &[u8]) -> Result<()> {
        let pad1 = gen_ascii_padding(24);
        let pad2 = gen_ascii_padding(24);
        meta.prefix_len = pad1.len() as u8;
        meta.payload_len = payload.len() as u16;
        meta.suffix_len = pad2.len() as u8;
        let plain_meta = meta.marshal();

        let mut wire = Vec::with_capacity(
            MIERU_NONCE_LEN
                + METADATA_LEN
                + MIERU_TAG_LEN
                + pad1.len()
                + payload.len()
                + MIERU_TAG_LEN
                + pad2.len(),
        );
        self.cipher.encrypt(&plain_meta, &mut wire)?;
        wire.extend_from_slice(&pad1);
        if !payload.is_empty() {
            self.cipher.encrypt(payload, &mut wire)?;
        }
        wire.extend_from_slice(&pad2);
        self.tx.write_all(&wire).await?;
        self.tx.flush().await?;
        Ok(())
    }
}

/// Dedicated per-underlay TCP writer loop: owns the shared `WriteHalf` and stateful `MieruCipher`
/// exclusively so dropping/canceling individual sessions can NEVER leave truncated ciphertext or
/// desynchronized AEAD nonces on the wire.
async fn run_tcp_writer_loop<W: AsyncWrite + Unpin>(
    mut writer: TcpUnderlayWriter<W>,
    mut rx: mpsc::Receiver<TcpOutFrame>,
    sessions: Arc<RwLock<HashMap<u32, mpsc::Sender<IncomingSeg>>>>,
    alive: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
    mut stop_rx: watch::Receiver<bool>,
) {
    const MIERU_TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
    const MIERU_TCP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

    loop {
        if *stop_rx.borrow() {
            break;
        }
        let frame = tokio::select! {
            biased;
            _ = stop_rx.changed() => break,
            f = rx.recv() => match f {
                Some(frame) => frame,
                None => break,
            }
        };
        let mut flush_done = None;
        let write_op = async {
            match frame {
                TcpOutFrame::Session(meta, payload) => {
                    writer.write_session_seg(meta, &payload).await
                }
                TcpOutFrame::Data(meta, payload) => writer.write_data_seg(meta, &payload).await,
                TcpOutFrame::Flush(done) => {
                    flush_done = Some(done);
                    writer.tx.flush().await.map_err(anyhow::Error::from)
                }
            }
        };
        let ok = tokio::select! {
            biased;
            _ = stop_rx.changed() => false,
            timed = tokio::time::timeout(MIERU_TCP_WRITE_TIMEOUT, write_op) => {
                matches!(timed, Ok(Ok(())))
            }
        };
        if !ok {
            break;
        }
        if let Some(done) = flush_done {
            let _ = done.send(());
        }
    }
    alive.store(false, Ordering::Release);
    drop(rx);
    let _ = stop_tx.send(true);
    {
        let mut map = sessions.write().unwrap_or_else(|e| e.into_inner());
        map.clear();
    }
    let _ = tokio::time::timeout(MIERU_TCP_SHUTDOWN_TIMEOUT, writer.tx.shutdown()).await;
}

struct SessionRegGuard {
    sessions: Arc<RwLock<HashMap<u32, mpsc::Sender<IncomingSeg>>>>,
    session_id: u32,
    armed: bool,
}

impl Drop for SessionRegGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            map.remove(&self.session_id);
        }
    }
}

struct TcpUnderlay {
    epoch: u32,
    writer_tx: mpsc::Sender<TcpOutFrame>,
    sessions: Arc<RwLock<HashMap<u32, mpsc::Sender<IncomingSeg>>>>,
    alive: Arc<AtomicBool>,
    evicted: Arc<AtomicBool>,
    last_rx: Arc<AtomicU64>,
    rx_count: Arc<AtomicU64>,
    stop_tx: watch::Sender<bool>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl Drop for TcpUnderlay {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl TcpUnderlay {
    async fn connect(
        server: &TargetAddr,
        dial_opts: &DialOptions,
        username: String,
        hashed_password: [u8; 32],
        epoch: u32,
    ) -> Result<Arc<Self>> {
        let tcp = dial_tcp_stream(server, dial_opts).await?;
        let (rx, tx) = tokio::io::split(tcp);
        Ok(Self::from_io_with_epoch(
            rx,
            tx,
            username,
            hashed_password,
            epoch,
        ))
    }

    #[cfg(test)]
    fn from_io<R, W>(rx: R, tx: W, username: String, hashed_password: [u8; 32]) -> Arc<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_io_with_epoch(rx, tx, username, hashed_password, 0)
    }

    fn from_io_with_epoch<R, W>(
        rx: R,
        tx: W,
        username: String,
        hashed_password: [u8; 32],
        epoch: u32,
    ) -> Arc<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let now = unix_now_secs();
        let keys = derive_time_keys(&hashed_password, now);
        let tx_cipher = MieruCipher::new(keys[1], username.clone(), true);
        let (writer_tx, writer_rx) = mpsc::channel::<TcpOutFrame>(512);
        let sessions: Arc<RwLock<HashMap<u32, mpsc::Sender<IncomingSeg>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let evicted = Arc::new(AtomicBool::new(false));
        let last_rx = Arc::new(AtomicU64::new(now));
        let rx_count = Arc::new(AtomicU64::new(0));
        let (stop_tx, stop_rx_w) = watch::channel(false);
        let mut stop_rx_r = stop_tx.subscribe();

        let writer_task = tokio::spawn(run_tcp_writer_loop(
            TcpUnderlayWriter {
                tx,
                cipher: tx_cipher,
            },
            writer_rx,
            Arc::clone(&sessions),
            Arc::clone(&alive),
            stop_tx.clone(),
            stop_rx_w,
        ));

        let writer_tx_bg = writer_tx.clone();
        let sessions_bg = Arc::clone(&sessions);
        let alive_bg = Arc::clone(&alive);
        let last_rx_bg = Arc::clone(&last_rx);
        let rx_count_bg = Arc::clone(&rx_count);
        let stop_tx_bg = stop_tx.clone();
        let reader_task = tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = stop_rx_r.changed() => {}
                _ = run_tcp_reader(
                    rx,
                    writer_tx_bg,
                    Arc::clone(&sessions_bg),
                    Arc::clone(&last_rx_bg),
                    Arc::clone(&rx_count_bg),
                    username,
                    hashed_password,
                ) => {}
            }
            alive_bg.store(false, Ordering::Release);
            let _ = stop_tx_bg.send(true);
            let mut map = sessions_bg.write().unwrap_or_else(|e| e.into_inner());
            map.clear();
        });

        Arc::new(Self {
            epoch,
            writer_tx,
            sessions,
            alive,
            evicted,
            last_rx,
            rx_count,
            stop_tx,
            reader_task,
            writer_task,
        })
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
            && !self.reader_task.is_finished()
            && !self.writer_task.is_finished()
    }

    fn is_pool_eligible(&self) -> bool {
        self.is_alive() && !self.evicted.load(Ordering::Acquire)
    }

    fn last_rx_secs(&self) -> u64 {
        self.last_rx.load(Ordering::Relaxed)
    }

    fn rx_count(&self) -> u64 {
        self.rx_count.load(Ordering::Relaxed)
    }

    fn evict_from_pool(&self) {
        self.evicted.store(true, Ordering::Release);
    }

    fn session_count(&self) -> usize {
        self.sessions.read().map(|m| m.len()).unwrap_or(0)
    }

    async fn create_session(
        self: &Arc<Self>,
        session_id: u32,
        initial_payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<MieruTcpSession> {
        let (rx_tx, rx_rx) = mpsc::channel::<IncomingSeg>(256);
        {
            let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            if !self.alive.load(Ordering::Acquire) {
                bail!("mieru TCP underlay closed");
            }
            map.insert(session_id, rx_tx);
        }
        // RAII guard ensures `session_id` is removed on enqueue timeout, error, or future cancellation.
        let mut reg_guard = SessionRegGuard {
            sessions: Arc::clone(&self.sessions),
            session_id,
            armed: true,
        };

        // Piggyback up to 1024 bytes inside openSessionRequest (0-RTT SOCKS5 request!)
        let (piggy, rest) = if initial_payload.len() <= MAX_SESSION_OPEN_PAYLOAD {
            (initial_payload.as_slice(), &[][..])
        } else {
            (
                &initial_payload[..MAX_SESSION_OPEN_PAYLOAD],
                &initial_payload[MAX_SESSION_OPEN_PAYLOAD..],
            )
        };

        let next_seq = tokio::time::timeout(timeout, async {
            self.writer_tx
                .send(TcpOutFrame::Session(
                    SessionMeta {
                        protocol: PROTO_OPEN_SESSION_REQ,
                        timestamp: 0,
                        session_id,
                        seq: 0,
                        status_code: 0,
                        payload_len: piggy.len() as u16,
                        suffix_len: 0,
                    },
                    piggy.to_vec(),
                ))
                .await
                .map_err(|_| anyhow::anyhow!("mieru TCP underlay writer closed"))?;

            let mut seq = 1u32;
            for chunk in rest.chunks(MAX_TCP_PDU) {
                self.writer_tx
                    .send(TcpOutFrame::Data(
                        DataAckMeta {
                            protocol: PROTO_DATA_C2S,
                            low_entropy_mode: 0,
                            timestamp: 0,
                            session_id,
                            seq,
                            unack_seq: 0,
                            window_size: MAX_UDP_WINDOW,
                            fragment: 0,
                            prefix_len: 0,
                            payload_len: chunk.len() as u16,
                            suffix_len: 0,
                            low_entropy_mask: 0,
                            extracted_payload_len: 0,
                            low_entropy_mask_rotation: 0,
                        },
                        chunk.to_vec(),
                    ))
                    .await
                    .map_err(|_| anyhow::anyhow!("mieru TCP underlay writer closed"))?;
                seq = seq.wrapping_add(1);
            }
            Ok::<u32, anyhow::Error>(seq)
        })
        .await
        .context("mieru TCP openSessionRequest enqueue timeout")??;

        reg_guard.armed = false;
        Ok(MieruTcpSession {
            session_id,
            underlay: Arc::clone(self),
            rx: rx_rx,
            rx_buf: Vec::new(),
            rx_pos: 0,
            rx_eof: false,
            next_seq,
            write_closed: false,
            reserve_fut: None,
            flush_reserve_fut: None,
            flush_rx: None,
        })
    }
}

async fn run_tcp_reader<R: AsyncRead + Unpin>(
    mut rx: R,
    writer_tx: mpsc::Sender<TcpOutFrame>,
    sessions: Arc<RwLock<HashMap<u32, mpsc::Sender<IncomingSeg>>>>,
    last_rx: Arc<AtomicU64>,
    rx_count: Arc<AtomicU64>,
    username: String,
    hashed_password: [u8; 32],
) -> Result<()> {
    let mut recv_cipher: Option<MieruCipher> = None;
    loop {
        let meta_plain = if let Some(cipher) = recv_cipher.as_mut() {
            let mut enc = [0u8; METADATA_LEN + MIERU_TAG_LEN];
            rx.read_exact(&mut enc).await?;
            cipher.decrypt(&enc)?
        } else {
            let mut enc = [0u8; MIERU_NONCE_LEN + METADATA_LEN + MIERU_TAG_LEN];
            rx.read_exact(&mut enc).await?;
            let keys = derive_time_keys(&hashed_password, unix_now_secs());
            let (c, plain) = try_decrypt_stateful_init(&keys, username.clone(), &enc)?;
            recv_cipher = Some(c);
            plain
        };
        last_rx.store(unix_now_secs(), Ordering::Relaxed);
        rx_count.fetch_add(1, Ordering::Relaxed);
        let cipher = recv_cipher.as_mut().unwrap();
        let meta = decode_metadata(&meta_plain)?;

        let (sid, payload) = match &meta {
            SegmentMeta::Session(ss) => {
                let payload = if ss.payload_len > 0 {
                    let mut enc_p = vec![0u8; ss.payload_len as usize + MIERU_TAG_LEN];
                    rx.read_exact(&mut enc_p).await?;
                    cipher.decrypt(&enc_p)?
                } else {
                    Vec::new()
                };
                if ss.suffix_len > 0 {
                    let mut pad = vec![0u8; ss.suffix_len as usize];
                    rx.read_exact(&mut pad).await?;
                }
                (ss.session_id, payload)
            }
            SegmentMeta::DataAck(das) => {
                if das.prefix_len > 0 {
                    let mut pad1 = vec![0u8; das.prefix_len as usize];
                    rx.read_exact(&mut pad1).await?;
                }
                let payload = if das.payload_len > 0 {
                    let mut enc_p = vec![0u8; das.payload_len as usize + MIERU_TAG_LEN];
                    rx.read_exact(&mut enc_p).await?;
                    if is_low_entropy_proto(das.protocol) {
                        let decoded = decode_low_entropy_encrypted_payload(&enc_p, das)?;
                        cipher.decrypt(&decoded)?
                    } else {
                        cipher.decrypt(&enc_p)?
                    }
                } else {
                    Vec::new()
                };
                if das.suffix_len > 0 {
                    let mut pad2 = vec![0u8; das.suffix_len as usize];
                    rx.read_exact(&mut pad2).await?;
                }
                (das.session_id, payload)
            }
        };

        if let SegmentMeta::Session(ss) = &meta
            && ss.protocol == PROTO_CLOSE_SESSION_REQ
        {
            // Non-blocking enqueue onto dedicated writer task prevents reader/writer deadlock.
            let _ = writer_tx.try_send(TcpOutFrame::Session(
                SessionMeta {
                    protocol: PROTO_CLOSE_SESSION_RESP,
                    timestamp: 0,
                    session_id: ss.session_id,
                    seq: 0,
                    status_code: 0,
                    payload_len: 0,
                    suffix_len: 0,
                },
                Vec::new(),
            ));
        }

        let tx_opt = sessions.read().ok().and_then(|m| m.get(&sid).cloned());
        if let Some(tx) = tx_opt {
            let is_close = matches!(
                meta,
                SegmentMeta::Session(SessionMeta {
                    protocol: PROTO_CLOSE_SESSION_REQ | PROTO_CLOSE_SESSION_RESP,
                    ..
                })
            );
            let seg = IncomingSeg { meta, payload };
            match tx.try_send(seg) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(seg)) => {
                    // Bounded wait so a single stalled session cannot head-of-line block
                    // all other multiplexed sessions sharing this TCP underlay.
                    if tokio::time::timeout(Duration::from_secs(5), tx.send(seg))
                        .await
                        .is_err()
                    {
                        let mut map = sessions.write().unwrap_or_else(|e| e.into_inner());
                        map.remove(&sid);
                        let _ = writer_tx.try_send(TcpOutFrame::Session(
                            SessionMeta {
                                protocol: PROTO_CLOSE_SESSION_REQ,
                                timestamp: 0,
                                session_id: sid,
                                seq: 0,
                                status_code: 0,
                                payload_len: 0,
                                suffix_len: 0,
                            },
                            Vec::new(),
                        ));
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    let mut map = sessions.write().unwrap_or_else(|e| e.into_inner());
                    map.remove(&sid);
                }
            }
            if is_close {
                let mut map = sessions.write().unwrap_or_else(|e| e.into_inner());
                map.remove(&sid);
            }
        } else {
            // Unregistered session still receiving data or openSessionResponse (e.g., if Drop's
            // try_send(closeSessionRequest) was dropped under backpressure): tell server to stop.
            let should_close = matches!(&meta, SegmentMeta::DataAck(das) if is_data_proto(das.protocol))
                || matches!(
                    &meta,
                    SegmentMeta::Session(ss) if ss.protocol == PROTO_OPEN_SESSION_RESP
                );
            if should_close {
                let _ = writer_tx.try_send(TcpOutFrame::Session(
                    SessionMeta {
                        protocol: PROTO_CLOSE_SESSION_REQ,
                        timestamp: 0,
                        session_id: sid,
                        seq: 0,
                        status_code: 0,
                        payload_len: 0,
                        suffix_len: 0,
                    },
                    Vec::new(),
                ));
            }
        }
    }
}

type TcpFrameReserveFut = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    OwnedPermit<TcpOutFrame>,
                    tokio::sync::mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

struct MieruTcpSession {
    session_id: u32,
    underlay: Arc<TcpUnderlay>,
    rx: mpsc::Receiver<IncomingSeg>,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    rx_eof: bool,
    next_seq: u32,
    write_closed: bool,
    reserve_fut: Option<TcpFrameReserveFut>,
    flush_reserve_fut: Option<TcpFrameReserveFut>,
    flush_rx: Option<oneshot::Receiver<()>>,
}

impl Drop for MieruTcpSession {
    fn drop(&mut self) {
        self.reserve_fut = None;
        self.flush_reserve_fut = None;
        self.flush_rx = None;
        let was_active = {
            let mut map = self
                .underlay
                .sessions
                .write()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&self.session_id).is_some()
        };
        if was_active {
            // Enqueue closeSessionRequest onto the shared underlay writer without aborting
            // any in-flight TCP write or corrupting the stateful cipher nonce.
            let _ = self.underlay.writer_tx.try_send(TcpOutFrame::Session(
                SessionMeta {
                    protocol: PROTO_CLOSE_SESSION_REQ,
                    timestamp: 0,
                    session_id: self.session_id,
                    seq: self.next_seq,
                    status_code: 0,
                    payload_len: 0,
                    suffix_len: 0,
                },
                Vec::new(),
            ));
        }
    }
}

impl AsyncRead for MieruTcpSession {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        if this.rx_pos < this.rx_buf.len() {
            let avail = &this.rx_buf[this.rx_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.rx_pos += n;
            if this.rx_pos == this.rx_buf.len() {
                this.rx_buf.clear();
                this.rx_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if this.rx_eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    // Clean server close always delivers PROTO_CLOSE_SESSION_REQ/RESP first
                    // (setting rx_eof = true). Channel close before rx_eof means underlay death
                    // or backpressure eviction -> surface an explicit error, never silent EOF.
                    this.rx_eof = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "mieru TCP session aborted",
                    )));
                }
                Poll::Ready(Some(seg)) => match seg.meta {
                    SegmentMeta::Session(ss)
                        if ss.protocol == PROTO_OPEN_SESSION_RESP && ss.status_code != 0 =>
                    {
                        this.rx_eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!(
                                "mieru TCP openSessionResponse rejected with status {}",
                                ss.status_code
                            ),
                        )));
                    }
                    SegmentMeta::Session(ss)
                        if ss.protocol == PROTO_CLOSE_SESSION_REQ
                            || ss.protocol == PROTO_CLOSE_SESSION_RESP =>
                    {
                        this.rx_eof = true;
                        if seg.payload.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        let n = seg.payload.len().min(buf.remaining());
                        buf.put_slice(&seg.payload[..n]);
                        if n < seg.payload.len() {
                            this.rx_buf = seg.payload;
                            this.rx_pos = n;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    _ => {
                        if seg.payload.is_empty() {
                            continue;
                        }
                        let n = seg.payload.len().min(buf.remaining());
                        buf.put_slice(&seg.payload[..n]);
                        if n < seg.payload.len() {
                            this.rx_buf = seg.payload;
                            this.rx_pos = n;
                        }
                        return Poll::Ready(Ok(()));
                    }
                },
            }
        }
    }
}

impl AsyncWrite for MieruTcpSession {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.write_closed || !this.underlay.is_alive() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mieru TCP session closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.reserve_fut.is_none() {
            let tx = this.underlay.writer_tx.clone();
            this.reserve_fut = Some(Box::pin(async move { tx.reserve_owned().await }));
        }
        let fut = this.reserve_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => {
                this.reserve_fut = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mieru TCP underlay writer closed",
                )))
            }
            Poll::Ready(Ok(permit)) => {
                this.reserve_fut = None;
                // Invalidate any stale pre-write flush barrier (cancel-safety).
                this.flush_reserve_fut = None;
                this.flush_rx = None;
                let take = buf.len().min(MAX_TCP_PDU);
                let seq = this.next_seq;
                this.next_seq = this.next_seq.wrapping_add(1);
                permit.send(TcpOutFrame::Data(
                    DataAckMeta {
                        protocol: PROTO_DATA_C2S,
                        low_entropy_mode: 0,
                        timestamp: 0,
                        session_id: this.session_id,
                        seq,
                        unack_seq: 0,
                        window_size: MAX_UDP_WINDOW,
                        fragment: 0,
                        prefix_len: 0,
                        payload_len: take as u16,
                        suffix_len: 0,
                        low_entropy_mask: 0,
                        extracted_payload_len: 0,
                        low_entropy_mask_rotation: 0,
                    },
                    buf[..take].to_vec(),
                ));
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        // Drop any abandoned write reservation (no poll_write active while poll_flush holds &mut Self).
        this.reserve_fut = None;
        if !this.underlay.is_alive() {
            this.flush_reserve_fut = None;
            this.flush_rx = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mieru TCP underlay closed",
            )));
        }
        if this.flush_rx.is_none() {
            if this.flush_reserve_fut.is_none() {
                let tx = this.underlay.writer_tx.clone();
                this.flush_reserve_fut = Some(Box::pin(async move { tx.reserve_owned().await }));
            }
            let fut = this.flush_reserve_fut.as_mut().unwrap();
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => {
                    this.flush_reserve_fut = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mieru TCP underlay closed",
                    )));
                }
                Poll::Ready(Ok(permit)) => {
                    this.flush_reserve_fut = None;
                    let (tx, rx) = oneshot::channel();
                    permit.send(TcpOutFrame::Flush(tx));
                    this.flush_rx = Some(rx);
                }
            }
        }
        if let Some(ref mut rx) = this.flush_rx {
            match Pin::new(rx).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    this.flush_rx = None;
                }
                Poll::Ready(Err(_)) => {
                    this.flush_rx = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mieru TCP flush aborted",
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.write_closed = true;
        this.reserve_fut = None;
        // Flush all previously enqueued frames to the TCP socket WITHOUT prematurely sending
        // closeSessionRequest so half-close clients (SHUT_WR before reading response) keep RX open;
        // Drop sends closeSessionRequest cleanly once the session ends.
        Pin::new(this).poll_flush(cx)
    }
}

// ---- UDP Packet Underlay & Reliable Session Engine ----

struct CachedEpochKeys {
    epoch: u64,
    keys: [[u8; 32]; 3],
}

struct UdpUnderlay {
    epoch: u32,
    sock: Arc<UdpSocket>,
    username: String,
    hashed_password: [u8; 32],
    mtu: usize,
    key_cache: std::sync::Mutex<CachedEpochKeys>,
    sessions: Arc<RwLock<HashMap<u32, mpsc::Sender<IncomingSeg>>>>,
    alive: Arc<AtomicBool>,
    evicted: Arc<AtomicBool>,
    last_rx: Arc<AtomicU64>,
    rx_count: Arc<AtomicU64>,
    reader_task: tokio::task::JoinHandle<()>,
}

impl Drop for UdpUnderlay {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

impl UdpUnderlay {
    async fn connect(
        server: &TargetAddr,
        dial_opts: &DialOptions,
        username: String,
        hashed_password: [u8; 32],
        mtu: usize,
        epoch: u32,
    ) -> Result<Arc<Self>> {
        let (sock, _) = connect_udp_with_fallback(server, dial_opts).await?;
        let sock_ref = socket2::SockRef::from(&sock);
        let _ = sock_ref.set_recv_buffer_size(2 * 1024 * 1024);
        let _ = sock_ref.set_send_buffer_size(2 * 1024 * 1024);
        Ok(Self::from_socket_with_epoch(
            sock,
            username,
            hashed_password,
            mtu,
            epoch,
        ))
    }

    #[cfg(test)]
    fn from_socket(
        sock: UdpSocket,
        username: String,
        hashed_password: [u8; 32],
        mtu: usize,
    ) -> Arc<Self> {
        Self::from_socket_with_epoch(sock, username, hashed_password, mtu, 0)
    }

    fn from_socket_with_epoch(
        sock: UdpSocket,
        username: String,
        hashed_password: [u8; 32],
        mtu: usize,
        epoch: u32,
    ) -> Arc<Self> {
        let sock = Arc::new(sock);
        let now = unix_now_secs();
        let key_cache = std::sync::Mutex::new(CachedEpochKeys {
            epoch: round_time_2min(now),
            keys: derive_time_keys(&hashed_password, now),
        });
        let sessions: Arc<RwLock<HashMap<u32, mpsc::Sender<IncomingSeg>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let evicted = Arc::new(AtomicBool::new(false));
        let last_rx = Arc::new(AtomicU64::new(now));
        let rx_count = Arc::new(AtomicU64::new(0));

        let sock_bg = Arc::clone(&sock);
        let sessions_bg = Arc::clone(&sessions);
        let alive_bg = Arc::clone(&alive);
        let last_rx_bg = Arc::clone(&last_rx);
        let rx_count_bg = Arc::clone(&rx_count);
        let username_bg = username.clone();
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            let init_now = unix_now_secs();
            let mut rx_epoch = round_time_2min(init_now);
            let mut rx_keys = derive_time_keys(&hashed_password, init_now);
            loop {
                let Ok(n) = sock_bg.recv(&mut buf).await else {
                    break;
                };
                if n < MIERU_NONCE_LEN + METADATA_LEN + MIERU_TAG_LEN {
                    continue;
                }
                let rx_now = unix_now_secs();
                let cur_epoch = round_time_2min(rx_now);
                if cur_epoch != rx_epoch {
                    rx_epoch = cur_epoch;
                    rx_keys = derive_time_keys(&hashed_password, rx_now);
                }
                let meta_end = MIERU_NONCE_LEN + METADATA_LEN + MIERU_TAG_LEN;
                let Ok((win_key, nonce, meta_plain)) =
                    try_decrypt_stateless(&rx_keys, &buf[..meta_end])
                else {
                    continue;
                };
                last_rx_bg.store(rx_now, Ordering::Relaxed);
                rx_count_bg.fetch_add(1, Ordering::Relaxed);
                let Ok(meta) = decode_metadata(&meta_plain) else {
                    continue;
                };
                let rem = &buf[meta_end..n];
                let dec_cipher = MieruCipher::new(win_key, String::new(), false);

                let parsed = match &meta {
                    SegmentMeta::Session(ss) => {
                        let need = if ss.payload_len > 0 {
                            ss.payload_len as usize + MIERU_TAG_LEN
                        } else {
                            0
                        };
                        if rem.len() < need {
                            continue;
                        }
                        let payload = if ss.payload_len > 0 {
                            let Ok(p) = dec_cipher.decrypt_with_nonce(&nonce, &rem[..need]) else {
                                continue;
                            };
                            p
                        } else {
                            Vec::new()
                        };
                        (ss.session_id, payload)
                    }
                    SegmentMeta::DataAck(das) => {
                        let p1 = das.prefix_len as usize;
                        let need = if das.payload_len > 0 {
                            das.payload_len as usize + MIERU_TAG_LEN
                        } else {
                            0
                        };
                        if rem.len() < p1 + need {
                            continue;
                        }
                        let payload = if das.payload_len > 0 {
                            let wire_p = &rem[p1..p1 + need];
                            if is_low_entropy_proto(das.protocol) {
                                let Ok(decoded) = decode_low_entropy_encrypted_payload(wire_p, das)
                                else {
                                    continue;
                                };
                                let Ok(p) = dec_cipher.decrypt_with_nonce(&nonce, &decoded) else {
                                    continue;
                                };
                                p
                            } else {
                                let Ok(p) = dec_cipher.decrypt_with_nonce(&nonce, wire_p) else {
                                    continue;
                                };
                                p
                            }
                        } else {
                            Vec::new()
                        };
                        (das.session_id, payload)
                    }
                };

                let (sid, payload) = parsed;
                let tx_opt = sessions_bg.read().ok().and_then(|m| m.get(&sid).cloned());
                if let Some(tx) = tx_opt {
                    let _ = tx.try_send(IncomingSeg { meta, payload });
                } else {
                    // Best-effort non-blocking close reply for unregistered UDP sessions so peers
                    // stop retransmitting lost close/data segments (matching underlay_packet.go).
                    let reply_proto = match &meta {
                        SegmentMeta::Session(ss) if ss.protocol == PROTO_CLOSE_SESSION_REQ => {
                            Some(PROTO_CLOSE_SESSION_RESP)
                        }
                        SegmentMeta::Session(ss) if ss.protocol == PROTO_OPEN_SESSION_RESP => {
                            Some(PROTO_CLOSE_SESSION_REQ)
                        }
                        SegmentMeta::DataAck(das) if is_data_proto(das.protocol) => {
                            Some(PROTO_CLOSE_SESSION_REQ)
                        }
                        _ => None,
                    };
                    if let Some(proto) = reply_proto {
                        let reply_meta = SessionMeta {
                            protocol: proto,
                            timestamp: 0,
                            session_id: sid,
                            seq: 0,
                            status_code: 0,
                            payload_len: 0,
                            suffix_len: 0,
                        };
                        let plain_reply = reply_meta.marshal();
                        let mut reply_cipher =
                            MieruCipher::new(win_key, username_bg.clone(), false);
                        let mut wire = Vec::with_capacity(PACKET_OVERHEAD);
                        if reply_cipher.encrypt(&plain_reply, &mut wire).is_ok() {
                            let _ = sock_bg.try_send(&wire);
                        }
                    }
                }
            }
            alive_bg.store(false, Ordering::Release);
            if let Ok(mut map) = sessions_bg.write() {
                map.clear();
            }
        });

        Arc::new(Self {
            epoch,
            sock,
            username,
            hashed_password,
            mtu,
            key_cache,
            sessions,
            alive,
            evicted,
            last_rx,
            rx_count,
            reader_task,
        })
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && !self.reader_task.is_finished()
    }

    fn is_pool_eligible(&self) -> bool {
        self.is_alive() && !self.evicted.load(Ordering::Acquire)
    }

    fn last_rx_secs(&self) -> u64 {
        self.last_rx.load(Ordering::Relaxed)
    }

    fn rx_count(&self) -> u64 {
        self.rx_count.load(Ordering::Relaxed)
    }

    fn evict_from_pool(&self) {
        self.evicted.store(true, Ordering::Release);
    }

    fn mark_dead(&self) {
        self.alive.store(false, Ordering::Release);
    }

    fn session_count(&self) -> usize {
        self.sessions.read().map(|m| m.len()).unwrap_or(0)
    }

    fn current_tx_key(&self) -> [u8; 32] {
        let now = unix_now_secs();
        let epoch = round_time_2min(now);
        let mut guard = self.key_cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.epoch != epoch {
            guard.epoch = epoch;
            guard.keys = derive_time_keys(&self.hashed_password, now);
        }
        guard.keys[1]
    }

    async fn send_session_seg(&self, mut meta: SessionMeta, payload: &[u8]) -> Result<()> {
        let max_pad = self
            .mtu
            .saturating_sub(PACKET_OVERHEAD + payload.len())
            .min(48);
        let pad = gen_ascii_padding(max_pad);
        meta.payload_len = payload.len() as u16;
        meta.suffix_len = pad.len() as u8;
        let plain_meta = meta.marshal();

        let mut cipher = MieruCipher::new(self.current_tx_key(), self.username.clone(), false);
        let mut wire = Vec::with_capacity(PACKET_OVERHEAD + payload.len() + pad.len());
        let nonce = cipher.encrypt(&plain_meta, &mut wire)?;
        if !payload.is_empty() {
            // Mieru UDP packet spec: payload shares the exact same nonce as metadata!
            cipher.encrypt_with_nonce(&nonce, payload, &mut wire)?;
        }
        wire.extend_from_slice(&pad);
        self.sock.send(&wire).await?;
        Ok(())
    }

    async fn send_data_ack_seg(&self, mut meta: DataAckMeta, payload: &[u8]) -> Result<()> {
        let budget = self.mtu.saturating_sub(PACKET_OVERHEAD + payload.len());
        let pad1 = gen_ascii_padding((budget / 2).min(24));
        let pad2 = gen_ascii_padding(budget.saturating_sub(pad1.len()).min(24));
        meta.prefix_len = pad1.len() as u8;
        meta.payload_len = payload.len() as u16;
        meta.suffix_len = pad2.len() as u8;
        let plain_meta = meta.marshal();

        let mut cipher = MieruCipher::new(self.current_tx_key(), self.username.clone(), false);
        let mut wire =
            Vec::with_capacity(PACKET_OVERHEAD + payload.len() + pad1.len() + pad2.len());
        let nonce = cipher.encrypt(&plain_meta, &mut wire)?;
        wire.extend_from_slice(&pad1);
        if !payload.is_empty() {
            cipher.encrypt_with_nonce(&nonce, payload, &mut wire)?;
        }
        wire.extend_from_slice(&pad2);
        self.sock.send(&wire).await?;
        Ok(())
    }

    fn create_session(
        self: &Arc<Self>,
        session_id: u32,
        initial_payload: Vec<u8>,
    ) -> Result<MieruUdpSession> {
        let (net_tx, net_rx) = mpsc::channel::<IncomingSeg>(1024);
        {
            let mut map = self.sessions.write().unwrap_or_else(|e| e.into_inner());
            map.insert(session_id, net_tx);
        }
        let (app_tx, app_tx_rx) = mpsc::channel::<UdpAppMsg>(128);
        let (app_rx_tx, app_rx) = mpsc::channel::<Vec<u8>>(512);
        let (drop_tx, drop_rx) = oneshot::channel::<()>();
        let tx_failed = Arc::new(AtomicBool::new(false));
        let tx_failed_bg = Arc::clone(&tx_failed);
        let underlay_c = Arc::clone(self);
        let max_frag = self.mtu.saturating_sub(PACKET_OVERHEAD + 32).max(256);

        tokio::spawn(async move {
            // Keep `app_rx_tx` owned here so `tx_failed_bg` is ALWAYS stored with Release
            // BEFORE `app_rx_tx` drops and wakes `MieruUdpSession::poll_read`.
            let res = run_udp_session_engine(
                Arc::clone(&underlay_c),
                session_id,
                max_frag,
                initial_payload,
                net_rx,
                app_tx_rx,
                &app_rx_tx,
                drop_rx,
            )
            .await;
            if res.is_err() {
                tx_failed_bg.store(true, Ordering::Release);
            }
            drop(app_rx_tx);
            let mut map = underlay_c
                .sessions
                .write()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&session_id);
        });

        Ok(MieruUdpSession {
            _underlay: Arc::clone(self),
            rx: app_rx,
            rx_buf: Vec::new(),
            rx_pos: 0,
            tx: Some(app_tx),
            write_closed: false,
            reserve_fut: None,
            flush_reserve_fut: None,
            flush_rx: None,
            drop_tx: Some(drop_tx),
            tx_failed,
        })
    }
}

enum UdpAppMsg {
    Data(Vec<u8>),
    Flush(oneshot::Sender<()>),
}

type UdpMsgReserveFut = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    OwnedPermit<UdpAppMsg>,
                    tokio::sync::mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

struct PendingUdpSeg {
    meta: SegmentMeta,
    payload: Vec<u8>,
    first_tx: Instant,
    last_tx: Instant,
    next_tx: Instant,
    tx_count: u32,
    dup_acks: u32,
}

/// Reliable sliding-window session engine for Mieru v3 over UDP (`PacketUnderlay`):
/// handles `openSessionRequest`/`Response`, `dataClientToServer`/`ServerToClient`,
/// cumulative `ackClientToServer`/`ServerToClient`, early & RTO retransmission,
/// RFC 1982 wraparound, bounded receive buffering, and graceful `closeSessionRequest`/`Response`.
#[allow(clippy::too_many_arguments)]
async fn run_udp_session_engine(
    underlay: Arc<UdpUnderlay>,
    session_id: u32,
    max_frag: usize,
    initial_payload: Vec<u8>,
    mut net_rx: mpsc::Receiver<IncomingSeg>,
    mut app_tx_rx: mpsc::Receiver<UdpAppMsg>,
    app_rx_tx: &mpsc::Sender<Vec<u8>>,
    mut drop_rx: oneshot::Receiver<()>,
) -> Result<()> {
    let mut next_send: u32 = 1;
    let mut next_recv: u32 = 0;
    let mut open_acked = false;
    let mut app_tx_closed = false;
    let mut remote_window: usize = 64;
    let mut srtt_ms: f64 = 120.0;
    let mut send_buf: BTreeMap<u32, PendingUdpSeg> = BTreeMap::new();
    let mut recv_buf: BTreeMap<u32, (u8, Vec<u8>)> = BTreeMap::new();
    let mut ready_rx: VecDeque<Vec<u8>> = VecDeque::new();
    let mut flush_waiters: Vec<(u32, oneshot::Sender<()>)> = Vec::new();
    let mut immediate_ack = false;
    let mut ack_due_at: Option<Instant> = None;
    let mut unacked_rx: usize = 0;
    let mut last_ack_tx = Instant::now();
    let mut last_advertised_window: u16 = MAX_UDP_WINDOW;
    let mut session_dropped = false;
    let mut drop_started: Option<Instant> = None;
    let mut close_sent_seq: Option<u32> = None;
    let mut remote_close_seq: Option<u32> = None;
    let mut remote_close_deadline: Option<Instant> = None;
    let mut close_drain_start: Option<Instant> = None;
    let mut last_activity = Instant::now();

    // Enqueue openSessionRequest (seq = 0) with piggybacked SOCKS5 request (0-RTT)
    let piggy_len = initial_payload
        .len()
        .min(MAX_SESSION_OPEN_PAYLOAD)
        .min(max_frag);
    let open_meta = SegmentMeta::Session(SessionMeta {
        protocol: PROTO_OPEN_SESSION_REQ,
        timestamp: 0,
        session_id,
        seq: 0,
        status_code: 0,
        payload_len: piggy_len as u16,
        suffix_len: 0,
    });
    let now = Instant::now();
    send_buf.insert(
        0,
        PendingUdpSeg {
            meta: open_meta,
            payload: initial_payload[..piggy_len].to_vec(),
            first_tx: now,
            last_tx: now,
            next_tx: now, // send immediately
            tx_count: 0,
            dup_acks: 0,
        },
    );

    if piggy_len < initial_payload.len() {
        let rest = &initial_payload[piggy_len..];
        enqueue_udp_data(
            rest,
            max_frag,
            session_id,
            &mut next_send,
            next_recv,
            recv_buf.len(),
            &mut send_buf,
        );
    }

    let enter_drop_drain =
        |session_dropped: &mut bool,
         drop_started: &mut Option<Instant>,
         ready_rx: &mut VecDeque<Vec<u8>>,
         app_tx_rx: &mut mpsc::Receiver<UdpAppMsg>,
         app_tx_closed: &mut bool,
         next_send: &mut u32,
         next_recv: u32,
         recv_buf_len: usize,
         send_buf: &mut BTreeMap<u32, PendingUdpSeg>,
         flush_waiters: &mut Vec<(u32, oneshot::Sender<()>)>| {
            *session_dropped = true;
            drop_started.get_or_insert_with(Instant::now);
            ready_rx.clear();
            while let Ok(msg) = app_tx_rx.try_recv() {
                match msg {
                    UdpAppMsg::Data(data) => {
                        enqueue_udp_data(
                            &data,
                            max_frag,
                            session_id,
                            next_send,
                            next_recv,
                            recv_buf_len,
                            send_buf,
                        );
                    }
                    UdpAppMsg::Flush(waiter) => {
                        flush_waiters.push((*next_send, waiter));
                    }
                }
            }
            *app_tx_closed = true;
        };

    loop {
        // 0. Non-blocking zero-copy flush of in-order ready_rx into app_rx_tx
        if !session_dropped {
            while !ready_rx.is_empty() {
                match app_rx_tx.try_reserve() {
                    Ok(permit) => {
                        if let Some(pkt) = ready_rx.pop_front() {
                            permit.send(pkt);
                        }
                    }
                    Err(mpsc::error::TrySendError::Full(())) => break,
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        enter_drop_drain(
                            &mut session_dropped,
                            &mut drop_started,
                            &mut ready_rx,
                            &mut app_tx_rx,
                            &mut app_tx_closed,
                            &mut next_send,
                            next_recv,
                            recv_buf.len(),
                            &mut send_buf,
                            &mut flush_waiters,
                        );
                        break;
                    }
                }
            }
        }

        // Complete any Flush waiters whose target sequence watermark has been ACKed
        if !flush_waiters.is_empty() {
            let mut still_waiting = Vec::new();
            for (watermark, waiter) in flush_waiters.drain(..) {
                let any_pending = send_buf
                    .keys()
                    .any(|&seq| Some(seq) != close_sent_seq && seq_lt(seq, watermark));
                if !any_pending {
                    let _ = waiter.send(());
                } else {
                    still_waiting.push((watermark, waiter));
                }
            }
            flush_waiters = still_waiting;
        }

        let cur_window = || -> u16 {
            let occ = recv_buf.len().saturating_add(ready_rx.len());
            let w = MAX_UDP_WINDOW.saturating_sub(occ.min(u16::MAX as usize) as u16);
            // If we have an out-of-order hole in recv_buf, advertise at least 1 so
            // the peer can always retransmit the missing unack_seq segment.
            if w == 0 && !recv_buf.is_empty() && ready_rx.len() < (MAX_UDP_WINDOW as usize) {
                1
            } else {
                w
            }
        };

        let advert_win = cur_window();
        if last_advertised_window == 0 && advert_win >= 16 {
            immediate_ack = true;
        }

        // 1. Transmit due segments in send_buf respecting remote_window (RFC 1982 ordered)
        let now = Instant::now();
        let rto = Duration::from_millis((srtt_ms * 2.0).clamp(100.0, 2000.0) as u64);
        let mut stall_abort = false;

        let mut in_flight: usize = send_buf.values().filter(|p| p.tx_count > 0).count();
        let mut ordered_seqs: Vec<u32> = send_buf.keys().copied().collect();
        ordered_seqs.sort_by(|&a, &b| {
            if a == b {
                std::cmp::Ordering::Equal
            } else if seq_lt(a, b) {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            }
        });

        let mut to_send: Vec<u32> = Vec::new();
        for seq in ordered_seqs {
            let Some(p) = send_buf.get(&seq) else {
                continue;
            };
            if !open_acked && seq != 0 {
                // Per enfein/mieru session.go: do not transmit data segments until openSessionResponse
                break;
            }
            if p.next_tx > now {
                continue;
            }
            let is_control = matches!(p.meta, SegmentMeta::Session(_));
            if !is_control && p.tx_count == 0 {
                // Respect peer's advertised receive window; when remote_window == 0,
                // allow only 1 zero-window probe when nothing else is in flight.
                let allowed = remote_window.max(if in_flight == 0 { 1 } else { 0 });
                if in_flight >= allowed {
                    continue;
                }
                in_flight += 1;
            }
            to_send.push(seq);
        }

        for seq in to_send {
            let Some(p) = send_buf.get_mut(&seq) else {
                continue;
            };
            if p.tx_count >= 15
                || (p.tx_count > 0 && now.duration_since(p.first_tx) > Duration::from_secs(20))
            {
                stall_abort = true;
                break;
            }
            if close_sent_seq == Some(seq) && p.tx_count >= 3 {
                return Ok(());
            }
            if p.tx_count == 0 {
                p.first_tx = now;
            }
            let send_res = match &mut p.meta {
                SegmentMeta::Session(ss) => underlay.send_session_seg(*ss, &p.payload).await,
                SegmentMeta::DataAck(das) => {
                    das.unack_seq = next_recv;
                    das.window_size = advert_win;
                    last_advertised_window = advert_win;
                    last_ack_tx = now;
                    immediate_ack = false;
                    ack_due_at = None;
                    unacked_rx = 0;
                    underlay.send_data_ack_seg(*das, &p.payload).await
                }
            };
            if send_res.is_err() {
                underlay.mark_dead();
                bail!("mieru UDP socket send failed");
            }
            p.tx_count += 1;
            p.last_tx = now;
            let backoff = (1.5f64).powi((p.tx_count.saturating_sub(1)).min(6) as i32);
            let wait =
                Duration::from_millis(((rto.as_millis() as f64) * backoff).min(4000.0) as u64);
            p.next_tx = now + wait;
        }
        if stall_abort {
            if !open_acked {
                // Server never replied to openSessionRequest: evict from pool without killing live siblings.
                underlay.evict_from_pool();
            }
            bail!("mieru UDP session {session_id} retransmission timeout");
        }

        // 2. Send standalone ACK when due (coalesced, immediate on gap/reopen, or periodic heartbeat)
        let ack_now = Instant::now();
        let ack_timer_fired = ack_due_at.is_some_and(|t| ack_now >= t);
        let hole_nudge = !recv_buf.is_empty()
            && ack_now.saturating_duration_since(last_ack_tx) >= Duration::from_millis(80);
        let heartbeat =
            open_acked && ack_now.saturating_duration_since(last_ack_tx) >= Duration::from_secs(2);
        if immediate_ack || ack_timer_fired || hole_nudge || heartbeat {
            let ack = DataAckMeta {
                protocol: PROTO_ACK_C2S,
                low_entropy_mode: 0,
                timestamp: 0,
                session_id,
                seq: next_send.wrapping_sub(1),
                unack_seq: next_recv,
                window_size: advert_win,
                fragment: 0,
                prefix_len: 0,
                payload_len: 0,
                suffix_len: 0,
                low_entropy_mask: 0,
                extracted_payload_len: 0,
                low_entropy_mask_rotation: 0,
            };
            let _ = underlay.send_data_ack_seg(ack, &[]).await;
            last_advertised_window = advert_win;
            last_ack_tx = Instant::now();
            immediate_ack = false;
            ack_due_at = None;
            unacked_rx = 0;
        }

        // 3. Check graceful close completion conditions
        if let Some(target_seq) = remote_close_seq {
            let grace_expired = remote_close_deadline
                .map(|d| Instant::now() >= d)
                .unwrap_or(false);
            if (seq_ge(next_recv, target_seq) || grace_expired)
                && (ready_rx.is_empty() || session_dropped)
            {
                let _ = underlay
                    .send_session_seg(
                        SessionMeta {
                            protocol: PROTO_CLOSE_SESSION_RESP,
                            timestamp: 0,
                            session_id,
                            seq: 0,
                            status_code: 0,
                            payload_len: 0,
                            suffix_len: 0,
                        },
                        &[],
                    )
                    .await;
                if !session_dropped && seq_lt(next_recv, target_seq) {
                    bail!("mieru UDP remote close truncated at seq {next_recv} < {target_seq}");
                }
                return Ok(());
            }
        }
        // Only send closeSessionRequest when the session is actually dropped (both halves done),
        // NEVER on half-close poll_shutdown() while the reader still expects server response bytes.
        if session_dropped && close_sent_seq.is_none() {
            let drop_grace_elapsed = drop_started
                .map(|d| d.elapsed() >= Duration::from_secs(2))
                .unwrap_or(false);
            if !open_acked && drop_grace_elapsed {
                return Ok(());
            }
            if open_acked && (send_buf.is_empty() || drop_grace_elapsed) {
                if drop_grace_elapsed {
                    send_buf.clear();
                }
                let cseq = next_send;
                next_send = next_send.wrapping_add(1);
                close_sent_seq = Some(cseq);
                close_drain_start = Some(Instant::now());
                let cnow = Instant::now();
                send_buf.insert(
                    cseq,
                    PendingUdpSeg {
                        meta: SegmentMeta::Session(SessionMeta {
                            protocol: PROTO_CLOSE_SESSION_REQ,
                            timestamp: 0,
                            session_id,
                            seq: cseq,
                            status_code: 0,
                            payload_len: 0,
                            suffix_len: 0,
                        }),
                        payload: Vec::new(),
                        first_tx: cnow,
                        last_tx: cnow,
                        next_tx: cnow,
                        tx_count: 0,
                        dup_acks: 0,
                    },
                );
                continue;
            }
        }
        if let Some(ds) = close_drain_start
            && ds.elapsed() >= Duration::from_secs(2)
        {
            return Ok(());
        }
        if last_activity.elapsed() >= Duration::from_secs(120) {
            if session_dropped {
                return Ok(());
            }
            bail!("mieru UDP session {session_id} idle timeout");
        }

        let can_accept_app =
            !session_dropped && !app_tx_closed && send_buf.len() < remote_window.clamp(1, 256);

        // Compute dynamic next wake deadline from active timers (zero idle timer churn on MIPS).
        // Only armed/in-flight timers are included so unsent window-blocked segments or already-expired
        // close deadlines waiting on app_rx_tx backpressure can never cause a 100% CPU hot spin.
        let mut wake_at = last_activity + Duration::from_secs(120);
        for (&seq, p) in &send_buf {
            if !open_acked && seq != 0 {
                continue;
            }
            if p.tx_count > 0 {
                wake_at = wake_at.min(p.next_tx);
            }
        }
        if let Some(t) = ack_due_at {
            wake_at = wake_at.min(t);
        }
        if !recv_buf.is_empty() {
            wake_at = wake_at.min(last_ack_tx + Duration::from_millis(80));
        }
        if open_acked {
            wake_at = wake_at.min(last_ack_tx + Duration::from_secs(2));
        }
        if let (Some(target_seq), Some(d)) = (remote_close_seq, remote_close_deadline)
            && seq_lt(next_recv, target_seq)
            && d > Instant::now()
        {
            wake_at = wake_at.min(d);
        }
        if close_sent_seq.is_none()
            && let Some(d) = drop_started
        {
            wake_at = wake_at.min(d + Duration::from_secs(2));
        }
        if let Some(d) = close_drain_start {
            wake_at = wake_at.min(d + Duration::from_secs(2));
        }

        tokio::select! {
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake_at)) => {}
            _ = &mut drop_rx, if !session_dropped => {
                enter_drop_drain(
                    &mut session_dropped,
                    &mut drop_started,
                    &mut ready_rx,
                    &mut app_tx_rx,
                    &mut app_tx_closed,
                    &mut next_send,
                    next_recv,
                    recv_buf.len(),
                    &mut send_buf,
                    &mut flush_waiters,
                );
            }
            permit_res = app_rx_tx.reserve(), if !session_dropped && !ready_rx.is_empty() => {
                match permit_res {
                    Ok(permit) => {
                        if let Some(pkt) = ready_rx.pop_front() {
                            permit.send(pkt);
                        }
                    }
                    Err(_) => {
                        enter_drop_drain(
                            &mut session_dropped,
                            &mut drop_started,
                            &mut ready_rx,
                            &mut app_tx_rx,
                            &mut app_tx_closed,
                            &mut next_send,
                            next_recv,
                            recv_buf.len(),
                            &mut send_buf,
                            &mut flush_waiters,
                        );
                    }
                }
            }
            seg_opt = net_rx.recv() => {
                let Some(first_seg) = seg_opt else {
                    bail!("mieru UDP underlay closed");
                };
                // Process this segment plus up to 31 already-queued segments as a batch
                let mut batch = Vec::with_capacity(32);
                batch.push(first_seg);
                while batch.len() < 32 {
                    match net_rx.try_recv() {
                        Ok(s) => batch.push(s),
                        Err(_) => break,
                    }
                }
                let rx_now = Instant::now();
                last_activity = rx_now;
                let mut saw_out_of_order = false;
                let mut saw_data_or_session = false;
                let min_fast_rtx = Duration::from_millis((srtt_ms * 0.5).clamp(15.0, 250.0) as u64);
                for seg in batch {
                    match seg.meta {
                        SegmentMeta::Session(ss) => match ss.protocol {
                            PROTO_OPEN_SESSION_RESP => {
                                if ss.status_code != 0 {
                                    bail!(
                                        "mieru UDP openSessionResponse rejected with status {}",
                                        ss.status_code
                                    );
                                }
                                if !open_acked {
                                    open_acked = true;
                                    if let Some(acked) = send_buf.remove(&0)
                                        && acked.tx_count == 1
                                    {
                                        let rtt = acked.first_tx.elapsed().as_millis() as f64;
                                        srtt_ms = srtt_ms * 0.75 + rtt * 0.25;
                                    }
                                }
                                // Always accept exact next_recv (unless ready_rx itself is full) so a
                                // full out-of-order recv_buf can never deadlock waiting for next_recv.
                                let accept = if ss.seq == next_recv {
                                    ready_rx.len() < MAX_UDP_RECV_BUF
                                } else {
                                    seq_gt(ss.seq, next_recv)
                                        && ss.seq.wrapping_sub(next_recv) < MAX_UDP_RECV_BUF as u32
                                        && recv_buf.len().saturating_add(ready_rx.len())
                                            < MAX_UDP_RECV_BUF
                                };
                                if accept {
                                    recv_buf.entry(ss.seq).or_insert((ss.protocol, seg.payload));
                                }
                                immediate_ack = true;
                                saw_data_or_session = true;
                            }
                            PROTO_CLOSE_SESSION_REQ => {
                                remote_close_seq = Some(ss.seq);
                                let close_grace = (rto * 2)
                                    .clamp(Duration::from_millis(500), Duration::from_secs(2));
                                remote_close_deadline.get_or_insert(rx_now + close_grace);
                                immediate_ack = true;
                            }
                            PROTO_CLOSE_SESSION_RESP => {
                                if ready_rx.is_empty() || session_dropped {
                                    return Ok(());
                                }
                                remote_close_seq = Some(next_recv);
                                remote_close_deadline = Some(rx_now);
                            }
                            _ => {}
                        },
                        SegmentMeta::DataAck(das) => {
                            if !open_acked {
                                open_acked = true;
                                send_buf.remove(&0);
                            }
                            let unack = das.unack_seq;
                            let acked_seqs: Vec<u32> = send_buf
                                .keys()
                                .copied()
                                .filter(|&k| seq_lt(k, unack) && Some(k) != close_sent_seq)
                                .collect();
                            for k in acked_seqs {
                                if let Some(acked) = send_buf.remove(&k)
                                    && acked.tx_count == 1
                                {
                                    let rtt = acked.first_tx.elapsed().as_millis() as f64;
                                    srtt_ms = srtt_ms * 0.75 + rtt * 0.25;
                                }
                            }
                            remote_window = das.window_size as usize;
                            // Only count dup_acks for early retransmit on standalone ACK packets
                            // after at least half an RTT since last transmit (prevents spurious 3x bursts).
                            if das.protocol == PROTO_ACK_S2C
                                && let Some(pending) = send_buf.get_mut(&unack)
                                && pending.tx_count > 0
                                && rx_now.duration_since(pending.last_tx) >= min_fast_rtx
                            {
                                pending.dup_acks += 1;
                                if pending.dup_acks >= 3 && pending.tx_count <= 2 {
                                    pending.next_tx = rx_now;
                                    pending.dup_acks = 0;
                                }
                            }

                            if is_data_proto(das.protocol) {
                                saw_data_or_session = true;
                                if seq_gt(das.seq, next_recv) {
                                    saw_out_of_order = true;
                                }
                                let accept = if das.seq == next_recv {
                                    ready_rx.len() < MAX_UDP_RECV_BUF
                                } else {
                                    seq_gt(das.seq, next_recv)
                                        && das.seq.wrapping_sub(next_recv) < MAX_UDP_RECV_BUF as u32
                                        && recv_buf.len().saturating_add(ready_rx.len())
                                            < MAX_UDP_RECV_BUF
                                };
                                if accept {
                                    recv_buf.entry(das.seq).or_insert((das.protocol, seg.payload));
                                }
                            }
                        }
                    }

                    // Drain contiguous received segments in strict sequence order into ready_rx
                    while let Some((_, payload)) = recv_buf.remove(&next_recv) {
                        next_recv = next_recv.wrapping_add(1);
                        if !payload.is_empty() && !session_dropped {
                            ready_rx.push_back(payload);
                        }
                    }
                }
                if saw_out_of_order {
                    immediate_ack = true;
                } else if saw_data_or_session {
                    unacked_rx += 1;
                    if unacked_rx >= 4 || !recv_buf.is_empty() {
                        immediate_ack = true;
                    } else if ack_due_at.is_none() {
                        ack_due_at = Some(Instant::now() + Duration::from_millis(10));
                    }
                }
            }
            app_opt = app_tx_rx.recv(), if can_accept_app => {
                match app_opt {
                    Some(UdpAppMsg::Data(data)) => {
                        last_activity = Instant::now();
                        enqueue_udp_data(
                            &data,
                            max_frag,
                            session_id,
                            &mut next_send,
                            next_recv,
                            recv_buf.len(),
                            &mut send_buf,
                        );
                    }
                    Some(UdpAppMsg::Flush(waiter)) => {
                        let watermark = next_send;
                        let any_pending = send_buf
                            .keys()
                            .any(|&seq| Some(seq) != close_sent_seq && seq_lt(seq, watermark));
                        if !any_pending {
                            let _ = waiter.send(());
                        } else {
                            flush_waiters.push((watermark, waiter));
                        }
                    }
                    None => {
                        // Local write half closed; disable app_tx_rx branch so select! sleeps
                        // cleanly (no busy-spin) while RX stays open until drop_rx or remote close.
                        app_tx_closed = true;
                    }
                }
            }
        }
    }
}

fn enqueue_udp_data(
    data: &[u8],
    max_frag: usize,
    session_id: u32,
    next_send: &mut u32,
    next_recv: u32,
    recv_buf_len: usize,
    send_buf: &mut BTreeMap<u32, PendingUdpSeg>,
) {
    let total_frags = data.len().div_ceil(max_frag);
    let now = Instant::now();
    for (idx, chunk) in data.chunks(max_frag).enumerate() {
        let seq = *next_send;
        *next_send = next_send.wrapping_add(1);
        let frag_rem = (total_frags - 1 - idx).min(255) as u8;
        let meta = SegmentMeta::DataAck(DataAckMeta {
            protocol: PROTO_DATA_C2S,
            low_entropy_mode: 0,
            timestamp: 0,
            session_id,
            seq,
            unack_seq: next_recv,
            window_size: MAX_UDP_WINDOW.saturating_sub(recv_buf_len as u16),
            fragment: frag_rem,
            prefix_len: 0,
            payload_len: chunk.len() as u16,
            suffix_len: 0,
            low_entropy_mask: 0,
            extracted_payload_len: 0,
            low_entropy_mask_rotation: 0,
        });
        send_buf.insert(
            seq,
            PendingUdpSeg {
                meta,
                payload: chunk.to_vec(),
                first_tx: now,
                last_tx: now,
                next_tx: now,
                tx_count: 0,
                dup_acks: 0,
            },
        );
    }
}

struct MieruUdpSession {
    _underlay: Arc<UdpUnderlay>,
    rx: mpsc::Receiver<Vec<u8>>,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    tx: Option<mpsc::Sender<UdpAppMsg>>,
    write_closed: bool,
    reserve_fut: Option<UdpMsgReserveFut>,
    flush_reserve_fut: Option<UdpMsgReserveFut>,
    flush_rx: Option<oneshot::Receiver<()>>,
    drop_tx: Option<oneshot::Sender<()>>,
    tx_failed: Arc<AtomicBool>,
}

impl Drop for MieruUdpSession {
    fn drop(&mut self) {
        self.tx = None;
        self.reserve_fut = None;
        self.flush_reserve_fut = None;
        self.flush_rx = None;
        // Signal the detached engine to flush pending writes (bounded 2s), send closeSessionRequest,
        // and remove `session_id` cleanly without aborting mid-flight cleanup.
        if let Some(dtx) = self.drop_tx.take() {
            let _ = dtx.send(());
        }
    }
}

impl AsyncRead for MieruUdpSession {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        if this.rx_pos < this.rx_buf.len() {
            let avail = &this.rx_buf[this.rx_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.rx_pos += n;
            if this.rx_pos == this.rx_buf.len() {
                this.rx_buf.clear();
                this.rx_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                if this.tx_failed.load(Ordering::Acquire) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "mieru UDP session failed",
                    )));
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.rx_buf = chunk;
                    this.rx_pos = n;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for MieruUdpSession {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.write_closed || this.tx_failed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mieru UDP session closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.reserve_fut.is_none() {
            let Some(tx) = this.tx.clone() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mieru UDP session closed",
                )));
            };
            this.reserve_fut = Some(Box::pin(async move { tx.reserve_owned().await }));
        }
        let fut = this.reserve_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => {
                this.reserve_fut = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mieru UDP engine closed",
                )))
            }
            Poll::Ready(Ok(permit)) => {
                this.reserve_fut = None;
                // Invalidate any stale pre-write flush barrier (cancel-safety).
                this.flush_reserve_fut = None;
                this.flush_rx = None;
                let take = buf.len().min(8192);
                permit.send(UdpAppMsg::Data(buf[..take].to_vec()));
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        // Drop any abandoned write reservation (no poll_write active while poll_flush holds &mut Self).
        this.reserve_fut = None;
        if this.tx_failed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mieru UDP session failed",
            )));
        }
        if this.flush_rx.is_none() {
            if this.flush_reserve_fut.is_none() {
                let Some(tx) = this.tx.clone() else {
                    return Poll::Ready(Ok(()));
                };
                this.flush_reserve_fut = Some(Box::pin(async move { tx.reserve_owned().await }));
            }
            let fut = this.flush_reserve_fut.as_mut().unwrap();
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => {
                    this.flush_reserve_fut = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mieru UDP engine closed",
                    )));
                }
                Poll::Ready(Ok(permit)) => {
                    this.flush_reserve_fut = None;
                    let (tx, rx) = oneshot::channel();
                    permit.send(UdpAppMsg::Flush(tx));
                    this.flush_rx = Some(rx);
                }
            }
        }
        if let Some(ref mut rx) = this.flush_rx {
            match Pin::new(rx).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    this.flush_rx = None;
                }
                Poll::Ready(Err(_)) => {
                    this.flush_rx = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mieru UDP flush failed",
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        this.write_closed = true;
        this.reserve_fut = None;
        // Wait for all previously written data to be transmitted & ACKed before returning Ready,
        // while keeping RX open for server responses (half-close); Drop triggers closeSessionRequest.
        match Pin::new(&mut *this).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                this.tx = None;
                Poll::Ready(res)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mieru_metadata_roundtrip_session_and_data() {
        let sm = SessionMeta {
            protocol: PROTO_OPEN_SESSION_REQ,
            timestamp: 0,
            session_id: 0x1234_5678,
            seq: 0,
            status_code: 0,
            payload_len: 42,
            suffix_len: 17,
        };
        let raw = sm.marshal();
        let parsed = SessionMeta::unmarshal(&raw).unwrap();
        assert_eq!(parsed.protocol, PROTO_OPEN_SESSION_REQ);
        assert_eq!(parsed.session_id, 0x1234_5678);
        assert_eq!(parsed.payload_len, 42);
        assert_eq!(parsed.suffix_len, 17);

        let dm = DataAckMeta {
            protocol: PROTO_DATA_C2S,
            low_entropy_mode: 0,
            timestamp: 0,
            session_id: 0xdead_beef,
            seq: 5,
            unack_seq: 3,
            window_size: 256,
            fragment: 1,
            prefix_len: 9,
            payload_len: 1200,
            suffix_len: 11,
            low_entropy_mask: 0,
            extracted_payload_len: 0,
            low_entropy_mask_rotation: 0,
        };
        let raw_d = dm.marshal();
        let parsed_d = DataAckMeta::unmarshal(&raw_d).unwrap();
        assert_eq!(parsed_d.session_id, 0xdead_beef);
        assert_eq!(parsed_d.seq, 5);
        assert_eq!(parsed_d.unack_seq, 3);
        assert_eq!(parsed_d.payload_len, 1200);
    }

    #[test]
    fn mieru_low_entropy_decode_matches_protocol_md_example() {
        // Exact example from enfein/mieru/docs/protocol.md:
        // mode=1 (LOW_ENTROPY_MODE_32), half-mask=0x0f0f0f0f, rotation=0
        // source = 12 34 56 78
        // encoded (pad 0) = 01 02 03 04 05 06 07 08
        // encoded (pad 1) = f1 f2 f3 f4 f5 f6 f7 f8
        let das = DataAckMeta {
            protocol: PROTO_DATA_S2C_LOW_ENTROPY,
            low_entropy_mode: 1,
            timestamp: 0,
            session_id: 1,
            seq: 1,
            unack_seq: 0,
            window_size: 64,
            fragment: 0,
            prefix_len: 0,
            payload_len: 8,
            suffix_len: 0,
            low_entropy_mask: 0x0f0f_0f0f,
            extracted_payload_len: 4,
            low_entropy_mask_rotation: 0,
        };
        let tag = [0xAAu8; 16];
        let mut wire0 = vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        wire0.extend_from_slice(&tag);
        let dec0 = decode_low_entropy_encrypted_payload(&wire0, &das).unwrap();
        assert_eq!(&dec0[..4], &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(&dec0[4..], &tag);

        let mut wire1 = vec![0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8];
        wire1.extend_from_slice(&tag);
        let dec1 = decode_low_entropy_encrypted_payload(&wire1, &das).unwrap();
        assert_eq!(&dec1[..4], &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(&dec1[4..], &tag);
    }

    #[test]
    fn mieru_low_entropy_all_modes_rotations_and_partial_last_chunk() {
        // Verify modes 2 (5B, 20 ones), 3 (6B, 24 ones), 4 (7B, 28 ones) with right & left rotations
        // and non-multiple payload sizes (partial final 64-bit chunk).
        struct LeCase {
            mode: u8,
            src_per_chunk: usize,
            mask32: u32,
            rot: u8,
            pad_bit: u8,
            src: &'static [u8],
        }
        let cases = [
            LeCase {
                mode: 2,
                src_per_chunk: 5,
                mask32: 0x00ff_0fff, // 20 one-bits
                rot: 3,
                pad_bit: 0,
                src: b"hello-mode2-partial!",
            },
            LeCase {
                mode: 3,
                src_per_chunk: 6,
                mask32: 0x0fff_0fff, // 24 one-bits
                rot: 48,
                pad_bit: 1,
                src: b"mode3-left-rot3-test-bytes!",
            },
            LeCase {
                mode: 4,
                src_per_chunk: 7,
                mask32: 0x3fff_3fff, // 28 one-bits
                rot: 7,
                pad_bit: 0,
                src: b"mode4-right-rot7-with-tail-123",
            },
        ];
        for c in &cases {
            let (mode, src_per_chunk, mask32, rot, pad_bit, src) =
                (c.mode, c.src_per_chunk, c.mask32, c.rot, c.pad_bit, c.src);
            let initial_mask = ((mask32 as u64) << 32) | (mask32 as u64);
            let mut body = Vec::new();
            for (chunk_idx, piece) in src.chunks(src_per_chunk).enumerate() {
                let mut src_val = 0u64;
                for &b in piece {
                    src_val = (src_val << 8) | (b as u64);
                }
                let chunk_mask = if rot == 0 || chunk_idx == 0 {
                    initial_mask
                } else if rot <= 15 {
                    initial_mask.rotate_right(((chunk_idx % 64) * (rot as usize)) as u32)
                } else {
                    initial_mask.rotate_left(((chunk_idx % 64) * ((rot / 16) as usize)) as u32)
                };
                let low_bits = (1u64 << (piece.len() * 8)) - 1;
                let data_mask = pdep64(low_bits, chunk_mask);
                let mut encoded = pdep64(src_val, data_mask);
                if pad_bit == 1 {
                    encoded |= !data_mask;
                }
                body.extend_from_slice(&encoded.to_be_bytes());
            }
            let tag = [0x55u8; 16];
            let mut wire = body.clone();
            wire.extend_from_slice(&tag);
            let das = DataAckMeta {
                protocol: PROTO_DATA_S2C_LOW_ENTROPY,
                low_entropy_mode: mode,
                timestamp: 0,
                session_id: 7,
                seq: 1,
                unack_seq: 0,
                window_size: 64,
                fragment: 0,
                prefix_len: 0,
                payload_len: body.len() as u16,
                suffix_len: 0,
                low_entropy_mask: mask32,
                extracted_payload_len: src.len() as u16,
                low_entropy_mask_rotation: rot,
            };
            let decoded = decode_low_entropy_encrypted_payload(&wire, &das).unwrap();
            assert_eq!(&decoded[..src.len()], src);
            assert_eq!(&decoded[src.len()..], &tag);
        }
    }

    #[test]
    fn mieru_seq_wraparound_modular_helpers() {
        assert!(seq_lt(u32::MAX, 0));
        assert!(seq_lt(u32::MAX - 5, 10));
        assert!(!seq_lt(0, u32::MAX));
        assert!(seq_gt(0, u32::MAX));
        assert!(seq_ge(0, 0));
        assert!(seq_ge(1, u32::MAX));
        assert!(!seq_ge(u32::MAX, 0));
    }

    #[tokio::test]
    async fn mieru_packet_over_stream_tunnel_roundtrip() {
        let (a, b) = tokio::io::duplex(4096);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let client = MieruUdpPacketStream {
            reader: Mutex::new(crate::replay::ReplayReader::new(ar)),
            writer: Mutex::new(aw),
        };
        let server = MieruUdpPacketStream {
            reader: Mutex::new(crate::replay::ReplayReader::new(br)),
            writer: Mutex::new(bw),
        };
        let target = TargetAddr::Domain("example.org".to_string(), 5353);
        client.send_to(b"mieru-udp-payload", &target).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n, got_target) = server.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"mieru-udp-payload");
        assert_eq!(got_target, target);
    }

    #[tokio::test]
    async fn mieru_tcp_session_drop_preserves_shared_underlay_aead_nonce() {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let (cr, cw) = tokio::io::split(client_io);
        let hpw = hash_password(b"secret-pass", b"alice");
        let underlay = TcpUnderlay::from_io(cr, cw, "alice".to_string(), hpw);

        let mut s1 = underlay
            .create_session(10, b"open-s1".to_vec(), Duration::from_secs(2))
            .await
            .unwrap();
        let mut s2 = underlay
            .create_session(20, b"open-s2".to_vec(), Duration::from_secs(2))
            .await
            .unwrap();

        // Write on session 1 and drop it immediately without shutdown; then write on session 2.
        s1.write_all(b"s1-data").await.unwrap();
        drop(s1);
        s2.write_all(b"s2-after-s1-drop").await.unwrap();
        s2.flush().await.unwrap();
        drop(s2);
        drop(underlay);

        // Decrypt every segment on the server side using stateful MieruCipher:
        // if s1 drop had truncated a frame or desynced the nonce, decryption would fail!
        let keys = derive_time_keys(&hpw, unix_now_secs());
        let mut first_enc = [0u8; MIERU_NONCE_LEN + METADATA_LEN + MIERU_TAG_LEN];
        server_io.read_exact(&mut first_enc).await.unwrap();
        let (mut srv_cipher, mut meta_plain) =
            try_decrypt_stateful_init(&keys, "alice".to_string(), &first_enc).unwrap();

        let mut saw_s2_data = false;
        let mut saw_s1_close = false;
        loop {
            let meta = decode_metadata(&meta_plain).unwrap();
            match meta {
                SegmentMeta::Session(ss) => {
                    if ss.payload_len > 0 {
                        let mut ep = vec![0u8; ss.payload_len as usize + MIERU_TAG_LEN];
                        server_io.read_exact(&mut ep).await.unwrap();
                        let _ = srv_cipher.decrypt(&ep).unwrap();
                    }
                    if ss.suffix_len > 0 {
                        let mut pad = vec![0u8; ss.suffix_len as usize];
                        server_io.read_exact(&mut pad).await.unwrap();
                    }
                    if ss.session_id == 10 && ss.protocol == PROTO_CLOSE_SESSION_REQ {
                        saw_s1_close = true;
                    }
                }
                SegmentMeta::DataAck(das) => {
                    if das.prefix_len > 0 {
                        let mut p1 = vec![0u8; das.prefix_len as usize];
                        server_io.read_exact(&mut p1).await.unwrap();
                    }
                    let pt = if das.payload_len > 0 {
                        let mut ep = vec![0u8; das.payload_len as usize + MIERU_TAG_LEN];
                        server_io.read_exact(&mut ep).await.unwrap();
                        srv_cipher.decrypt(&ep).unwrap()
                    } else {
                        Vec::new()
                    };
                    if das.suffix_len > 0 {
                        let mut p2 = vec![0u8; das.suffix_len as usize];
                        server_io.read_exact(&mut p2).await.unwrap();
                    }
                    if das.session_id == 20 && pt == b"s2-after-s1-drop" {
                        saw_s2_data = true;
                    }
                }
            }
            let mut next_enc = [0u8; METADATA_LEN + MIERU_TAG_LEN];
            if server_io.read_exact(&mut next_enc).await.is_err() {
                break;
            }
            meta_plain = srv_cipher.decrypt(&next_enc).unwrap();
        }
        assert!(
            saw_s1_close,
            "dropping s1 must cleanly enqueue closeSessionRequest"
        );
        assert!(
            saw_s2_data,
            "s2 data must decrypt cleanly after s1 drop with zero AEAD nonce desync"
        );
    }

    async fn udp_test_send_session(
        sock: &UdpSocket,
        peer: std::net::SocketAddr,
        key: [u8; 32],
        meta: SessionMeta,
        payload: &[u8],
    ) {
        let mut m = meta;
        m.payload_len = payload.len() as u16;
        m.suffix_len = 0;
        let plain = m.marshal();
        let mut cipher = MieruCipher::new(key, String::new(), false);
        let mut wire = Vec::new();
        let nonce = cipher.encrypt(&plain, &mut wire).unwrap();
        if !payload.is_empty() {
            cipher
                .encrypt_with_nonce(&nonce, payload, &mut wire)
                .unwrap();
        }
        sock.send_to(&wire, peer).await.unwrap();
    }

    async fn udp_test_send_data(
        sock: &UdpSocket,
        peer: std::net::SocketAddr,
        key: [u8; 32],
        meta: DataAckMeta,
        payload: &[u8],
    ) {
        let mut m = meta;
        m.prefix_len = 0;
        m.payload_len = payload.len() as u16;
        m.suffix_len = 0;
        let plain = m.marshal();
        let mut cipher = MieruCipher::new(key, String::new(), false);
        let mut wire = Vec::new();
        let nonce = cipher.encrypt(&plain, &mut wire).unwrap();
        if !payload.is_empty() {
            cipher
                .encrypt_with_nonce(&nonce, payload, &mut wire)
                .unwrap();
        }
        sock.send_to(&wire, peer).await.unwrap();
    }

    async fn udp_test_recv_seg(
        sock: &UdpSocket,
        keys: &[[u8; 32]; 3],
    ) -> (std::net::SocketAddr, SegmentMeta, Vec<u8>) {
        let mut buf = [0u8; 4096];
        let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
        let meta_end = MIERU_NONCE_LEN + METADATA_LEN + MIERU_TAG_LEN;
        let (wk, nonce, plain) = try_decrypt_stateless(keys, &buf[..meta_end]).unwrap();
        let meta = decode_metadata(&plain).unwrap();
        let dec = MieruCipher::new(wk, String::new(), false);
        let rem = &buf[meta_end..n];
        let payload = match &meta {
            SegmentMeta::Session(ss) if ss.payload_len > 0 => dec
                .decrypt_with_nonce(&nonce, &rem[..ss.payload_len as usize + MIERU_TAG_LEN])
                .unwrap(),
            SegmentMeta::DataAck(das) if das.payload_len > 0 => {
                let p1 = das.prefix_len as usize;
                dec.decrypt_with_nonce(
                    &nonce,
                    &rem[p1..p1 + das.payload_len as usize + MIERU_TAG_LEN],
                )
                .unwrap()
            }
            _ => Vec::new(),
        };
        (peer, meta, payload)
    }

    #[tokio::test]
    async fn mieru_udp_half_close_flushes_and_reads_response_cleanly() {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_sock.connect(srv_addr).await.unwrap();

        let hpw = hash_password(b"udp-pass", b"bob");
        let keys = derive_time_keys(&hpw, unix_now_secs());
        let underlay = UdpUnderlay::from_socket(cli_sock, "bob".to_string(), hpw, 1400);
        let mut sess = underlay.create_session(42, b"init-0rtt".to_vec()).unwrap();

        let srv_task = tokio::spawn(async move {
            // Receive openSessionRequest (seq 0)
            let (peer, meta, init_pt) = udp_test_recv_seg(&srv_sock, &keys).await;
            assert_eq!(init_pt, b"init-0rtt");
            assert!(matches!(
                meta,
                SegmentMeta::Session(SessionMeta {
                    protocol: PROTO_OPEN_SESSION_REQ,
                    session_id: 42,
                    seq: 0,
                    ..
                })
            ));
            // Reply openSessionResponse (seq 0)
            udp_test_send_session(
                &srv_sock,
                peer,
                keys[1],
                SessionMeta {
                    protocol: PROTO_OPEN_SESSION_RESP,
                    timestamp: 0,
                    session_id: 42,
                    seq: 0,
                    status_code: 0,
                    payload_len: 0,
                    suffix_len: 0,
                },
                &[],
            )
            .await;
            // Receive client data (seq 1), skipping any standalone ACK
            let mut got_req = Vec::new();
            while got_req.is_empty() {
                let (_, m, p) = udp_test_recv_seg(&srv_sock, &keys).await;
                if let SegmentMeta::DataAck(d) = m
                    && d.protocol == PROTO_DATA_C2S
                {
                    got_req = p;
                    // ACK seq 1 so client's poll_shutdown completes!
                    udp_test_send_data(
                        &srv_sock,
                        peer,
                        keys[1],
                        DataAckMeta {
                            protocol: PROTO_ACK_S2C,
                            low_entropy_mode: 0,
                            timestamp: 0,
                            session_id: 42,
                            seq: 0,
                            unack_seq: d.seq.wrapping_add(1),
                            window_size: 64,
                            fragment: 0,
                            prefix_len: 0,
                            payload_len: 0,
                            suffix_len: 0,
                            low_entropy_mask: 0,
                            extracted_payload_len: 0,
                            low_entropy_mask_rotation: 0,
                        },
                        &[],
                    )
                    .await;
                }
            }
            assert_eq!(got_req, b"client-halfclose-req");
            // Delay slightly so client sits in half-closed state before response arrives
            tokio::time::sleep(Duration::from_millis(40)).await;
            udp_test_send_data(
                &srv_sock,
                peer,
                keys[1],
                DataAckMeta {
                    protocol: PROTO_DATA_S2C,
                    low_entropy_mode: 0,
                    timestamp: 0,
                    session_id: 42,
                    seq: 1,
                    unack_seq: 2,
                    window_size: 64,
                    fragment: 0,
                    prefix_len: 0,
                    payload_len: 0,
                    suffix_len: 0,
                    low_entropy_mask: 0,
                    extracted_payload_len: 0,
                    low_entropy_mask_rotation: 0,
                },
                b"server-post-shutdown-reply",
            )
            .await;
            udp_test_send_session(
                &srv_sock,
                peer,
                keys[1],
                SessionMeta {
                    protocol: PROTO_CLOSE_SESSION_REQ,
                    timestamp: 0,
                    session_id: 42,
                    seq: 2,
                    status_code: 0,
                    payload_len: 0,
                    suffix_len: 0,
                },
                &[],
            )
            .await;
        });

        sess.write_all(b"client-halfclose-req").await.unwrap();
        // poll_shutdown must wait until seq 1 is ACKed and must NOT prematurely kill RX
        sess.shutdown().await.unwrap();

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), sess.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp, b"server-post-shutdown-reply");
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn mieru_udp_rejected_open_session_surfaces_error_not_eof() {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_sock.connect(srv_addr).await.unwrap();

        let hpw = hash_password(b"udp-pass", b"bob");
        let keys = derive_time_keys(&hpw, unix_now_secs());
        let underlay = UdpUnderlay::from_socket(cli_sock, "bob".to_string(), hpw, 1400);
        let mut sess = underlay.create_session(99, b"hi".to_vec()).unwrap();

        let (peer, _, _) = udp_test_recv_seg(&srv_sock, &keys).await;
        udp_test_send_session(
            &srv_sock,
            peer,
            keys[1],
            SessionMeta {
                protocol: PROTO_OPEN_SESSION_RESP,
                timestamp: 0,
                session_id: 99,
                seq: 0,
                status_code: 1, // non-zero rejection
                payload_len: 0,
                suffix_len: 0,
            },
            &[],
        )
        .await;

        let mut buf = [0u8; 32];
        let err = tokio::time::timeout(Duration::from_secs(2), sess.read(&mut buf))
            .await
            .unwrap()
            .expect_err("rejected openSessionResponse must return io::Error, not Ok(0) EOF");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn mieru_udp_full_recv_buf_recovers_when_next_recv_arrives() {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_sock.connect(srv_addr).await.unwrap();

        let hpw = hash_password(b"udp-pass", b"bob");
        let keys = derive_time_keys(&hpw, unix_now_secs());
        let underlay = UdpUnderlay::from_socket(cli_sock, "bob".to_string(), hpw, 1400);
        let mut sess = underlay.create_session(77, b"open".to_vec()).unwrap();

        let (peer, _, _) = udp_test_recv_seg(&srv_sock, &keys).await;
        udp_test_send_session(
            &srv_sock,
            peer,
            keys[1],
            SessionMeta {
                protocol: PROTO_OPEN_SESSION_RESP,
                timestamp: 0,
                session_id: 77,
                seq: 0,
                status_code: 0,
                payload_len: 0,
                suffix_len: 0,
            },
            &[],
        )
        .await;

        // Send out-of-order seq 2..=10 (skipping seq 1 = next_recv) plus duplicate far-ahead seqs
        for s in 2..=10u32 {
            udp_test_send_data(
                &srv_sock,
                peer,
                keys[1],
                DataAckMeta {
                    protocol: PROTO_DATA_S2C,
                    low_entropy_mode: 0,
                    timestamp: 0,
                    session_id: 77,
                    seq: s,
                    unack_seq: 1,
                    window_size: 64,
                    fragment: 0,
                    prefix_len: 0,
                    payload_len: 0,
                    suffix_len: 0,
                    low_entropy_mask: 0,
                    extracted_payload_len: 0,
                    low_entropy_mask_rotation: 0,
                },
                &[b'A' + (s as u8)],
            )
            .await;
        }
        // Now deliver missing seq 1 (exact next_recv) -> must unlock and drain 1..=10 in order!
        udp_test_send_data(
            &srv_sock,
            peer,
            keys[1],
            DataAckMeta {
                protocol: PROTO_DATA_S2C,
                low_entropy_mode: 0,
                timestamp: 0,
                session_id: 77,
                seq: 1,
                unack_seq: 1,
                window_size: 64,
                fragment: 0,
                prefix_len: 0,
                payload_len: 0,
                suffix_len: 0,
                low_entropy_mask: 0,
                extracted_payload_len: 0,
                low_entropy_mask_rotation: 0,
            },
            &[b'A' + 1],
        )
        .await;

        let mut got = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(2), sess.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        let expected: Vec<u8> = (1..=10u8).map(|s| b'A' + s).collect();
        assert_eq!(&got[..], expected.as_slice());
    }

    #[tokio::test]
    async fn mieru_udp_truncated_remote_close_returns_error_not_eof() {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_sock.connect(srv_addr).await.unwrap();

        let hpw = hash_password(b"udp-pass", b"bob");
        let keys = derive_time_keys(&hpw, unix_now_secs());
        let underlay = UdpUnderlay::from_socket(cli_sock, "bob".to_string(), hpw, 1400);
        let mut sess = underlay.create_session(88, b"open".to_vec()).unwrap();

        let (peer, _, _) = udp_test_recv_seg(&srv_sock, &keys).await;
        udp_test_send_session(
            &srv_sock,
            peer,
            keys[1],
            SessionMeta {
                protocol: PROTO_OPEN_SESSION_RESP,
                timestamp: 0,
                session_id: 88,
                seq: 0,
                status_code: 0,
                payload_len: 0,
                suffix_len: 0,
            },
            &[],
        )
        .await;
        // Skip seq 1 entirely and send closeSessionRequest at seq 2 -> must fail with error, not EOF
        udp_test_send_session(
            &srv_sock,
            peer,
            keys[1],
            SessionMeta {
                protocol: PROTO_CLOSE_SESSION_REQ,
                timestamp: 0,
                session_id: 88,
                seq: 2,
                status_code: 0,
                payload_len: 0,
                suffix_len: 0,
            },
            &[],
        )
        .await;

        let mut buf = [0u8; 32];
        let err = tokio::time::timeout(Duration::from_secs(3), sess.read(&mut buf))
            .await
            .unwrap()
            .expect_err("truncated remote close (missing seq 1) must surface io::Error");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn mieru_udp_cancelled_flush_invalidates_stale_barrier_on_subsequent_write() {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_sock.connect(srv_addr).await.unwrap();

        let hpw = hash_password(b"udp-pass", b"bob");
        let keys = derive_time_keys(&hpw, unix_now_secs());
        let underlay = UdpUnderlay::from_socket(cli_sock, "bob".to_string(), hpw, 1400);
        let mut sess = underlay.create_session(66, b"init".to_vec()).unwrap();

        let (peer, _, _) = udp_test_recv_seg(&srv_sock, &keys).await;
        // Start a flush while openSessionRequest (seq 0) is still unacked, then cancel it
        assert!(
            tokio::time::timeout(Duration::from_millis(20), sess.flush())
                .await
                .is_err()
        );
        // Now write new data (seq 1) — must invalidate the old seq-0 flush barrier!
        sess.write_all(b"after-cancelled-flush").await.unwrap();

        // Acknowledge ONLY seq 0 (openSessionResponse), NOT seq 1 yet
        udp_test_send_session(
            &srv_sock,
            peer,
            keys[1],
            SessionMeta {
                protocol: PROTO_OPEN_SESSION_RESP,
                timestamp: 0,
                session_id: 66,
                seq: 0,
                status_code: 0,
                payload_len: 0,
                suffix_len: 0,
            },
            &[],
        )
        .await;

        // A new flush() MUST still wait for seq 1 (not return Ready immediately from the stale seq-0 barrier!)
        assert!(
            tokio::time::timeout(Duration::from_millis(40), sess.flush())
                .await
                .is_err(),
            "flush must wait for newly written seq 1, not stale cancelled barrier"
        );

        // Receive seq 1 on server and ACK it -> flush() must now complete cleanly
        loop {
            let (_, m, p) = udp_test_recv_seg(&srv_sock, &keys).await;
            if let SegmentMeta::DataAck(d) = m
                && d.protocol == PROTO_DATA_C2S
            {
                assert_eq!(p, b"after-cancelled-flush");
                udp_test_send_data(
                    &srv_sock,
                    peer,
                    keys[1],
                    DataAckMeta {
                        protocol: PROTO_ACK_S2C,
                        low_entropy_mode: 0,
                        timestamp: 0,
                        session_id: 66,
                        seq: 0,
                        unack_seq: d.seq.wrapping_add(1),
                        window_size: 64,
                        fragment: 0,
                        prefix_len: 0,
                        payload_len: 0,
                        suffix_len: 0,
                        low_entropy_mask: 0,
                        extracted_payload_len: 0,
                        low_entropy_mask_rotation: 0,
                    },
                    &[],
                )
                .await;
                break;
            }
        }
        tokio::time::timeout(Duration::from_secs(2), sess.flush())
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn mieru_from_config_accepts_server_ports_ranges_and_round_robins() {
        let cfg_json = r#"{
            "outbounds": [{
                "type": "mieru",
                "tag": "m-udp-sp",
                "server": "203.0.113.10",
                "server_ports": ["10072-10074", "10080"],
                "transport": "UDP",
                "username": "alice",
                "password": "secret"
            }]
        }"#;
        let cfg = awgm_proto::Config::from_json_str(cfg_json).unwrap();
        let ob = MieruOutbound::from_config(&cfg.outbounds[0], DialOptions::default()).unwrap();
        assert_eq!(ob.ports.pick(0), 10072);
        assert_eq!(ob.ports.pick(1), 10073);
        assert_eq!(ob.ports.pick(2), 10074);
        assert_eq!(ob.ports.pick(3), 10080);
        assert_eq!(ob.ports.pick(4), 10072);

        let mixed_json = r#"{
            "outbounds": [{
                "type": "mieru",
                "tag": "m-mixed",
                "server": "203.0.113.10",
                "server_port": 10071,
                "server_ports": ["10072:10073"],
                "transport": "TCP",
                "username": "alice",
                "password": "secret"
            }]
        }"#;
        let mcfg = awgm_proto::Config::from_json_str(mixed_json).unwrap();
        let mob = MieruOutbound::from_config(&mcfg.outbounds[0], DialOptions::default()).unwrap();
        assert_eq!(mob.ports.pick(0), 10071);
        assert_eq!(mob.ports.pick(1), 10072);
        assert_eq!(mob.ports.pick(2), 10073);
        assert_eq!(mob.ports.pick(3), 10071);
    }
}
