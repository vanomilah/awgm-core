use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use md5::Md5;
use portable_atomic::AtomicU64;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::{self, OwnedPermit};
use tokio::sync::{Mutex, Notify, oneshot};

use awgm_crypto::random_bytes;
use awgm_proto::config::{OutboundConfig, TlsConfig};
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, dial_tcp_stream, parse_duration_opt};
use crate::transport::{StreamSecurity, StreamTransport};
use crate::uot::{UOT_V2_MAGIC_HOST, UotV2PacketStream, encode_uot_v2_request_header};

// ---- AnyTLS v2 wire command constants (`anytls/anytls-go`) ----
const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const MAX_ANYTLS_PSH_CHUNK: usize = 16_384;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 30;
const MAX_PADDING_STOP: u32 = 64;
const MAX_PADDING_RULES: usize = 64;
const MAX_PADDING_ACTIONS_PER_RULE: usize = 16;
const MAX_WASTE_BYTES_PER_BATCH: usize = 65_536;
const STREAM_RX_CHANNEL_CAP: usize = 256;
const STREAM_RX_DELIVERY_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_PADDING_SCHEME: &str = "\
stop=8\n\
0=30-30\n\
1=100-400\n\
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
3=9-9,500-1000\n\
4=500-1000\n\
5=500-1000\n\
6=500-1000\n\
7=500-1000";

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn rand_range(min: usize, max: usize) -> usize {
    if max <= min {
        return min;
    }
    let mut b = [0u8; 4];
    let _ = random_bytes(&mut b);
    let span = (max - min).saturating_add(1);
    min + (u32::from_be_bytes(b) as usize) % span
}

#[derive(Debug, Clone)]
enum PadAction {
    Size(usize, usize),
    CheckMark,
}

#[derive(Debug, Clone)]
struct PaddingScheme {
    stop: u32,
    rules: HashMap<u32, Vec<PadAction>>,
    md5_hex: String,
}

impl PaddingScheme {
    fn parse(raw: &str) -> Self {
        let mut stop = 0u32;
        let mut rules: HashMap<u32, Vec<PadAction>> = HashMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("stop") {
                if let Ok(n) = val.parse::<u32>() {
                    stop = n.min(MAX_PADDING_STOP);
                }
                continue;
            }
            if rules.len() >= MAX_PADDING_RULES {
                continue;
            }
            if let Ok(idx) = key.parse::<u32>()
                && idx <= MAX_PADDING_STOP
            {
                let mut actions = Vec::new();
                for token in val.split(',').take(MAX_PADDING_ACTIONS_PER_RULE) {
                    let t = token.trim();
                    if t.eq_ignore_ascii_case("c") {
                        actions.push(PadAction::CheckMark);
                    } else if let Some((lo_s, hi_s)) = t.split_once('-') {
                        if let (Ok(lo), Ok(hi)) =
                            (lo_s.trim().parse::<usize>(), hi_s.trim().parse::<usize>())
                        {
                            let (a, b) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                            actions.push(PadAction::Size(a.min(16_384), b.min(16_384)));
                        }
                    } else if let Ok(exact) = t.parse::<usize>() {
                        let clamped = exact.min(16_384);
                        actions.push(PadAction::Size(clamped, clamped));
                    }
                }
                if !actions.is_empty() {
                    rules.insert(idx, actions);
                }
            }
        }
        let md5_hex = hex::encode(Md5::digest(raw.as_bytes()));
        Self {
            stop,
            rules,
            md5_hex,
        }
    }

    fn padding0_len(&self) -> usize {
        if let Some(actions) = self.rules.get(&0) {
            for a in actions {
                if let PadAction::Size(lo, hi) = *a {
                    return rand_range(lo, hi);
                }
            }
        }
        30
    }

    fn sizes_for_pkt(&self, pkt_idx: u32) -> Option<Vec<Option<usize>>> {
        if pkt_idx == 0 || pkt_idx >= self.stop {
            return None;
        }
        let actions = self.rules.get(&pkt_idx)?;
        let mut out = Vec::with_capacity(actions.len());
        for a in actions {
            match *a {
                PadAction::CheckMark => out.push(None),
                PadAction::Size(lo, hi) => out.push(Some(rand_range(lo, hi))),
            }
        }
        Some(out)
    }
}

/// Pure-Rust AnyTLS v2 multiplexed TLS outbound matching `anytls/anytls-go` and `sing-box`,
/// with SHA-256 auth, configurable/server-updatable padding schemes, session pooling, UoT v2 UDP,
/// and `detour` chaining.
pub struct AnytlsOutbound {
    tag: String,
    server: TargetAddr,
    password_sha256: [u8; 32],
    security: StreamSecurity,
    padding_scheme: Arc<RwLock<PaddingScheme>>,
    idle_timeout_secs: u64,
    min_idle_session: usize,
    dial_opts: DialOptions,
    sessions: Mutex<Vec<Arc<AnyTlsSession>>>,
    net_epoch: AtomicU32,
}

impl AnytlsOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("anytls '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .filter(|&p| p != 0)
            .ok_or_else(|| anyhow::anyhow!("anytls '{}' missing server_port", cfg.tag))?;
        let password = cfg
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("anytls '{}' missing password", cfg.tag))?;

        let mut password_sha256 = [0u8; 32];
        password_sha256.copy_from_slice(&Sha256::digest(password.as_bytes()));

        // AnyTLS always runs over TLS unless explicitly configured with `tls.enabled: false`.
        let effective_tls = match &cfg.tls {
            Some(t) => t.clone(),
            None => TlsConfig {
                enabled: true,
                server_name: Some(host.to_string()),
                ..Default::default()
            },
        };
        let security =
            StreamSecurity::from_config(Some(&effective_tls), host, &StreamTransport::None)
                .with_context(|| format!("anytls '{}' TLS config invalid", cfg.tag))?;

        let raw_scheme = if cfg.padding_scheme.is_empty() {
            DEFAULT_PADDING_SCHEME.to_string()
        } else {
            cfg.padding_scheme.join("\n")
        };
        let padding_scheme = Arc::new(RwLock::new(PaddingScheme::parse(&raw_scheme)));

        let idle_timeout_secs = parse_duration_opt(
            cfg.idle_session_timeout.as_deref(),
            Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
        )
        .as_secs()
        .max(5);
        let min_idle_session = cfg.min_idle_session.unwrap_or(0).min(8);

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            password_sha256,
            security,
            padding_scheme,
            idle_timeout_secs,
            min_idle_session,
            dial_opts,
            sessions: Mutex::new(Vec::new()),
            net_epoch: AtomicU32::new(0),
        })
    }

    async fn get_or_open_session(&self) -> Result<Arc<AnyTlsSession>> {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        {
            let now = unix_now_secs();
            let mut pool = self.sessions.lock().await;

            let max_idle_keep = self.min_idle_session.max(1);
            let mut idle_kept = 0usize;
            pool.retain(|s| {
                if !s.is_pool_eligible() || s.epoch != dial_epoch {
                    return false;
                }
                if s.active_streams() == 0 {
                    // Always evict expired idle sessions (stale NAT/server state),
                    // and cap surplus unexpired idle sessions to `min_idle_session.max(1)`.
                    if now.saturating_sub(s.last_active_secs()) > self.idle_timeout_secs
                        || idle_kept >= max_idle_keep
                    {
                        return false;
                    }
                    idle_kept += 1;
                }
                true
            });

            // Prefer an existing alive session with spare capacity (up to 64 concurrent streams/session)
            if let Some(sess) = pool
                .iter()
                .filter(|s| s.active_streams() < 64)
                .min_by_key(|s| s.active_streams())
                .cloned()
            {
                return Ok(sess);
            }
        }

        // Dial outside the pool lock so a cyclic `domain_resolver` detour or slow TLS handshake
        // cannot self-deadlock or block sibling callers waiting for an active session.
        let tcp = dial_tcp_stream(&self.server, &self.dial_opts)
            .await
            .with_context(|| format!("anytls '{}' dial server {}", self.tag, self.server))?;
        let label = format!("anytls '{}'", self.tag);
        let tls_stream = self
            .security
            .wrap_stream_with_resolver(
                tcp,
                Some(&self.dial_opts),
                self.dial_opts.connect_timeout,
                &label,
            )
            .await?;

        let sess = AnyTlsSession::from_stream_with_epoch(
            tls_stream,
            self.password_sha256,
            Arc::clone(&self.padding_scheme),
            dial_epoch,
        );
        let mut pool = self.sessions.lock().await;
        let cur_epoch = self.net_epoch.load(Ordering::Acquire);
        pool.retain(|s| s.is_pool_eligible() && s.epoch == cur_epoch);
        if cur_epoch == dial_epoch {
            pool.push(Arc::clone(&sess));
        }
        Ok(sess)
    }

    async fn open_logical_stream(&self, target: &TargetAddr) -> Result<AnyTlsStream> {
        let mut dst_wire = Vec::with_capacity(64);
        target.encode_socks5(&mut dst_wire)?;

        let mut last_err = None;
        for attempt in 0..2 {
            let sess = self.get_or_open_session().await?;
            match sess
                .open_stream(&dst_wire, self.dial_opts.connect_timeout)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(e) => {
                    // Evict from pool for future dials without killing healthy sibling streams.
                    sess.evict_from_pool();
                    last_err = Some(e);
                    if attempt == 0 {
                        continue;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("anytls '{}' open stream failed", self.tag)))
    }
}

impl Outbound for AnytlsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "AnyTLS"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn udp_multiplexes_targets(&self) -> bool {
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
            let stream = self.open_logical_stream(target).await?;
            Ok(Box::new(stream) as ProxyStream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let uot_target = TargetAddr::Domain(UOT_V2_MAGIC_HOST.to_string(), 0);
            let mut stream: ProxyStream = Box::new(self.open_logical_stream(&uot_target).await?);
            let mut req_hdr = Vec::with_capacity(8);
            encode_uot_v2_request_header(&mut req_hdr)?;
            tokio::time::timeout(self.dial_opts.connect_timeout, async {
                stream.write_all(&req_hdr).await?;
                stream.flush().await
            })
            .await
            .context("anytls UoT v2 header timeout")??;
            Ok(Box::new(UotV2PacketStream::from_stream(stream)) as Box<dyn PacketStream>)
        })
    }
}

// ---- AnyTLS Session Multiplexer ----

enum AnyTlsOutMsg {
    Frame {
        cmd: u8,
        sid: u32,
        data: Vec<u8>,
    },
    /// Atomically send CMD_SYN(sid) + CMD_PSH(sid, dst_wire) in one flush and notify caller
    /// once the write completes so stale pooled sessions fail immediately and trigger retry.
    OpenStream {
        sid: u32,
        dst_wire: Vec<u8>,
        written: oneshot::Sender<io::Result<()>>,
    },
    Flush(oneshot::Sender<()>),
}

struct StreamCloseState {
    fin: AtomicBool,
    err: std::sync::Mutex<Option<io::Error>>,
}

impl StreamCloseState {
    fn new() -> Self {
        Self {
            fin: AtomicBool::new(false),
            err: std::sync::Mutex::new(None),
        }
    }
}

#[derive(Clone)]
struct StreamEntry {
    tx: mpsc::Sender<Vec<u8>>,
    close: Arc<StreamCloseState>,
}

type StreamTable = Arc<RwLock<HashMap<u32, StreamEntry>>>;

/// RAII registration guard making `AnyTlsSession::open_stream` cancel-safe under outer timeouts.
struct AnyTlsRegGuard {
    streams: StreamTable,
    writer_tx: mpsc::Sender<AnyTlsOutMsg>,
    sid: u32,
    open_sent: bool,
    armed: bool,
}

impl Drop for AnyTlsRegGuard {
    fn drop(&mut self) {
        if self.armed {
            self.streams
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.sid);
            if self.open_sent {
                let _ = self.writer_tx.try_send(AnyTlsOutMsg::Frame {
                    cmd: CMD_FIN,
                    sid: self.sid,
                    data: Vec::new(),
                });
            }
        }
    }
}

struct AnyTlsSession {
    epoch: u32,
    writer_tx: mpsc::Sender<AnyTlsOutMsg>,
    streams: StreamTable,
    next_sid: AtomicU32,
    alive: Arc<AtomicBool>,
    evicted: AtomicBool,
    last_active: Arc<AtomicU64>,
    stop_writer: Arc<Notify>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl Drop for AnyTlsSession {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        self.stop_writer.notify_one();
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl AnyTlsSession {
    #[cfg(test)]
    fn from_stream<S>(
        stream: S,
        password_sha256: [u8; 32],
        padding_scheme: Arc<RwLock<PaddingScheme>>,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_stream_with_epoch(stream, password_sha256, padding_scheme, 0)
    }

    fn from_stream_with_epoch<S>(
        stream: S,
        password_sha256: [u8; 32],
        padding_scheme: Arc<RwLock<PaddingScheme>>,
        epoch: u32,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (rx, tx) = tokio::io::split(stream);
        let (writer_tx, writer_rx) = mpsc::channel::<AnyTlsOutMsg>(512);
        let streams: StreamTable = Arc::new(RwLock::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let last_active = Arc::new(AtomicU64::new(unix_now_secs()));
        let stop_writer = Arc::new(Notify::new());

        let writer_task = tokio::spawn(run_anytls_writer(
            tx,
            writer_rx,
            password_sha256,
            Arc::clone(&padding_scheme),
            Arc::clone(&alive),
            Arc::clone(&last_active),
            Arc::clone(&stop_writer),
        ));

        let reader_task = tokio::spawn(run_anytls_reader(
            rx,
            writer_tx.clone(),
            Arc::clone(&streams),
            padding_scheme,
            Arc::clone(&alive),
            Arc::clone(&last_active),
            Arc::clone(&stop_writer),
        ));

        Arc::new(Self {
            epoch,
            writer_tx,
            streams,
            next_sid: AtomicU32::new(1),
            alive,
            evicted: AtomicBool::new(false),
            last_active,
            stop_writer,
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

    fn evict_from_pool(&self) {
        self.evicted.store(true, Ordering::Release);
    }

    fn active_streams(&self) -> usize {
        self.streams.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn last_active_secs(&self) -> u64 {
        self.last_active.load(Ordering::Relaxed)
    }

    async fn open_stream(
        self: &Arc<Self>,
        dst_wire: &[u8],
        write_timeout: Duration,
    ) -> Result<AnyTlsStream> {
        if !self.is_alive() {
            bail!("AnyTLS session is closed");
        }
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        if sid == 0 {
            self.evict_from_pool();
            bail!("AnyTLS stream ID wraparound");
        }
        let (tx, rx) = mpsc::channel::<Vec<u8>>(STREAM_RX_CHANNEL_CAP);
        let close = Arc::new(StreamCloseState::new());
        self.streams
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                sid,
                StreamEntry {
                    tx,
                    close: Arc::clone(&close),
                },
            );

        let mut reg_guard = AnyTlsRegGuard {
            streams: Arc::clone(&self.streams),
            writer_tx: self.writer_tx.clone(),
            sid,
            open_sent: false,
            armed: true,
        };

        let deadline = tokio::time::Instant::now() + write_timeout;
        let (written_tx, written_rx) = oneshot::channel();
        match tokio::time::timeout_at(
            deadline,
            self.writer_tx.send(AnyTlsOutMsg::OpenStream {
                sid,
                dst_wire: dst_wire.to_vec(),
                written: written_tx,
            }),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => bail!("AnyTLS session writer closed"),
            Err(_) => bail!("AnyTLS open stream queue timeout"),
        }
        reg_guard.open_sent = true;

        match tokio::time::timeout_at(deadline, written_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => {
                bail!("AnyTLS session write failed on open stream: {e}");
            }
            Ok(Err(_)) => {
                bail!("AnyTLS session closed while opening stream");
            }
            Err(_) => {
                bail!("AnyTLS open stream write timeout");
            }
        }

        reg_guard.armed = false;
        Ok(AnyTlsStream {
            session: Arc::clone(self),
            sid,
            rx,
            close,
            rx_buf: Vec::new(),
            rx_pos: 0,
            rx_eof: false,
            fin_sent: false,
            reserve_fut: None,
            flush_rx: None,
        })
    }
}

fn encode_frame(out: &mut Vec<u8>, cmd: u8, sid: u32, data: &[u8]) {
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

async fn write_shaped_batch<W: AsyncWrite + Unpin>(
    tx: &mut W,
    wire: &mut Vec<u8>,
    pkt_counter: &mut u32,
    padding_scheme: &RwLock<PaddingScheme>,
) -> io::Result<()> {
    *pkt_counter = pkt_counter.saturating_add(1);
    let plan = {
        let scheme = padding_scheme.read().unwrap_or_else(|e| e.into_inner());
        scheme.sizes_for_pkt(*pkt_counter)
    };

    let Some(steps) = plan else {
        tx.write_all(wire).await?;
        tx.flush().await?;
        wire.clear();
        return Ok(());
    };

    let mut pos = 0usize;
    let mut waste_emitted = 0usize;
    for step in steps {
        match step {
            None => {
                // `c` check-mark: stop splitting once all real data has been emitted
                if pos >= wire.len() {
                    break;
                }
            }
            Some(target_len) => {
                let rem = wire.len().saturating_sub(pos);
                if rem > target_len {
                    tx.write_all(&wire[pos..pos + target_len]).await?;
                    tx.flush().await?;
                    pos += target_len;
                } else {
                    let mut chunk = Vec::with_capacity(target_len.max(rem));
                    if rem > 0 {
                        chunk.extend_from_slice(&wire[pos..]);
                        pos = wire.len();
                    }
                    let pad_need = target_len
                        .saturating_sub(chunk.len())
                        .min(MAX_WASTE_BYTES_PER_BATCH.saturating_sub(waste_emitted));
                    if pad_need > 7 {
                        let waste_data_len = pad_need - 7;
                        chunk.push(CMD_WASTE);
                        chunk.extend_from_slice(&0u32.to_be_bytes());
                        chunk.extend_from_slice(&(waste_data_len as u16).to_be_bytes());
                        chunk.resize(chunk.len() + waste_data_len, 0u8);
                        waste_emitted = waste_emitted.saturating_add(pad_need);
                    }
                    if !chunk.is_empty() {
                        tx.write_all(&chunk).await?;
                        tx.flush().await?;
                    }
                }
            }
        }
    }
    if pos < wire.len() {
        tx.write_all(&wire[pos..]).await?;
        tx.flush().await?;
    }
    wire.clear();
    Ok(())
}

async fn run_anytls_writer<W: AsyncWrite + Unpin>(
    mut tx: W,
    mut rx: mpsc::Receiver<AnyTlsOutMsg>,
    password_sha256: [u8; 32],
    padding_scheme: Arc<RwLock<PaddingScheme>>,
    alive: Arc<AtomicBool>,
    last_active: Arc<AtomicU64>,
    stop: Arc<Notify>,
) {
    let mut handshake_sent = false;
    let mut pkt_counter = 0u32;
    let mut wire = Vec::with_capacity(4096);

    loop {
        let msg = tokio::select! {
            _ = stop.notified() => break,
            m = rx.recv() => match m {
                Some(m) => m,
                None => break,
            }
        };

        if !handshake_sent {
            let (pad0_len, md5_hex) = {
                let sc = padding_scheme.read().unwrap_or_else(|e| e.into_inner());
                (sc.padding0_len(), sc.md5_hex.clone())
            };
            wire.extend_from_slice(&password_sha256);
            wire.extend_from_slice(&(pad0_len as u16).to_be_bytes());
            wire.resize(wire.len() + pad0_len, 0u8);
            let settings = format!("v=2\nclient=awgm-core/0.1\npadding-md5={md5_hex}\n");
            encode_frame(&mut wire, CMD_SETTINGS, 0, settings.as_bytes());
            handshake_sent = true;
        }

        let mut open_ack = None;
        let mut flush_done = None;
        match msg {
            AnyTlsOutMsg::OpenStream {
                sid,
                dst_wire,
                written,
            } => {
                encode_frame(&mut wire, CMD_SYN, sid, &[]);
                encode_frame(&mut wire, CMD_PSH, sid, &dst_wire);
                open_ack = Some(written);
            }
            AnyTlsOutMsg::Frame { cmd, sid, data } => {
                if data.len() <= u16::MAX as usize {
                    encode_frame(&mut wire, cmd, sid, &data);
                } else {
                    for chunk in data.chunks(MAX_ANYTLS_PSH_CHUNK) {
                        encode_frame(&mut wire, cmd, sid, chunk);
                    }
                }
            }
            AnyTlsOutMsg::Flush(done) => {
                flush_done = Some(done);
            }
        }

        const ANYTLS_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
        let write_op = async {
            if !wire.is_empty() {
                write_shaped_batch(&mut tx, &mut wire, &mut pkt_counter, &padding_scheme).await
            } else {
                tx.flush().await
            }
        };
        let res = tokio::select! {
            biased;
            _ = stop.notified() => break,
            timed = tokio::time::timeout(ANYTLS_WRITE_TIMEOUT, write_op) => {
                match timed {
                    Ok(r) => r,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "AnyTLS session write timed out",
                    )),
                }
            }
        };

        match res {
            Ok(()) => {
                last_active.store(unix_now_secs(), Ordering::Relaxed);
                if let Some(ack) = open_ack {
                    let _ = ack.send(Ok(()));
                }
                if let Some(done) = flush_done {
                    let _ = done.send(());
                }
            }
            Err(e) => {
                if let Some(ack) = open_ack {
                    let _ = ack.send(Err(e));
                }
                break;
            }
        }
    }

    alive.store(false, Ordering::Release);
    let _ = tokio::time::timeout(Duration::from_secs(2), tx.shutdown()).await;
}

async fn run_anytls_reader<R: AsyncRead + Unpin>(
    mut rx: R,
    writer_tx: mpsc::Sender<AnyTlsOutMsg>,
    streams: StreamTable,
    padding_scheme: Arc<RwLock<PaddingScheme>>,
    alive: Arc<AtomicBool>,
    last_active: Arc<AtomicU64>,
    stop_writer: Arc<Notify>,
) {
    let mut hdr = [0u8; 7];
    loop {
        if rx.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let cmd = hdr[0];
        let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;

        let mut data = vec![0u8; len];
        if len > 0 && rx.read_exact(&mut data).await.is_err() {
            break;
        }
        last_active.store(unix_now_secs(), Ordering::Relaxed);

        match cmd {
            CMD_WASTE | CMD_HEART_RESPONSE => {}
            CMD_PSH => {
                let target = streams
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&sid)
                    .cloned();
                match target {
                    Some(entry) if !data.is_empty() => {
                        // Avoid head-of-line blocking sibling streams & heartbeats: try non-blocking
                        // delivery first, then allow a bounded backpressure window before evicting
                        // only the stalled stream with `CMD_FIN(sid)`.
                        match entry.tx.try_send(data) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                streams
                                    .write()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&sid);
                                let _ = writer_tx.try_send(AnyTlsOutMsg::Frame {
                                    cmd: CMD_FIN,
                                    sid,
                                    data: Vec::new(),
                                });
                            }
                            Err(mpsc::error::TrySendError::Full(item)) => {
                                match tokio::time::timeout(
                                    STREAM_RX_DELIVERY_TIMEOUT,
                                    entry.tx.send(item),
                                )
                                .await
                                {
                                    Ok(Ok(())) => {}
                                    _ => {
                                        log::debug!(
                                            "AnyTLS stream {sid} stalled reader > {:?}; closing stream to protect session",
                                            STREAM_RX_DELIVERY_TIMEOUT
                                        );
                                        streams
                                            .write()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .remove(&sid);
                                        let _ = writer_tx.try_send(AnyTlsOutMsg::Frame {
                                            cmd: CMD_FIN,
                                            sid,
                                            data: Vec::new(),
                                        });
                                    }
                                }
                            }
                        }
                    }
                    Some(_) => {}
                    None => {
                        // Re-notify server if a prior best-effort CMD_FIN was dropped under load
                        let _ = writer_tx.try_send(AnyTlsOutMsg::Frame {
                            cmd: CMD_FIN,
                            sid,
                            data: Vec::new(),
                        });
                    }
                }
            }
            CMD_FIN => {
                let entry = streams
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&sid);
                if let Some(entry) = entry {
                    // Record clean FIN out-of-band before dropping `entry.tx` so even a full
                    // 256-slot RX channel never loses EOF or blocks the session reader loop.
                    entry.close.fin.store(true, Ordering::Release);
                }
            }
            CMD_SYNACK => {
                if !data.is_empty() {
                    let msg = String::from_utf8_lossy(&data).into_owned();
                    let entry = streams
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&sid);
                    if let Some(entry) = entry {
                        let mut guard = entry.close.err.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.is_none() {
                            *guard = Some(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!("AnyTLS remote dial error: {msg}"),
                            ));
                        }
                    }
                }
            }
            CMD_HEART_REQUEST => {
                let _ = writer_tx.try_send(AnyTlsOutMsg::Frame {
                    cmd: CMD_HEART_RESPONSE,
                    sid: 0,
                    data: Vec::new(),
                });
            }
            CMD_UPDATE_PADDING_SCHEME => {
                if let Ok(text) = std::str::from_utf8(&data) {
                    let updated = PaddingScheme::parse(text);
                    *padding_scheme.write().unwrap_or_else(|e| e.into_inner()) = updated;
                }
            }
            CMD_SERVER_SETTINGS => {
                log::debug!(
                    "AnyTLS server settings: {}",
                    String::from_utf8_lossy(&data).trim()
                );
            }
            CMD_ALERT => {
                log::warn!("AnyTLS server alert: {}", String::from_utf8_lossy(&data));
                break;
            }
            other => {
                log::debug!("AnyTLS ignoring unknown frame cmd={other}");
            }
        }
    }

    alive.store(false, Ordering::Release);
    stop_writer.notify_one();
    streams.write().unwrap_or_else(|e| e.into_inner()).clear();
}

type ReserveOutFut = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<OwnedPermit<AnyTlsOutMsg>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

struct AnyTlsStream {
    session: Arc<AnyTlsSession>,
    sid: u32,
    rx: mpsc::Receiver<Vec<u8>>,
    close: Arc<StreamCloseState>,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    rx_eof: bool,
    fin_sent: bool,
    reserve_fut: Option<ReserveOutFut>,
    flush_rx: Option<oneshot::Receiver<()>>,
}

impl AnyTlsStream {
    fn poll_writer_permit(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<OwnedPermit<AnyTlsOutMsg>>> {
        if self.reserve_fut.is_none() {
            match self.session.writer_tx.clone().try_reserve_owned() {
                Ok(permit) => return Poll::Ready(Ok(permit)),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "AnyTLS session writer closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.reserve_fut =
                        Some(Box::pin(self.session.writer_tx.clone().reserve_owned()));
                }
            }
        }
        let fut = self.reserve_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.reserve_fut = None;
                Poll::Ready(Ok(permit))
            }
            Poll::Ready(Err(_)) => {
                self.reserve_fut = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "AnyTLS session writer closed",
                )))
            }
        }
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.session
            .streams
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.sid);
        if !self.fin_sent {
            self.fin_sent = true;
            let _ = self.session.writer_tx.try_send(AnyTlsOutMsg::Frame {
                cmd: CMD_FIN,
                sid: self.sid,
                data: Vec::new(),
            });
        }
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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

        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                if let Some(err) = this
                    .close
                    .err
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    return Poll::Ready(Err(err));
                }
                if this.close.fin.load(Ordering::Acquire) {
                    this.rx_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "AnyTLS session closed before CMD_FIN",
                )))
            }
            Poll::Ready(Some(chunk)) => {
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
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

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.fin_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream write half closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.session.is_alive() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
            )));
        }
        let take = buf.len().min(MAX_ANYTLS_PSH_CHUNK);
        match this.poll_writer_permit(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(permit)) => {
                permit.send(AnyTlsOutMsg::Frame {
                    cmd: CMD_PSH,
                    sid: this.sid,
                    data: buf[..take].to_vec(),
                });
                this.flush_rx = None;
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.session.is_alive() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
            )));
        }
        if this.flush_rx.is_none() {
            let permit = match this.poll_writer_permit(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(p)) => p,
            };
            let (tx, rx) = oneshot::channel();
            permit.send(AnyTlsOutMsg::Flush(tx));
            this.flush_rx = Some(rx);
        }
        let rx = this.flush_rx.as_mut().unwrap();
        match Pin::new(rx).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.flush_rx = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.flush_rx = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "AnyTLS flush cancelled",
                )))
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.fin_sent {
            match this.poll_writer_permit(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => {
                    this.fin_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(permit)) => {
                    permit.send(AnyTlsOutMsg::Frame {
                        cmd: CMD_FIN,
                        sid: this.sid,
                        data: Vec::new(),
                    });
                    this.fin_sent = true;
                    this.flush_rx = None;
                }
            }
        }
        self.poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn anytls_session_auth_mux_heartbeat_and_synack_error() {
        let (mut srv, cli) = tokio::io::duplex(65_536);
        let mut pw_hash = [0u8; 32];
        pw_hash.copy_from_slice(&Sha256::digest(b"my-pass"));
        let scheme = Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=8-8")));
        let sess = AnyTlsSession::from_stream(cli, pw_hash, scheme);

        let srv_task = tokio::spawn(async move {
            // 1. Read auth header: 32B SHA256(pw) + u16 pad0_len + pad0
            let mut got_hash = [0u8; 32];
            srv.read_exact(&mut got_hash).await.unwrap();
            assert_eq!(got_hash, pw_hash);
            let mut plen_b = [0u8; 2];
            srv.read_exact(&mut plen_b).await.unwrap();
            let plen = u16::from_be_bytes(plen_b) as usize;
            assert_eq!(plen, 8);
            let mut pad0 = vec![0u8; plen];
            srv.read_exact(&mut pad0).await.unwrap();

            let mut saw_settings = false;
            let mut saw_syn1 = false;
            let mut saw_fin1 = false;
            let mut saw_syn2 = false;
            let mut stream_data = Vec::new();
            let mut got_heart_resp = false;

            // Trigger heartbeat request from server side
            let mut hb = Vec::new();
            encode_frame(&mut hb, CMD_HEART_REQUEST, 0, &[]);
            srv.write_all(&hb).await.unwrap();
            srv.flush().await.unwrap();

            loop {
                let mut hdr = [0u8; 7];
                if srv.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut data = vec![0u8; len];
                if len > 0 {
                    srv.read_exact(&mut data).await.unwrap();
                }
                match cmd {
                    CMD_WASTE => {}
                    CMD_SETTINGS => {
                        let s = std::str::from_utf8(&data).unwrap();
                        assert!(s.contains("v=2"));
                        assert!(s.contains("padding-md5="));
                        saw_settings = true;
                    }
                    CMD_SYN if sid == 1 => {
                        assert!(data.is_empty());
                        saw_syn1 = true;
                        let mut ack = Vec::new();
                        encode_frame(&mut ack, CMD_SYNACK, sid, &[]);
                        srv.write_all(&ack).await.unwrap();
                        srv.flush().await.unwrap();
                    }
                    CMD_SYN if sid == 2 => {
                        assert!(data.is_empty());
                        saw_syn2 = true;
                        let mut nack = Vec::new();
                        encode_frame(&mut nack, CMD_SYNACK, sid, b"dial refused");
                        srv.write_all(&nack).await.unwrap();
                        srv.flush().await.unwrap();
                    }
                    CMD_PSH if sid == 1 => {
                        stream_data.extend_from_slice(&data);
                        if stream_data.ends_with(b"HELLO-ANYTLS") {
                            let mut rep = Vec::new();
                            encode_frame(&mut rep, CMD_PSH, 1, b"WORLD-ANYTLS");
                            encode_frame(&mut rep, CMD_FIN, 1, &[]);
                            srv.write_all(&rep).await.unwrap();
                            srv.flush().await.unwrap();
                        }
                    }
                    CMD_HEART_RESPONSE => {
                        got_heart_resp = true;
                    }
                    CMD_FIN if sid == 1 => {
                        saw_fin1 = true;
                    }
                    CMD_FIN if sid == 2 && saw_fin1 && saw_syn2 && got_heart_resp => {
                        break;
                    }
                    _ => {}
                }
            }
            assert!(saw_settings && saw_syn1 && saw_fin1 && saw_syn2 && got_heart_resp);
            let (dst, consumed) = TargetAddr::decode_socks5_slice(&stream_data).unwrap();
            assert_eq!(dst, TargetAddr::from_host_port("example.com", 443));
            assert_eq!(&stream_data[consumed..], b"HELLO-ANYTLS");
        });

        let mut dst_wire = Vec::new();
        TargetAddr::from_host_port("example.com", 443)
            .encode_socks5(&mut dst_wire)
            .unwrap();
        let mut s1 = sess
            .open_stream(&dst_wire, Duration::from_secs(5))
            .await
            .unwrap();
        s1.write_all(b"HELLO-ANYTLS").await.unwrap();
        s1.flush().await.unwrap();

        let mut got = Vec::new();
        s1.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"WORLD-ANYTLS");
        drop(s1);

        // Stream 2 receives a non-empty CMD_SYNACK error payload -> must surface as io::Error
        let mut s2 = sess
            .open_stream(&dst_wire, Duration::from_secs(5))
            .await
            .unwrap();
        let mut buf2 = [0u8; 32];
        let err = s2.read(&mut buf2).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        drop(s2);

        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn anytls_padding_scheme_shaping_bounds_and_stale_session_error() {
        // 1. PaddingScheme clamps hostile stop/actions and emits valid CMD_WASTE frames
        let huge = format!("stop=9999\n1={}", vec!["16384-16384"; 100].join(","));
        let parsed = PaddingScheme::parse(&huge);
        assert_eq!(parsed.stop, MAX_PADDING_STOP);
        assert_eq!(parsed.rules[&1].len(), MAX_PADDING_ACTIONS_PER_RULE);

        let scheme = RwLock::new(PaddingScheme::parse("stop=3\n1=64-64,c,32-32"));
        let mut wire = Vec::new();
        encode_frame(&mut wire, CMD_PSH, 1, b"abc");
        let mut out = Vec::new();
        let mut pkt_counter = 0u32;
        write_shaped_batch(&mut out, &mut wire, &mut pkt_counter, &scheme)
            .await
            .unwrap();
        assert_eq!(pkt_counter, 1);
        // Should contain the original CMD_PSH(3 bytes => 10 wire bytes) + CMD_WASTE padding up to 64B,
        // and stop at `c` check-mark since wire was exhausted!
        assert_eq!(out.len(), 64);
        assert_eq!(out[0], CMD_PSH);
        assert_eq!(out[10], CMD_WASTE);

        // 2. Stale session with closed peer must fail `open_stream` promptly (enabling retry)
        let (srv, cli) = tokio::io::duplex(1024);
        drop(srv);
        let mut pw_hash = [0u8; 32];
        pw_hash.copy_from_slice(&Sha256::digest(b"pw"));
        let sess = AnyTlsSession::from_stream(
            cli,
            pw_hash,
            Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=0-0"))),
        );
        let res = sess
            .open_stream(b"\x01\x7f\x00\x00\x01\x00\x50", Duration::from_secs(2))
            .await;
        assert!(res.is_err(), "stale closed session must fail open_stream");
        assert_eq!(sess.active_streams(), 0);

        // 3. Abrupt server session close without CMD_FIN must return ConnectionReset, not clean EOF
        let (mut srv2, cli2) = tokio::io::duplex(4096);
        let sess2 = AnyTlsSession::from_stream(
            cli2,
            pw_hash,
            Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=0-0"))),
        );
        let mut s_abrupt = sess2
            .open_stream(b"\x01\x7f\x00\x00\x01\x00\x50", Duration::from_secs(2))
            .await
            .unwrap();
        // Send one data chunk then abruptly drop `srv2` without sending CMD_FIN
        let mut part = Vec::new();
        encode_frame(&mut part, CMD_PSH, 1, b"PARTIAL");
        srv2.write_all(&part).await.unwrap();
        srv2.flush().await.unwrap();
        drop(srv2);

        let mut got = [0u8; 7];
        s_abrupt.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"PARTIAL");
        let mut tail = [0u8; 8];
        let err = s_abrupt.read(&mut tail).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

        // 4. Full RX channel burst (256 PSH + FIN) must still yield clean EOF after draining,
        // and write after shutdown must fail with BrokenPipe.
        let (mut srv3, cli3) = tokio::io::duplex(262_144);
        let sess3 = AnyTlsSession::from_stream(
            cli3,
            pw_hash,
            Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=0-0"))),
        );
        let mut s_burst = sess3
            .open_stream(b"\x01\x7f\x00\x00\x01\x00\x50", Duration::from_secs(2))
            .await
            .unwrap();
        let mut burst = Vec::new();
        for _ in 0..STREAM_RX_CHANNEL_CAP {
            encode_frame(&mut burst, CMD_PSH, 1, b"X");
        }
        encode_frame(&mut burst, CMD_FIN, 1, &[]);
        srv3.write_all(&burst).await.unwrap();
        srv3.flush().await.unwrap();
        // Give reader_loop time to fill all 256 channel slots and process CMD_FIN before reading
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut drained = Vec::new();
        s_burst.read_to_end(&mut drained).await.unwrap();
        assert_eq!(drained.len(), STREAM_RX_CHANNEL_CAP);
        assert!(drained.iter().all(|&b| b == b'X'));

        s_burst.shutdown().await.unwrap();
        let werr = s_burst.write_all(b"LATE").await.unwrap_err();
        assert_eq!(werr.kind(), io::ErrorKind::BrokenPipe);

        // 5. Full writer_tx queue on a wedged session must honor write_timeout and clean up sid
        let (_srv4, cli4) = tokio::io::duplex(64);
        let sess4 = AnyTlsSession::from_stream(
            cli4,
            pw_hash,
            Arc::new(RwLock::new(PaddingScheme::parse("stop=0\n0=0-0"))),
        );
        // Saturate underlying duplex + 512-slot writer_tx channel without draining _srv4
        while sess4
            .writer_tx
            .try_send(AnyTlsOutMsg::Frame {
                cmd: CMD_WASTE,
                sid: 0,
                data: vec![0u8; 64],
            })
            .is_ok()
        {}
        let res = sess4
            .open_stream(b"\x01\x7f\x00\x00\x01\x00\x50", Duration::from_millis(50))
            .await;
        assert!(res.is_err(), "wedged writer_tx queue must time out cleanly");
        assert_eq!(sess4.active_streams(), 0);
    }
}
