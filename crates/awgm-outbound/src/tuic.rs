use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use portable_atomic::AtomicU64;
use quinn::{Connection, Endpoint, TransportConfig};
use tokio::sync::{Mutex, mpsc};

use awgm_crypto::quic_crypto::new_pure_endpoint_config;
use awgm_crypto::utls::UtlsClientConfig;
use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, bind_udp_with_opts, resolve_target_with_opts};
use crate::hysteria2::QuinnBiStream;
use crate::transport::{
    ResolvedQuicCrypto, build_outbound_quic_crypto, connect_quic_with_ech_retry,
    resolve_dynamic_quic_crypto,
};

const TUIC_VERSION: u8 = 0x05;
const TUIC_CMD_AUTH: u8 = 0x00;
const TUIC_CMD_CONNECT: u8 = 0x01;
const TUIC_CMD_PACKET: u8 = 0x02;
const TUIC_CMD_DISSOCIATE: u8 = 0x03;
const MAX_TUIC_RASM_ENTRIES: usize = 64;
const MAX_TUIC_UDP_LEN: usize = 65_535;

type TuicDemuxMap = Arc<RwLock<HashMap<u16, (u64, mpsc::Sender<(Vec<u8>, TargetAddr)>)>>>;

pub struct TuicOutbound {
    tag: String,
    server: TargetAddr,
    sni: String,
    quic_crypto: ResolvedQuicCrypto,
    dynamic_ech: Option<(UtlsClientConfig, String)>,
    uuid: [u8; 16],
    password: String,
    udp_over_stream: bool,
    dial_opts: DialOptions,
    conn: Mutex<Option<Arc<TuicSession>>>,
    next_assoc_id: AtomicU16,
    next_assoc_gen: AtomicU64,
    net_epoch: AtomicU32,
}

struct TuicSession {
    epoch: u32,
    _endpoint: Endpoint,
    conn: Connection,
    udp_demux: TuicDemuxMap,
    demux_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for TuicSession {
    fn drop(&mut self) {
        for t in &self.demux_tasks {
            t.abort();
        }
    }
}

impl TuicOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        if dial_opts.detour.is_some() {
            bail!("tuic '{}' does not support detour", cfg.tag);
        }
        let host = cfg
            .server
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("tuic '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .ok_or_else(|| anyhow::anyhow!("tuic '{}' missing server_port", cfg.tag))?;
        let uuid_str = cfg
            .uuid
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("tuic '{}' missing uuid", cfg.tag))?;
        let parsed = uuid::Uuid::parse_str(uuid_str)
            .with_context(|| format!("tuic '{}' invalid uuid", cfg.tag))?;
        let password = cfg.password.clone().unwrap_or_default();

        let (sni, alpn) = if let Some(tls) = &cfg.tls {
            let s = tls
                .server_name
                .clone()
                .filter(|x| !x.is_empty())
                .unwrap_or_else(|| host.to_string())
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            let a = if tls.alpn.0.is_empty() {
                vec!["h3".to_string()]
            } else {
                tls.alpn.0.clone()
            };
            (s, a)
        } else {
            (
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string(),
                vec!["h3".to_string()],
            )
        };
        let (quic_crypto, dynamic_ech) =
            build_outbound_quic_crypto(cfg.tls.as_ref(), &sni, &alpn, None, None)?;

        let udp_over_stream = cfg
            .udp_relay_mode
            .as_deref()
            .map(|m| m.eq_ignore_ascii_case("quic"))
            .unwrap_or(false);

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            sni,
            quic_crypto,
            dynamic_ech,
            uuid: *parsed.as_bytes(),
            password,
            udp_over_stream,
            dial_opts,
            conn: Mutex::new(None),
            next_assoc_id: AtomicU16::new(1),
            next_assoc_gen: AtomicU64::new(1),
            net_epoch: AtomicU32::new(0),
        })
    }

    async fn evict_session(&self, dead: &Arc<TuicSession>) {
        dead.conn.close(0u32.into(), b"evict");
        let mut guard = self.conn.lock().await;
        if guard.as_ref().is_some_and(|s| Arc::ptr_eq(s, dead)) {
            *guard = None;
        }
    }

    async fn get_or_connect(&self) -> Result<(Arc<TuicSession>, bool)> {
        let dial_epoch = self.net_epoch.load(Ordering::Acquire);
        {
            let mut guard = self.conn.lock().await;
            if let Some(s) = guard.as_ref() {
                if s.epoch == dial_epoch && s.conn.close_reason().is_none() {
                    return Ok((Arc::clone(s), true));
                }
                *guard = None;
            }
        }
        // Resolve outside `self.conn` mutex so DNS domain_resolver detours can never self-deadlock.
        let addrs = resolve_target_with_opts(&self.server, &self.dial_opts).await?;
        let quic_crypto = resolve_dynamic_quic_crypto(
            &self.quic_crypto,
            self.dynamic_ech.as_ref(),
            &self.dial_opts,
        )
        .await?;
        let mut guard = self.conn.lock().await;
        let cur_epoch = self.net_epoch.load(Ordering::Acquire);
        if let Some(s) = guard.as_ref() {
            if s.epoch == cur_epoch && s.conn.close_reason().is_none() {
                return Ok((Arc::clone(s), true));
            }
            *guard = None;
        }
        let fresh = Arc::new(
            self.connect_fresh_addrs(&addrs, quic_crypto, dial_epoch)
                .await?,
        );
        let now_epoch = self.net_epoch.load(Ordering::Acquire);
        if now_epoch == dial_epoch {
            *guard = Some(Arc::clone(&fresh));
        } else if guard.as_ref().is_some_and(|s| s.epoch != now_epoch) {
            *guard = None;
        }
        Ok((fresh, false))
    }

    async fn connect_fresh_addrs(
        &self,
        addrs: &[SocketAddr],
        quic_crypto: ResolvedQuicCrypto,
        epoch: u32,
    ) -> Result<TuicSession> {
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
        let transport = Arc::new(transport);
        let label = format!("tuic '{}'", self.tag);

        let total_budget = self
            .dial_opts
            .connect_timeout
            .saturating_mul(2)
            .clamp(Duration::from_secs(10), Duration::from_secs(30));
        let dial_deadline = Instant::now() + total_budget;

        let mut last_err = None;
        let mut connected = None;
        for &server_sa in addrs {
            let remaining = dial_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                last_err = Some(anyhow::anyhow!("tuic dial deadline exceeded"));
                break;
            }
            let step_timeout = self.dial_opts.connect_timeout.min(remaining);
            let res = async {
                let tokio_udp = bind_udp_with_opts(server_sa.is_ipv6(), &self.dial_opts)?;
                let endpoint = Endpoint::new(
                    new_pure_endpoint_config()?,
                    None,
                    tokio_udp.into_std()?,
                    Arc::new(quinn::TokioRuntime),
                )?;
                let conn = connect_quic_with_ech_retry(
                    &endpoint,
                    &quic_crypto,
                    Arc::clone(&transport),
                    server_sa,
                    &self.sni,
                    step_timeout,
                    &label,
                )
                .await?;
                Ok::<(Endpoint, Connection), anyhow::Error>((endpoint, conn))
            }
            .await;
            match res {
                Ok(pair) => {
                    connected = Some(pair);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let (endpoint, conn) = connected
            .ok_or_else(|| last_err.unwrap_or_else(|| anyhow::anyhow!("tuic dial failed")))?;

        let mut token = [0u8; 32];
        conn.export_keying_material(&mut token, &self.uuid, self.password.as_bytes())
            .map_err(|_| anyhow::anyhow!("TUIC export_keying_material failed"))?;

        let mut auth_buf = Vec::with_capacity(50);
        auth_buf.push(TUIC_VERSION);
        auth_buf.push(TUIC_CMD_AUTH);
        auth_buf.extend_from_slice(&self.uuid);
        auth_buf.extend_from_slice(&token);

        tokio::time::timeout(self.dial_opts.connect_timeout, async {
            let mut uni = conn.open_uni().await.context("tuic open auth uni stream")?;
            uni.write_all(&auth_buf)
                .await
                .context("tuic write auth uni stream")?;
            uni.finish()?;
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("tuic auth uni stream timeout")??;

        // H6 + M3: Per-session UDP demux for BOTH native datagrams and QUIC uni-streams
        let udp_demux: TuicDemuxMap = Arc::new(RwLock::new(HashMap::new()));
        let mut demux_tasks = vec![spawn_tuic_datagram_demux(
            conn.clone(),
            Arc::clone(&udp_demux),
        )];
        demux_tasks.push(spawn_tuic_uni_demux(conn.clone(), Arc::clone(&udp_demux)));

        Ok(TuicSession {
            epoch,
            _endpoint: endpoint,
            conn,
            udp_demux,
            demux_tasks,
        })
    }
}

struct TuicRasmEntry {
    created: Instant,
    total: u8,
    received: u8,
    total_len: usize,
    addr: Option<TargetAddr>,
    parts: Vec<Option<Vec<u8>>>,
}

fn dispatch_tuic_packet(
    raw: &[u8],
    rasm: &mut HashMap<(u16, u16), TuicRasmEntry>,
    demux: &TuicDemuxMap,
) {
    if raw.len() < 11 || raw[0] != TUIC_VERSION || raw[1] != TUIC_CMD_PACKET {
        return;
    }
    let assoc = u16::from_be_bytes([raw[2], raw[3]]);
    let pkt_id = u16::from_be_bytes([raw[4], raw[5]]);
    let frag_total = raw[6];
    let frag_id = raw[7];
    let size = u16::from_be_bytes([raw[8], raw[9]]) as usize;
    let Ok((addr_opt, used)) = decode_tuic_addr_opt(&raw[10..]) else {
        return;
    };
    let Some(pstart) = 10usize.checked_add(used) else {
        return;
    };
    let Some(pend) = pstart.checked_add(size) else {
        return;
    };
    if pend > raw.len() {
        return;
    }
    let payload = &raw[pstart..pend];

    // L3: Reject invalid frag_total == 0 or frag_id >= frag_total
    let complete = if frag_total == 0 || frag_id >= frag_total || frag_total > 64 {
        None
    } else if frag_total == 1 {
        addr_opt.map(|a| (payload.to_vec(), a))
    } else {
        let now = Instant::now();
        if rasm.len() >= MAX_TUIC_RASM_ENTRIES {
            rasm.retain(|_, e| now.duration_since(e.created) < Duration::from_secs(5));
            if rasm.len() >= MAX_TUIC_RASM_ENTRIES {
                rasm.clear();
            }
        }
        let replace_stale = rasm.get(&(assoc, pkt_id)).is_some_and(|e| {
            now.duration_since(e.created) >= Duration::from_secs(5) || e.total != frag_total
        });
        if replace_stale {
            rasm.remove(&(assoc, pkt_id));
        }
        let entry = rasm
            .entry((assoc, pkt_id))
            .or_insert_with(|| TuicRasmEntry {
                created: now,
                total: frag_total,
                received: 0,
                total_len: 0,
                addr: None,
                parts: vec![None; frag_total as usize],
            });
        if entry.addr.is_none() && addr_opt.is_some() {
            entry.addr = addr_opt;
        }
        if entry.total == frag_total
            && (frag_id as usize) < entry.parts.len()
            && entry.parts[frag_id as usize].is_none()
            && entry.total_len.saturating_add(payload.len()) <= MAX_TUIC_UDP_LEN
        {
            entry.total_len += payload.len();
            entry.parts[frag_id as usize] = Some(payload.to_vec());
            entry.received += 1;
        }
        if entry.received == entry.total {
            let done = rasm.remove(&(assoc, pkt_id)).unwrap();
            done.addr.map(|a| {
                let mut assembled = Vec::with_capacity(done.total_len);
                for p in done.parts.into_iter().flatten() {
                    assembled.extend_from_slice(&p);
                }
                (assembled, a)
            })
        } else {
            None
        }
    };

    if let Some(pkt) = complete {
        let tx_opt = demux
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&assoc)
            .map(|(_, tx)| tx.clone());
        if let Some(tx) = tx_opt {
            let _ = tx.try_send(pkt);
        }
    }
}

fn spawn_tuic_datagram_demux(conn: Connection, demux: TuicDemuxMap) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut rasm = HashMap::new();
        while let Ok(dg) = conn.read_datagram().await {
            dispatch_tuic_packet(&dg, &mut rasm, &demux);
        }
        // H4: Clear demux map when QUIC connection ends so blocked recv_from() wakes immediately.
        if let Ok(mut map) = demux.write() {
            map.clear();
        }
    })
}

fn spawn_tuic_uni_demux(conn: Connection, demux: TuicDemuxMap) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let rasm = Arc::new(Mutex::new(HashMap::new()));
        let sem = Arc::new(tokio::sync::Semaphore::new(64));
        while let Ok(mut recv) = conn.accept_uni().await {
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                continue;
            };
            let demux_c = Arc::clone(&demux);
            let rasm_c = Arc::clone(&rasm);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(Ok(bytes)) = tokio::time::timeout(
                    Duration::from_secs(10),
                    recv.read_to_end(MAX_TUIC_UDP_LEN + 512),
                )
                .await
                {
                    let mut g = rasm_c.lock().await;
                    dispatch_tuic_packet(&bytes, &mut g, &demux_c);
                }
            });
        }
        demux.write().unwrap_or_else(|e| e.into_inner()).clear();
    })
}

impl Outbound for TuicOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "TUIC"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let mut hdr = Vec::with_capacity(64);
            hdr.push(TUIC_VERSION);
            hdr.push(TUIC_CMD_CONNECT);
            encode_tuic_addr(target, &mut hdr)?;
            let timeout = self.dial_opts.connect_timeout;

            for attempt in 0..2 {
                let (sess, reused) = self.get_or_connect().await?;
                let rx_before = sess.conn.stats().udp_rx.datagrams;
                enum TuicDialErr {
                    SessionDead(anyhow::Error),
                    StreamOnly(anyhow::Error),
                }
                let res: std::result::Result<ProxyStream, TuicDialErr> =
                    match tokio::time::timeout(timeout, async {
                        let (mut send, recv) = sess
                            .conn
                            .open_bi()
                            .await
                            .context("tuic open TCP stream failed")
                            .map_err(TuicDialErr::SessionDead)?;
                        if let Err(e) = send.write_all(&hdr).await {
                            return match e {
                                quinn::WriteError::ConnectionLost(_) => {
                                    Err(TuicDialErr::SessionDead(
                                        anyhow::Error::from(e)
                                            .context("tuic write TCP header failed"),
                                    ))
                                }
                                other => Err(if sess.conn.close_reason().is_some() {
                                    TuicDialErr::SessionDead(
                                        anyhow::Error::from(other)
                                            .context("tuic write TCP header failed"),
                                    )
                                } else {
                                    TuicDialErr::StreamOnly(
                                        anyhow::Error::from(other)
                                            .context("tuic write TCP header failed"),
                                    )
                                }),
                            };
                        }
                        Ok(Box::new(QuinnBiStream {
                            send,
                            recv,
                            leftover: Vec::new(),
                            leftover_pos: 0,
                        }) as ProxyStream)
                    })
                    .await
                    {
                        Ok(inner) => inner,
                        Err(_) => {
                            let err = anyhow::anyhow!("tuic TCP dial timeout");
                            if sess.conn.close_reason().is_some()
                                || sess.conn.stats().udp_rx.datagrams == rx_before
                            {
                                Err(TuicDialErr::SessionDead(err))
                            } else {
                                Err(TuicDialErr::StreamOnly(err))
                            }
                        }
                    };
                match res {
                    Ok(stream) => return Ok(stream),
                    Err(TuicDialErr::StreamOnly(e)) => return Err(e),
                    Err(TuicDialErr::SessionDead(e)) => {
                        self.evict_session(&sess).await;
                        if attempt == 0 && reused {
                            continue;
                        }
                        return Err(e);
                    }
                }
            }
            unreachable!()
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            let (sess, _) = self.get_or_connect().await?;
            let (tx, rx) = mpsc::channel(128);
            let assoc_gen = self.next_assoc_gen.fetch_add(1, Ordering::Relaxed);
            let assoc_id = {
                let mut map = sess.udp_demux.write().unwrap_or_else(|e| e.into_inner());
                let mut chosen = None;
                for _ in 0..=u16::MAX {
                    let cand = self.next_assoc_id.fetch_add(1, Ordering::Relaxed);
                    match map.entry(cand) {
                        Entry::Vacant(v) => {
                            v.insert((assoc_gen, tx));
                            chosen = Some(cand);
                            break;
                        }
                        Entry::Occupied(mut o) if o.get().1.is_closed() => {
                            o.insert((assoc_gen, tx));
                            chosen = Some(cand);
                            break;
                        }
                        Entry::Occupied(_) => continue,
                    }
                }
                chosen.ok_or_else(|| {
                    anyhow::anyhow!("tuic '{}' all 65536 UDP assoc_ids are active", self.tag)
                })?
            };
            Ok(Box::new(TuicUdpStream {
                sess,
                assoc_id,
                assoc_gen,
                next_pkt_id: AtomicU16::new(1),
                udp_over_stream: self.udp_over_stream,
                rx: Mutex::new(rx),
            }) as Box<dyn PacketStream>)
        })
    }

    fn on_network_change(&self) {
        self.net_epoch.fetch_add(1, Ordering::AcqRel);
    }
}

struct TuicUdpStream {
    sess: Arc<TuicSession>,
    assoc_id: u16,
    assoc_gen: u64,
    next_pkt_id: AtomicU16,
    udp_over_stream: bool,
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
}

impl Drop for TuicUdpStream {
    fn drop(&mut self) {
        let mut removed = false;
        if let Ok(mut map) = self.sess.udp_demux.write()
            && map
                .get(&self.assoc_id)
                .is_some_and(|(g, _)| *g == self.assoc_gen)
        {
            map.remove(&self.assoc_id);
            removed = true;
        }
        if removed
            && self.sess.conn.close_reason().is_none()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let conn = self.sess.conn.clone();
            let assoc_id = self.assoc_id;
            handle.spawn(async move {
                if let Ok(Ok(mut uni)) =
                    tokio::time::timeout(Duration::from_secs(2), conn.open_uni()).await
                {
                    let pkt = encode_tuic_dissociate(assoc_id);
                    let _ = tokio::time::timeout(Duration::from_secs(2), uni.write_all(&pkt)).await;
                    let _ = uni.finish();
                }
            });
        }
    }
}

impl PacketStream for TuicUdpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            // M5: Validate u16 max UDP payload size and fragment native QUIC datagrams > MTU.
            if data.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUIC UDP payload exceeds 65535 bytes",
                ));
            }
            let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
            let mut addr_bytes = Vec::with_capacity(64);
            encode_tuic_addr(target, &mut addr_bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

            if self.udp_over_stream {
                let mut pkt = Vec::with_capacity(10 + addr_bytes.len() + data.len());
                pkt.push(TUIC_VERSION);
                pkt.push(TUIC_CMD_PACKET);
                pkt.extend_from_slice(&self.assoc_id.to_be_bytes());
                pkt.extend_from_slice(&pkt_id.to_be_bytes());
                pkt.push(1);
                pkt.push(0);
                pkt.extend_from_slice(&(data.len() as u16).to_be_bytes());
                pkt.extend_from_slice(&addr_bytes);
                pkt.extend_from_slice(data);

                const TUIC_UDP_STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(10);
                tokio::time::timeout(TUIC_UDP_STREAM_SEND_TIMEOUT, async {
                    let mut uni =
                        self.sess.conn.open_uni().await.map_err(|e| {
                            io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())
                        })?;
                    uni.write_all(&pkt)
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                    let _ = uni.finish();
                    Ok::<(), io::Error>(())
                })
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TUIC UDP-over-stream send timed out",
                    )
                })??;
            } else {
                let max_dgram = self.sess.conn.max_datagram_size().unwrap_or(1200);
                let max_first_payload = max_dgram.saturating_sub(10 + addr_bytes.len());
                let max_next_payload = max_dgram.saturating_sub(11); // 10B hdr + 1B AddrType::None(0xFF)
                if max_first_payload == 0 || max_next_payload == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "TUIC QUIC datagram MTU too small",
                    ));
                }

                if data.len() <= max_first_payload {
                    let mut pkt = Vec::with_capacity(10 + addr_bytes.len() + data.len());
                    pkt.push(TUIC_VERSION);
                    pkt.push(TUIC_CMD_PACKET);
                    pkt.extend_from_slice(&self.assoc_id.to_be_bytes());
                    pkt.extend_from_slice(&pkt_id.to_be_bytes());
                    pkt.push(1);
                    pkt.push(0);
                    pkt.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    pkt.extend_from_slice(&addr_bytes);
                    pkt.extend_from_slice(data);
                    self.sess
                        .conn
                        .send_datagram(Bytes::from(pkt))
                        .map_err(|e| io::Error::other(e.to_string()))?;
                } else {
                    let mut slices: Vec<&[u8]> = Vec::new();
                    slices.push(&data[..max_first_payload]);
                    let mut off = max_first_payload;
                    while off < data.len() {
                        let end = (off + max_next_payload).min(data.len());
                        slices.push(&data[off..end]);
                        off = end;
                    }
                    if slices.len() > 255 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "TUIC UDP payload requires >255 fragments",
                        ));
                    }
                    let total = slices.len() as u8;
                    for (i, ch) in slices.iter().enumerate() {
                        let extra_addr = if i == 0 {
                            addr_bytes.as_slice()
                        } else {
                            &[0xFFu8]
                        };
                        let mut pkt = Vec::with_capacity(10 + extra_addr.len() + ch.len());
                        pkt.push(TUIC_VERSION);
                        pkt.push(TUIC_CMD_PACKET);
                        pkt.extend_from_slice(&self.assoc_id.to_be_bytes());
                        pkt.extend_from_slice(&pkt_id.to_be_bytes());
                        pkt.push(total);
                        pkt.push(i as u8);
                        pkt.extend_from_slice(&(ch.len() as u16).to_be_bytes());
                        pkt.extend_from_slice(extra_addr);
                        pkt.extend_from_slice(ch);
                        self.sess
                            .conn
                            .send_datagram(Bytes::from(pkt))
                            .map_err(|e| io::Error::other(e.to_string()))?;
                    }
                }
            }
            Ok(data.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, TargetAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            let (data, addr) = rx
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "TUIC UDP closed"))?;
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, addr))
        })
    }
}

fn encode_tuic_addr(target: &TargetAddr, out: &mut Vec<u8>) -> Result<()> {
    match target {
        TargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                bail!("TUIC domain length out of range");
            }
            out.push(0x00);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(0x02);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    Ok(())
}

fn decode_tuic_addr_opt(d: &[u8]) -> Result<(Option<TargetAddr>, usize)> {
    if d.is_empty() {
        bail!("empty TUIC addr");
    }
    match d[0] {
        0xFF => Ok((None, 1)), // None (subsequent UDP fragments)
        0x00 => {
            if d.len() < 2 {
                bail!("short TUIC domain");
            }
            let len = d[1] as usize;
            if d.len() < 2 + len + 2 {
                bail!("truncated TUIC domain");
            }
            let dom = String::from_utf8_lossy(&d[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([d[2 + len], d[3 + len]]);
            Ok((Some(TargetAddr::Domain(dom, port)), 4 + len))
        }
        0x01 => {
            if d.len() < 7 {
                bail!("short TUIC ipv4");
            }
            let ip = Ipv4Addr::new(d[1], d[2], d[3], d[4]);
            let port = u16::from_be_bytes([d[5], d[6]]);
            Ok((
                Some(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))),
                7,
            ))
        }
        0x02 => {
            if d.len() < 19 {
                bail!("short TUIC ipv6");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&d[1..17]);
            let port = u16::from_be_bytes([d[17], d[18]]);
            Ok((
                Some(TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(oct)),
                    port,
                ))),
                19,
            ))
        }
        other => bail!("unsupported TUIC addr type {other:#04x}"),
    }
}

fn encode_tuic_dissociate(assoc_id: u16) -> [u8; 4] {
    let [hi, lo] = assoc_id.to_be_bytes();
    [TUIC_VERSION, TUIC_CMD_DISSOCIATE, hi, lo]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_dissociate_wire_header_uses_v5_cmd_0x03() {
        assert_eq!(encode_tuic_dissociate(0x1234), [0x05, 0x03, 0x12, 0x34]);
    }
}
