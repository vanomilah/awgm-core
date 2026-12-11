use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use portable_atomic::AtomicU64;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

use awgm_crypto::aead::{
    AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadCipher, SsCipherKind, increment_nonce_le,
    ss2022_aes_ecb_decrypt_block, ss2022_aes_ecb_encrypt_block,
};
use awgm_crypto::random_bytes;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, connect_udp_with_fallback, dial_tcp_stream, dial_udp_via_detour};
use crate::multiplex::{MuxOptions, MuxPool, sing_mux_target};

const MAX_SS_PAYLOAD: usize = 0x3FFF; // 16383 bytes (Shadowsocks AEAD spec max chunk)
const SS2022_MAX_TIME_DIFF_SECS: u64 = 30;
const SS2022_MAX_REPLAY_SESSIONS: usize = 8;

#[derive(Default)]
struct Ss2022ReplayWindow {
    /// Bounded `(server_session_id, max_packet_id, seen_bitmap)` entries.
    sessions: Vec<(u64, u64, u64)>,
}

impl Ss2022ReplayWindow {
    fn check_and_accept(&mut self, server_session_id: u64, pkt_id: u64) -> bool {
        if let Some(idx) = self
            .sessions
            .iter()
            .position(|(sid, _, _)| *sid == server_session_id)
        {
            let (_, max_id, bitmap) = &mut self.sessions[idx];
            if pkt_id > *max_id {
                let shift = pkt_id - *max_id;
                if shift >= 64 {
                    *bitmap = 1;
                } else {
                    *bitmap = (*bitmap << shift) | 1;
                }
                *max_id = pkt_id;
                true
            } else {
                let diff = *max_id - pkt_id;
                if diff >= 64 {
                    return false;
                }
                let mask = 1u64 << diff;
                if (*bitmap & mask) != 0 {
                    return false;
                }
                *bitmap |= mask;
                true
            }
        } else {
            if self.sessions.len() >= SS2022_MAX_REPLAY_SESSIONS {
                self.sessions.remove(0);
            }
            self.sessions.push((server_session_id, pkt_id, 1));
            true
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct ShadowsocksOutbound {
    tag: String,
    server: TargetAddr,
    cipher_kind: SsCipherKind,
    master_key: Arc<Vec<u8>>,
    dial_opts: DialOptions,
    mux: Option<Arc<MuxPool>>,
}

impl ShadowsocksOutbound {
    pub fn from_config(
        cfg: &awgm_proto::config::OutboundConfig,
        dial_opts: DialOptions,
    ) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("shadowsocks '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .ok_or_else(|| anyhow::anyhow!("shadowsocks '{}' missing server_port", cfg.tag))?;
        let method = cfg
            .method
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("shadowsocks '{}' missing method", cfg.tag))?;
        let password = cfg
            .password
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("shadowsocks '{}' missing password", cfg.tag))?;
        let mut s = Self::new(
            cfg.tag.clone(),
            TargetAddr::from_host_port(host, port),
            method,
            password,
            dial_opts,
        )?;
        s.mux = match &cfg.multiplex {
            Some(m) => MuxOptions::from_config(m)?.map(|o| Arc::new(MuxPool::new(o))),
            None => None,
        };
        Ok(s)
    }

    pub fn new(
        tag: String,
        server: TargetAddr,
        method: &str,
        password: &str,
        dial_opts: DialOptions,
    ) -> Result<Self> {
        let cipher_kind = SsCipherKind::parse(method)?;
        let master_key = Arc::new(cipher_kind.derive_master_key(password)?);
        Ok(Self {
            tag,
            server,
            cipher_kind,
            master_key,
            dial_opts,
            mux: None,
        })
    }

    async fn dial_raw_ss_tcp(&self, target: &TargetAddr) -> Result<ProxyStream> {
        let tcp = dial_tcp_stream(&self.server, &self.dial_opts)
            .await
            .with_context(|| format!("shadowsocks '{}' dial server {}", self.tag, self.server))?;
        let stream = ShadowsocksTcpStream::new(
            tcp,
            self.cipher_kind,
            Arc::clone(&self.master_key),
            target.clone(),
        )?;
        Ok(Box::new(stream) as ProxyStream)
    }
}

impl Outbound for ShadowsocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Shadowsocks"
    }

    fn supports_udp(&self) -> bool {
        if self.mux.is_some() {
            return true;
        }
        if self.cipher_kind == SsCipherKind::Blake3ChaCha20Poly1305 {
            return false;
        }
        if let Some(detour) = &self.dial_opts.detour {
            return detour.supports_udp();
        }
        true
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn on_network_change(&self) {
        if let Some(mux) = &self.mux {
            mux.on_network_change();
        }
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            if let Some(mux) = &self.mux {
                let mux_dst = sing_mux_target();
                return mux
                    .dial_tcp(target, || self.dial_raw_ss_tcp(&mux_dst))
                    .await;
            }
            self.dial_raw_ss_tcp(target).await
        })
    }

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            if let Some(mux) = &self.mux {
                let mux_dst = sing_mux_target();
                return mux
                    .dial_udp(target, true, || self.dial_raw_ss_tcp(&mux_dst))
                    .await;
            }
            if self.cipher_kind == SsCipherKind::Blake3ChaCha20Poly1305 {
                anyhow::bail!(
                    "shadowsocks '{}' (2022-blake3-chacha20-poly1305) UDP is not supported",
                    self.tag
                );
            }
            let backend = if self.dial_opts.detour.is_some() {
                let ps = dial_udp_via_detour(&self.server, &self.dial_opts).await?;
                SsUdpBackend::Detour(ps, self.server.clone())
            } else {
                let (sock, _server_sa) =
                    connect_udp_with_fallback(&self.server, &self.dial_opts).await?;
                SsUdpBackend::Direct(sock)
            };
            let mut session_id = [0u8; 8];
            random_bytes(&mut session_id)?;
            Ok(Box::new(ShadowsocksUdpStream {
                backend,
                cipher_kind: self.cipher_kind,
                master_key: Arc::clone(&self.master_key),
                session_id: u64::from_be_bytes(session_id),
                packet_id: AtomicU64::new(0),
                replay: std::sync::Mutex::new(Ss2022ReplayWindow::default()),
            }) as Box<dyn PacketStream>)
        })
    }
}

enum RxPhase {
    ReadSalt,
    Read2022FixedHeader,
    Read2022FirstChunk(usize),
    ReadChunkLen,
    ReadChunkPayload(usize),
}

struct ShadowsocksTcpStream {
    io: ProxyStream,
    kind: SsCipherKind,
    master_key: Arc<Vec<u8>>,
    target: TargetAddr,

    // Write state
    tx_cipher: AeadCipher,
    tx_nonce: [u8; AEAD_NONCE_LEN],
    tx_salt: Vec<u8>,
    tx_header_sent: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,

    // Read state
    rx_phase: RxPhase,
    rx_cipher: Option<AeadCipher>,
    rx_nonce: [u8; AEAD_NONCE_LEN],
    raw_in: Vec<u8>,
    raw_pos: usize,
    plain_in: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
}

impl ShadowsocksTcpStream {
    fn new(
        io: ProxyStream,
        kind: SsCipherKind,
        master_key: Arc<Vec<u8>>,
        target: TargetAddr,
    ) -> Result<Self> {
        let mut salt = vec![0u8; kind.salt_len()];
        random_bytes(&mut salt)?;
        let tx_cipher = kind.derive_session_cipher(&master_key, &salt)?;
        Ok(Self {
            io,
            kind,
            master_key,
            target,
            tx_cipher,
            tx_nonce: [0u8; AEAD_NONCE_LEN],
            tx_salt: salt,
            tx_header_sent: false,
            tx_buf: Vec::with_capacity(36 * 1024),
            tx_pos: 0,
            rx_phase: RxPhase::ReadSalt,
            rx_cipher: None,
            rx_nonce: [0u8; AEAD_NONCE_LEN],
            raw_in: Vec::with_capacity(36 * 1024),
            raw_pos: 0,
            plain_in: Vec::with_capacity(36 * 1024),
            plain_pos: 0,
            read_eof: false,
        })
    }

    fn encrypt_aead_chunk(&mut self, payload: &[u8]) -> io::Result<()> {
        let len_u16 = payload.len() as u16;
        let mut len_bytes = len_u16.to_be_bytes();
        let len_tag = self
            .tx_cipher
            .seal_in_place_detached(&self.tx_nonce, &[], &mut len_bytes)
            .map_err(|e| io::Error::other(e.to_string()))?;
        increment_nonce_le(&mut self.tx_nonce);

        self.tx_buf.extend_from_slice(&len_bytes);
        self.tx_buf.extend_from_slice(&len_tag);

        let pstart = self.tx_buf.len();
        self.tx_buf.extend_from_slice(payload);
        let ptag = self
            .tx_cipher
            .seal_in_place_detached(&self.tx_nonce, &[], &mut self.tx_buf[pstart..])
            .map_err(|e| io::Error::other(e.to_string()))?;
        increment_nonce_le(&mut self.tx_nonce);
        self.tx_buf.extend_from_slice(&ptag);
        Ok(())
    }

    fn encode_initial_tx(&mut self, first_payload: &[u8]) -> io::Result<usize> {
        self.tx_buf.extend_from_slice(&self.tx_salt);

        if self.kind.is_2022() {
            // SS-2022 TCP client request stream:
            // [salt][fixed_hdr: type(0) + ts(8B) + var_len(2B) + tag(16B)]
            // [var_hdr: addr + pad_len(2B) + pad + initial_payload + tag(16B)]
            let mut addr_buf = Vec::with_capacity(64);
            self.target.encode_socks5(&mut addr_buf)?;
            // SIP022 requires non-zero random padding (1..=900) when initial payload is empty.
            let pad_len = if first_payload.is_empty() {
                16usize
            } else {
                0usize
            };
            let max_init = MAX_SS_PAYLOAD.saturating_sub(addr_buf.len() + 2 + pad_len);
            let take = first_payload.len().min(max_init);

            let mut var_hdr = Vec::with_capacity(addr_buf.len() + 2 + pad_len + take);
            var_hdr.extend_from_slice(&addr_buf);
            var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
            if pad_len > 0 {
                let mut pad = vec![0u8; pad_len];
                let _ = random_bytes(&mut pad);
                var_hdr.extend_from_slice(&pad);
            }
            var_hdr.extend_from_slice(&first_payload[..take]);

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut fixed = [0u8; 11];
            fixed[0] = 0; // HeaderTypeClientStream
            fixed[1..9].copy_from_slice(&now.to_be_bytes());
            fixed[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());

            let ftag = self
                .tx_cipher
                .seal_in_place_detached(&self.tx_nonce, &[], &mut fixed)
                .map_err(|e| io::Error::other(e.to_string()))?;
            increment_nonce_le(&mut self.tx_nonce);
            self.tx_buf.extend_from_slice(&fixed);
            self.tx_buf.extend_from_slice(&ftag);

            let vtag = self
                .tx_cipher
                .seal_in_place_detached(&self.tx_nonce, &[], &mut var_hdr)
                .map_err(|e| io::Error::other(e.to_string()))?;
            increment_nonce_le(&mut self.tx_nonce);
            self.tx_buf.extend_from_slice(&var_hdr);
            self.tx_buf.extend_from_slice(&vtag);

            self.tx_header_sent = true;
            Ok(take)
        } else {
            // Legacy SS AEAD: bundle target address + initial payload into first AEAD chunk!
            let mut first_chunk = Vec::with_capacity(64 + first_payload.len().min(MAX_SS_PAYLOAD));
            self.target.encode_socks5(&mut first_chunk)?;
            let max_init = MAX_SS_PAYLOAD.saturating_sub(first_chunk.len());
            let take = first_payload.len().min(max_init);
            first_chunk.extend_from_slice(&first_payload[..take]);
            self.encrypt_aead_chunk(&first_chunk)?;
            self.tx_header_sent = true;
            Ok(take)
        }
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
    }
}

impl AsyncRead for ShadowsocksTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();

        if this.plain_pos < this.plain_in.len() {
            let avail = &this.plain_in[this.plain_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.plain_pos += n;
            if this.plain_pos == this.plain_in.len() {
                this.plain_in.clear();
                this.plain_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if this.read_eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            let avail = this.raw_in.len() - this.raw_pos;
            match this.rx_phase {
                RxPhase::ReadSalt => {
                    let salt_len = this.kind.salt_len();
                    if avail >= salt_len {
                        let salt = this.raw_in[this.raw_pos..this.raw_pos + salt_len].to_vec();
                        this.raw_pos += salt_len;
                        let cipher = this
                            .kind
                            .derive_session_cipher(&this.master_key, &salt)
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                            })?;
                        this.rx_cipher = Some(cipher);
                        this.rx_nonce = [0u8; AEAD_NONCE_LEN];
                        this.rx_phase = if this.kind.is_2022() {
                            RxPhase::Read2022FixedHeader
                        } else {
                            RxPhase::ReadChunkLen
                        };
                        continue;
                    }
                }
                RxPhase::Read2022FixedHeader => {
                    let hdr_len = 1 + 8 + this.kind.salt_len() + 2;
                    let need = hdr_len + AEAD_TAG_LEN;
                    if avail >= need {
                        let mut hdr = this.raw_in[this.raw_pos..this.raw_pos + hdr_len].to_vec();
                        let mut tag = [0u8; AEAD_TAG_LEN];
                        tag.copy_from_slice(
                            &this.raw_in[this.raw_pos + hdr_len..this.raw_pos + need],
                        );
                        this.raw_pos += need;
                        let cipher = this.rx_cipher.as_ref().unwrap();
                        if let Err(e) =
                            cipher.open_in_place_detached(&this.rx_nonce, &[], &mut hdr, &tag)
                        {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                        increment_nonce_le(&mut this.rx_nonce);
                        if hdr[0] != 1 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("SS-2022 invalid server header type {}", hdr[0]),
                            )));
                        }
                        let srv_ts = u64::from_be_bytes([
                            hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7], hdr[8],
                        ]);
                        if unix_now_secs().abs_diff(srv_ts) > SS2022_MAX_TIME_DIFF_SECS {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SS-2022 server response timestamp drift exceeds 30s",
                            )));
                        }
                        let req_salt_start = 9;
                        let req_salt_end = 9 + this.kind.salt_len();
                        if hdr[req_salt_start..req_salt_end] != this.tx_salt[..] {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SS-2022 server echoed mismatched request salt",
                            )));
                        }
                        let first_len =
                            u16::from_be_bytes([hdr[req_salt_end], hdr[req_salt_end + 1]]) as usize;
                        this.rx_phase = if first_len > 0 {
                            RxPhase::Read2022FirstChunk(first_len)
                        } else {
                            RxPhase::ReadChunkLen
                        };
                        continue;
                    }
                }
                RxPhase::Read2022FirstChunk(plen) | RxPhase::ReadChunkPayload(plen) => {
                    let need = plen + AEAD_TAG_LEN;
                    if avail >= need {
                        let start = this.raw_pos;
                        let mut tag = [0u8; AEAD_TAG_LEN];
                        tag.copy_from_slice(&this.raw_in[start + plen..start + need]);
                        this.raw_pos += need;
                        let reset_raw = this.raw_pos == this.raw_in.len();
                        let cipher = this.rx_cipher.as_ref().unwrap();
                        let data = &mut this.raw_in[start..start + plen];
                        if let Err(e) =
                            cipher.open_in_place_detached(&this.rx_nonce, &[], data, &tag)
                        {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                        increment_nonce_le(&mut this.rx_nonce);
                        this.rx_phase = RxPhase::ReadChunkLen;

                        if data.is_empty() {
                            if reset_raw {
                                this.raw_in.clear();
                                this.raw_pos = 0;
                            }
                            continue;
                        }
                        let n = data.len().min(buf.remaining());
                        buf.put_slice(&data[..n]);
                        if n < data.len() {
                            this.plain_in.extend_from_slice(&data[n..]);
                            this.plain_pos = 0;
                        }
                        if reset_raw {
                            this.raw_in.clear();
                            this.raw_pos = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
                RxPhase::ReadChunkLen => {
                    let need = 2 + AEAD_TAG_LEN;
                    if avail >= need {
                        let mut len_b = [this.raw_in[this.raw_pos], this.raw_in[this.raw_pos + 1]];
                        let mut tag = [0u8; AEAD_TAG_LEN];
                        tag.copy_from_slice(&this.raw_in[this.raw_pos + 2..this.raw_pos + need]);
                        this.raw_pos += need;
                        let cipher = this.rx_cipher.as_ref().unwrap();
                        if let Err(e) =
                            cipher.open_in_place_detached(&this.rx_nonce, &[], &mut len_b, &tag)
                        {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                        increment_nonce_le(&mut this.rx_nonce);
                        let raw_len = u16::from_be_bytes(len_b);
                        let plen = if this.kind.is_2022() {
                            raw_len as usize
                        } else {
                            if raw_len as usize > MAX_SS_PAYLOAD {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "legacy Shadowsocks chunk length {raw_len:#06x} exceeds 0x3FFF"
                                    ),
                                )));
                            }
                            raw_len as usize
                        };
                        this.rx_phase = RxPhase::ReadChunkPayload(plen);
                        continue;
                    }
                }
            }

            if this.raw_pos > 16_384 {
                this.compact_raw_in();
            }
            let old_len = this.raw_in.len();
            this.raw_in.resize(old_len + 16_384, 0);
            let mut rbuf = ReadBuf::new(&mut this.raw_in[old_len..]);
            match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => {
                    this.raw_in.truncate(old_len);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    this.raw_in.truncate(old_len);
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    this.raw_in.truncate(old_len + n);
                    if n == 0 {
                        this.read_eof = true;
                        let truncated = this.raw_pos < this.raw_in.len()
                            || matches!(
                                this.rx_phase,
                                RxPhase::Read2022FixedHeader
                                    | RxPhase::Read2022FirstChunk(_)
                                    | RxPhase::ReadChunkPayload(_)
                            );
                        if truncated {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Shadowsocks TCP stream at EOF",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for ShadowsocksTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks TCP closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let consumed = if !this.tx_header_sent {
            this.encode_initial_tx(buf)?
        } else {
            let take = buf.len().min(MAX_SS_PAYLOAD);
            this.encrypt_aead_chunk(&buf[..take])?;
            take
        };

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => {
                    this.tx_buf.clear();
                    this.tx_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    this.tx_buf.clear();
                    this.tx_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks TCP closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        if this.tx_pos == this.tx_buf.len() {
            this.tx_buf.clear();
            this.tx_pos = 0;
        }
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        // Allow server-speaks-first protocols (SSH/SMTP) to flush the SS request header alone
        // when the client does not send initial payload bytes.
        if !this.tx_header_sent
            && let Err(e) = this.encode_initial_tx(&[])
        {
            return Poll::Ready(Err(e));
        }
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks TCP closed during flush",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.as_mut().get_mut().io).poll_shutdown(cx)
    }
}

enum SsUdpBackend {
    Direct(UdpSocket),
    Detour(Box<dyn PacketStream>, TargetAddr),
}

struct ShadowsocksUdpStream {
    backend: SsUdpBackend,
    cipher_kind: SsCipherKind,
    master_key: Arc<Vec<u8>>,
    session_id: u64,
    packet_id: AtomicU64,
    replay: std::sync::Mutex<Ss2022ReplayWindow>,
}

impl PacketStream for ShadowsocksUdpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let mut pkt = Vec::with_capacity(64 + data.len());
            if self.cipher_kind.is_2022() {
                if self.cipher_kind == SsCipherKind::Blake3ChaCha20Poly1305 {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "SS-2022 ChaCha20 XChaCha20 UDP not yet enabled; use AES-GCM SS-2022 or legacy ChaCha20",
                    ));
                }
                let pkt_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
                let mut hdr = [0u8; 16];
                hdr[0..8].copy_from_slice(&self.session_id.to_be_bytes());
                hdr[8..16].copy_from_slice(&pkt_id.to_be_bytes());

                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&hdr[4..16]);
                let subkey = awgm_crypto::aead::ss2022_session_subkey(
                    &self.master_key,
                    &hdr[0..8],
                    self.cipher_kind.key_len(),
                );
                let cipher = AeadCipher::new(self.cipher_kind, &subkey)
                    .map_err(|e| io::Error::other(e.to_string()))?;

                ss2022_aes_ecb_encrypt_block(&self.master_key, &mut hdr)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                pkt.extend_from_slice(&hdr);

                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let body_start = pkt.len();
                pkt.push(0); // client packet type
                pkt.extend_from_slice(&now.to_be_bytes());
                pkt.extend_from_slice(&0u16.to_be_bytes()); // padding_len
                target.encode_socks5(&mut pkt)?;
                pkt.extend_from_slice(data);

                let tag = cipher
                    .seal_in_place_detached(&nonce, &[], &mut pkt[body_start..])
                    .map_err(|e| io::Error::other(e.to_string()))?;
                pkt.extend_from_slice(&tag);
            } else {
                let mut salt = vec![0u8; self.cipher_kind.salt_len()];
                random_bytes(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
                let cipher = self
                    .cipher_kind
                    .derive_session_cipher(&self.master_key, &salt)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                pkt.extend_from_slice(&salt);
                let body_start = pkt.len();
                target.encode_socks5(&mut pkt)?;
                pkt.extend_from_slice(data);
                let tag = cipher
                    .seal_in_place_detached(&[0u8; AEAD_NONCE_LEN], &[], &mut pkt[body_start..])
                    .map_err(|e| io::Error::other(e.to_string()))?;
                pkt.extend_from_slice(&tag);
            }

            match &self.backend {
                SsUdpBackend::Direct(sock) => {
                    sock.send(&pkt).await?;
                }
                SsUdpBackend::Detour(ps, srv) => {
                    ps.send_to(&pkt, srv).await?;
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
            if self.cipher_kind == SsCipherKind::Blake3ChaCha20Poly1305 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SS-2022 ChaCha20 UDP is not supported",
                ));
            }
            let mut raw = vec![0u8; 65_535];
            loop {
                raw.resize(65_535, 0);
                let n = match &self.backend {
                    SsUdpBackend::Direct(sock) => sock.recv(&mut raw).await?,
                    SsUdpBackend::Detour(ps, _) => ps.recv_from(&mut raw).await?.0,
                };
                raw.truncate(n);

                if self.cipher_kind.is_2022() {
                    if raw.len() < 16 + AEAD_TAG_LEN + 19 {
                        continue;
                    }
                    let mut hdr = [0u8; 16];
                    hdr.copy_from_slice(&raw[..16]);
                    if ss2022_aes_ecb_decrypt_block(&self.master_key, &mut hdr).is_err() {
                        continue;
                    }
                    let srv_sid = u64::from_be_bytes(hdr[0..8].try_into().unwrap());
                    let pkt_id = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
                    let mut nonce = [0u8; 12];
                    nonce.copy_from_slice(&hdr[4..16]);
                    let subkey = awgm_crypto::aead::ss2022_session_subkey(
                        &self.master_key,
                        &hdr[0..8],
                        self.cipher_kind.key_len(),
                    );
                    let Ok(cipher) = AeadCipher::new(self.cipher_kind, &subkey) else {
                        continue;
                    };
                    let tag_start = raw.len() - AEAD_TAG_LEN;
                    let mut tag = [0u8; AEAD_TAG_LEN];
                    tag.copy_from_slice(&raw[tag_start..]);
                    let body = &mut raw[16..tag_start];
                    if cipher
                        .open_in_place_detached(&nonce, &[], body, &tag)
                        .is_err()
                    {
                        continue;
                    }
                    if body.len() < 19 || body[0] != 1 {
                        continue;
                    }
                    let srv_ts = u64::from_be_bytes([
                        body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8],
                    ]);
                    if unix_now_secs().abs_diff(srv_ts) > SS2022_MAX_TIME_DIFF_SECS {
                        continue;
                    }
                    if body[9..17] != self.session_id.to_be_bytes() {
                        continue;
                    }
                    {
                        let mut win = self.replay.lock().unwrap_or_else(|e| e.into_inner());
                        if !win.check_and_accept(srv_sid, pkt_id) {
                            continue;
                        }
                    }
                    let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
                    let addr_start = 19 + pad_len;
                    if addr_start >= body.len() {
                        continue;
                    }
                    let Ok((addr, consumed)) = TargetAddr::decode_socks5_slice(&body[addr_start..])
                    else {
                        continue;
                    };
                    let payload = &body[addr_start + consumed..];
                    let copy_n = payload.len().min(buf.len());
                    buf[..copy_n].copy_from_slice(&payload[..copy_n]);
                    return Ok((copy_n, addr));
                } else {
                    let slen = self.cipher_kind.salt_len();
                    if raw.len() < slen + AEAD_TAG_LEN + 1 {
                        continue;
                    }
                    let salt = &raw[..slen];
                    let Ok(cipher) = self
                        .cipher_kind
                        .derive_session_cipher(&self.master_key, salt)
                    else {
                        continue;
                    };
                    let tag_start = raw.len() - AEAD_TAG_LEN;
                    let mut tag = [0u8; AEAD_TAG_LEN];
                    tag.copy_from_slice(&raw[tag_start..]);
                    let body = &mut raw[slen..tag_start];
                    if cipher
                        .open_in_place_detached(&[0u8; AEAD_NONCE_LEN], &[], body, &tag)
                        .is_err()
                    {
                        continue;
                    }
                    let Ok((addr, consumed)) = TargetAddr::decode_socks5_slice(body) else {
                        continue;
                    };
                    let payload = &body[consumed..];
                    let copy_n = payload.len().min(buf.len());
                    buf[..copy_n].copy_from_slice(&payload[..copy_n]);
                    return Ok((copy_n, addr));
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss2022_replay_window_blocks_duplicates_and_stale_packets() {
        let mut w = Ss2022ReplayWindow::default();
        assert!(w.check_and_accept(1, 0));
        assert!(!w.check_and_accept(1, 0)); // duplicate
        assert!(w.check_and_accept(1, 5));
        assert!(w.check_and_accept(1, 3)); // out-of-order within window
        assert!(!w.check_and_accept(1, 3)); // duplicate out-of-order
        assert!(w.check_and_accept(1, 100));
        assert!(!w.check_and_accept(1, 36)); // 100 - 36 == 64 -> outside window
        assert!(w.check_and_accept(1, 37)); // 100 - 37 == 63 -> inside window
        assert!(w.check_and_accept(2, 0)); // independent server session
    }
}
