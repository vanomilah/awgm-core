use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use awgm_crypto::reality::Tls13Stream;
use awgm_crypto::tls::FragmentedTlsStream;
use awgm_crypto::vision::VisionTls13Stream;
use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, dial_tcp_stream};
use crate::multiplex::{MuxOptions, MuxPool, sing_mux_target};
use crate::replay::ReplayReader;
use crate::transport::{StreamSecurity, StreamTransport};
use crate::vmess::VmessXudpStream;

const VLESS_CMD_TCP: u8 = 0x01;
const VLESS_CMD_UDP: u8 = 0x02;
const VLESS_CMD_MUX: u8 = 0x03;

pub struct VlessOutbound {
    tag: String,
    server: TargetAddr,
    uuid: [u8; 16],
    vision: bool,
    use_xudp: bool,
    security: StreamSecurity,
    transport: StreamTransport,
    dial_opts: DialOptions,
    mux: Option<Arc<MuxPool>>,
}

impl VlessOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("vless '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .ok_or_else(|| anyhow::anyhow!("vless '{}' missing server_port", cfg.tag))?;
        let server = TargetAddr::from_host_port(host, port);

        let uuid_str = cfg
            .uuid
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("vless '{}' missing uuid", cfg.tag))?;
        let parsed_uuid = uuid::Uuid::parse_str(uuid_str)
            .with_context(|| format!("vless '{}' invalid uuid '{}'", cfg.tag, uuid_str))?;

        let flow = cfg.flow.as_deref().unwrap_or("");
        let mut vision = flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443";

        let transport_cfg = match &cfg.transport {
            None => None,
            Some(tf) => Some(tf.as_config().ok_or_else(|| {
                anyhow::anyhow!("vless '{}' transport must be a transport object", cfg.tag)
            })?),
        };
        let transport = StreamTransport::from_config(transport_cfg, cfg.tls.as_ref(), host)
            .with_context(|| format!("vless '{}' transport config invalid", cfg.tag))?;
        let security = StreamSecurity::from_config(cfg.tls.as_ref(), host, &transport)
            .with_context(|| format!("vless '{}' TLS/REALITY config invalid", cfg.tag))?;

        // H10: Only advertise `xtls-rprx-vision` when running directly over REALITY Tls13Stream
        // without an intermediate stream transport (ws/grpc/xhttp/httpupgrade).
        if vision && (!security.is_reality() || !transport.is_none()) {
            log::warn!(
                "vless '{}': xtls-rprx-vision requires direct REALITY stream without transport; disabling flow addon",
                cfg.tag
            );
            vision = false;
        }

        let mux = match &cfg.multiplex {
            Some(m) => MuxOptions::from_config(m)?.map(|o| std::sync::Arc::new(MuxPool::new(o))),
            None => None,
        };
        if mux.is_some() && vision {
            bail!(
                "vless '{}' cannot combine xtls-rprx-vision flow with multiplex",
                cfg.tag
            );
        }

        // Match upstream `sing-box` (`protocol/vless/outbound.go`): `xtls-rprx-vision` cannot
        // send raw VLESS `CommandUDP` (0x02) on `sing-box` servers (flow mismatch / unsupported UDP);
        // Vision carries UDP inside `CommandMux` (0x03) + Vision padding + XUDP (`mux.cool`).
        let use_xudp = match cfg
            .packet_encoding
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None => vision,
            Some("xudp") => true,
            Some(other) => {
                bail!("vless '{}' unsupported packet_encoding '{other}'", cfg.tag);
            }
        };

        Ok(Self {
            tag: cfg.tag.clone(),
            server,
            uuid: *parsed_uuid.as_bytes(),
            vision,
            use_xudp,
            security,
            transport,
            dial_opts,
            mux,
        })
    }

    fn build_request_header(
        &self,
        cmd: u8,
        target: &TargetAddr,
        with_vision_addon: bool,
    ) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(64);
        buf.push(0x00); // VLESS version 0
        buf.extend_from_slice(&self.uuid);
        if with_vision_addon {
            const FLOW: &[u8] = b"xtls-rprx-vision";
            buf.push((2 + FLOW.len()) as u8);
            buf.push(0x0A);
            buf.push(FLOW.len() as u8);
            buf.extend_from_slice(FLOW);
        } else {
            buf.push(0x00);
        }
        buf.push(cmd); // 1=TCP, 2=UDP, 3=MUX(XUDP)
        if cmd != VLESS_CMD_MUX {
            target.encode_vless(&mut buf)?;
        }
        Ok(buf)
    }

    async fn dial_transport_stream(&self, target: &TargetAddr, cmd: u8) -> Result<ProxyStream> {
        let use_vision = self.vision && (cmd == VLESS_CMD_TCP || cmd == VLESS_CMD_MUX);
        let req_hdr = self.build_request_header(cmd, target, use_vision)?;
        let hs_timeout = self.dial_opts.connect_timeout;

        if use_vision && let StreamSecurity::Reality { cfg: rc, fragment } = &self.security {
            let tcp = dial_tcp_stream(&self.server, &self.dial_opts)
                .await
                .with_context(|| format!("vless '{}' dial server {}", self.tag, self.server))?;
            let wire: ProxyStream = if *fragment {
                Box::new(FragmentedTlsStream::new(tcp))
            } else {
                tcp
            };
            let tls_stream =
                tokio::time::timeout(hs_timeout, Tls13Stream::connect_reality(wire, rc))
                    .await
                    .context("vless REALITY handshake timeout")?
                    .with_context(|| format!("vless '{}' REALITY handshake failed", self.tag))?;
            // Only TCP streams may enter XTLS direct-copy splice; XUDP (cmd=0x03) stays over outer TLS.
            let may_direct = cmd == VLESS_CMD_TCP;
            return Ok(Box::new(VisionTls13Stream::new(
                tls_stream, self.uuid, req_hdr, may_direct,
            )));
        }

        let label = format!("vless '{}'", self.tag);
        let secured = self
            .security
            .dial_and_wrap_with_resolver(&self.server, &self.dial_opts, hs_timeout, &label)
            .await?;
        let (stream, consumed) = self
            .transport
            .wrap(
                secured,
                self.security.is_reality(),
                Some(&req_hdr),
                hs_timeout,
            )
            .await
            .with_context(|| format!("vless '{}' transport handshake failed", self.tag))?;
        let remaining_hdr = req_hdr[consumed..].to_vec();
        Ok(Box::new(VlessPlainStream::new(stream, remaining_hdr)))
    }
}

impl Outbound for VlessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "VLESS"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn udp_multiplexes_targets(&self) -> bool {
        self.mux.is_some() || self.use_xudp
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
                    .dial_tcp(target, || {
                        self.dial_transport_stream(&mux_dst, VLESS_CMD_TCP)
                    })
                    .await;
            }
            self.dial_transport_stream(target, VLESS_CMD_TCP).await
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
                    .dial_udp(target, true, || {
                        self.dial_transport_stream(&mux_dst, VLESS_CMD_TCP)
                    })
                    .await;
            }
            if self.use_xudp {
                let stream = self.dial_transport_stream(target, VLESS_CMD_MUX).await?;
                return Ok(
                    Box::new(VmessXudpStream::from_stream(stream, target.clone()))
                        as Box<dyn PacketStream>,
                );
            }
            let stream = self.dial_transport_stream(target, VLESS_CMD_UDP).await?;
            // C3: split stream into independent read/write halves so concurrent send_to & recv_from never deadlock.
            let (reader, writer) = tokio::io::split(stream);
            Ok(Box::new(VlessUdpStream {
                reader: Mutex::new(ReplayReader::new(reader)),
                writer: Mutex::new(writer),
                default_target: target.clone(),
            }) as Box<dyn PacketStream>)
        })
    }
}

/// Plain (non-Vision) VLESS stream: bundles VLESS request header with first write
/// (or flushes header on `poll_flush` for server-speaks-first protocols),
/// and strips the 2+addon_len VLESS response header on first read.
struct VlessPlainStream<S> {
    inner: S,
    pending_req: Option<Vec<u8>>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    resp_parsed: bool,
    resp_buf: Vec<u8>,
    rx_leftover: Vec<u8>,
    rx_pos: usize,
}

impl<S> VlessPlainStream<S> {
    fn new(inner: S, req_hdr: Vec<u8>) -> Self {
        Self {
            inner,
            pending_req: if req_hdr.is_empty() {
                None
            } else {
                Some(req_hdr)
            },
            tx_buf: Vec::new(),
            tx_pos: 0,
            resp_parsed: false,
            resp_buf: Vec::with_capacity(8),
            rx_leftover: Vec::new(),
            rx_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessPlainStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.rx_pos < this.rx_leftover.len() {
            let avail = &this.rx_leftover[this.rx_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.rx_pos += n;
            if this.rx_pos == this.rx_leftover.len() {
                this.rx_leftover.clear();
                this.rx_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if this.resp_parsed {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        let mut tmp = vec![0u8; 4096];
        loop {
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if !this.resp_buf.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated VLESS response header at EOF",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.resp_buf.extend_from_slice(filled);
                    if this.resp_buf.len() < 2 {
                        continue;
                    }
                    if this.resp_buf[0] != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid VLESS response version {}", this.resp_buf[0]),
                        )));
                    }
                    let addon_len = this.resp_buf[1] as usize;
                    if this.resp_buf.len() < 2 + addon_len {
                        continue;
                    }
                    let leftover = this.resp_buf.split_off(2 + addon_len);
                    this.resp_buf.clear();
                    this.resp_parsed = true;
                    if leftover.is_empty() {
                        return Pin::new(&mut this.inner).poll_read(cx, buf);
                    }
                    let n = leftover.len().min(buf.remaining());
                    buf.put_slice(&leftover[..n]);
                    if n < leftover.len() {
                        this.rx_leftover = leftover;
                        this.rx_pos = n;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessPlainStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS inner stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;

        if let Some(hdr) = this.pending_req.take() {
            this.tx_buf.extend_from_slice(&hdr);
            this.tx_buf.extend_from_slice(buf);
            while this.tx_pos < this.tx_buf.len() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                    Poll::Pending => break,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "VLESS inner stream closed",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.tx_pos += n,
                }
            }
            if this.tx_pos == this.tx_buf.len() {
                this.tx_buf.clear();
                this.tx_pos = 0;
            }
            return Poll::Ready(Ok(buf.len()));
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if let Some(hdr) = this.pending_req.take() {
            this.tx_buf.extend_from_slice(&hdr);
        }
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS inner stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

struct VlessUdpStream {
    reader: Mutex<ReplayReader<ReadHalf<ProxyStream>>>,
    writer: Mutex<WriteHalf<ProxyStream>>,
    default_target: TargetAddr,
}

impl PacketStream for VlessUdpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if data.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP datagram too large",
                ));
            }
            let mut w = self.writer.lock().await;
            let len_b = (data.len() as u16).to_be_bytes();
            w.write_all(&len_b).await?;
            w.write_all(data).await?;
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
            let mut len_b = [0u8; 2];
            r.read_exact(&mut len_b).await?;
            let len = u16::from_be_bytes(len_b) as usize;
            let mut pkt = vec![0u8; len];
            r.read_exact(&mut pkt).await?;
            r.commit();
            let n = len.min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.default_target.clone()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn vless_plain_stream_does_not_reparse_payload_after_separate_header() {
        let (mut server, client) = tokio::io::duplex(1024);
        let mut stream = VlessPlainStream::new(client, Vec::new());

        let writer = tokio::spawn(async move {
            // Send bare 2-byte VLESS response header first
            server.write_all(&[0x00, 0x00]).await.unwrap();
            server.flush().await.unwrap();
            tokio::task::yield_now().await;
            // Send payload starting with 0x00 (e.g. a VLESS UDP length-prefixed frame)
            server
                .write_all(&[0x00, 0x05, b'h', b'e', b'l', b'l', b'o'])
                .await
                .unwrap();
            server.shutdown().await.unwrap();
        });

        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        assert_eq!(got, vec![0x00, 0x05, b'h', b'e', b'l', b'l', b'o']);
    }

    #[test]
    fn vless_mux_header_omits_target_and_keeps_vision_addon() {
        let cfg: OutboundConfig = serde_json::from_value(serde_json::json!({
            "type": "vless",
            "tag": "vless-vis",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": true,
                "server_name": "www.microsoft.com",
                "reality": {
                    "enabled": true,
                    "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "short_id": "01020304"
                }
            }
        }))
        .unwrap();
        let ob = VlessOutbound::from_config(&cfg, DialOptions::default()).unwrap();
        assert!(ob.vision);
        assert!(ob.use_xudp);
        assert!(ob.udp_multiplexes_targets());

        let dst = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
        let mux_hdr = ob.build_request_header(VLESS_CMD_MUX, &dst, true).unwrap();
        // [0x00][16B uuid][addons_len=18][0x0A][16]["xtls-rprx-vision"][cmd=0x03] (NO address!)
        assert_eq!(mux_hdr.len(), 1 + 16 + 1 + 18 + 1);
        assert_eq!(mux_hdr[0], 0x00);
        assert_eq!(mux_hdr[17], 18);
        assert_eq!(&mux_hdr[20..36], b"xtls-rprx-vision");
        assert_eq!(mux_hdr[36], VLESS_CMD_MUX);

        let tcp_hdr = ob.build_request_header(VLESS_CMD_TCP, &dst, true).unwrap();
        assert_eq!(tcp_hdr[36], VLESS_CMD_TCP);
        assert!(tcp_hdr.len() > mux_hdr.len());
    }

    #[test]
    fn vless_explicit_xudp_and_invalid_packet_encoding() {
        let ok_cfg: OutboundConfig = serde_json::from_value(serde_json::json!({
            "type": "vless",
            "tag": "vless-xudp",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "packet_encoding": "xudp"
        }))
        .unwrap();
        let ob = VlessOutbound::from_config(&ok_cfg, DialOptions::default()).unwrap();
        assert!(!ob.vision);
        assert!(ob.use_xudp);
        assert!(ob.udp_multiplexes_targets());

        let bad_cfg: OutboundConfig = serde_json::from_value(serde_json::json!({
            "type": "vless",
            "tag": "vless-bad",
            "server": "127.0.0.1",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "packet_encoding": "invalid-mode"
        }))
        .unwrap();
        assert!(VlessOutbound::from_config(&bad_cfg, DialOptions::default()).is_err());
    }

    #[tokio::test]
    async fn vless_xudp_over_plain_stream_roundtrips_multiple_udp_targets() {
        let (mut server, client) = tokio::io::duplex(8192);
        let uuid = [0x22u8; 16];
        let mut req_hdr = Vec::new();
        req_hdr.push(0x00);
        req_hdr.extend_from_slice(&uuid);
        req_hdr.push(0x00); // empty addons
        req_hdr.push(VLESS_CMD_MUX);

        let vless_stream: ProxyStream = Box::new(VlessPlainStream::new(client, req_hdr));
        let dst1 = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
        let dst2 = TargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        let xudp = VmessXudpStream::from_stream(vless_stream, dst1.clone());

        let srv = tokio::spawn(async move {
            // Read 19-byte VLESS MUX header (no address bytes)
            let mut vhdr = [0u8; 19];
            server.read_exact(&mut vhdr).await.unwrap();
            assert_eq!(vhdr[0], 0x00);
            assert_eq!(&vhdr[1..17], &uuid);
            assert_eq!(vhdr[17], 0x00);
            assert_eq!(vhdr[18], VLESS_CMD_MUX);

            // Send 2-byte VLESS response header
            server.write_all(&[0x00, 0x00]).await.unwrap();

            // Echo two XUDP frames (first StatusNew=1, second StatusKeep=2) back as StatusKeep
            for expected_status in [0x01u8, 0x02u8] {
                let mut fhdr = [0u8; 6];
                server.read_exact(&mut fhdr).await.unwrap();
                let meta_len = u16::from_be_bytes([fhdr[0], fhdr[1]]) as usize;
                assert_eq!(fhdr[4], expected_status);
                assert_eq!(fhdr[5], 0x01); // OPT_DATA
                let mut meta = vec![0u8; meta_len - 4];
                server.read_exact(&mut meta).await.unwrap();
                let mut dlen_b = [0u8; 2];
                server.read_exact(&mut dlen_b).await.unwrap();
                let dlen = u16::from_be_bytes(dlen_b) as usize;
                let mut payload = vec![0u8; dlen];
                server.read_exact(&mut payload).await.unwrap();

                // Reply with StatusKeep (0x02) + same address metadata + payload
                fhdr[4] = 0x02;
                server.write_all(&fhdr).await.unwrap();
                server.write_all(&meta).await.unwrap();
                server.write_all(&dlen_b).await.unwrap();
                server.write_all(&payload).await.unwrap();
                server.flush().await.unwrap();
            }
        });

        xudp.send_to(b"q1-one", &dst1).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n1, s1) = xudp.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(s1, dst1);
        assert_eq!(&rbuf[..n1], b"q1-one");

        xudp.send_to(b"q2-two", &dst2).await.unwrap();
        let (n2, s2) = xudp.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(s2, dst2);
        assert_eq!(&rbuf[..n2], b"q2-two");

        srv.await.unwrap();
    }
}
