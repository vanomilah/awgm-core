use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, dial_tcp_stream};
use crate::multiplex::{MuxOptions, MuxPool, sing_mux_target};
use crate::replay::ReplayReader;
use crate::transport::{StreamSecurity, StreamTransport};

const TROJAN_CMD_TCP: u8 = 0x01;
const TROJAN_CMD_UDP: u8 = 0x03;

/// Pure-Rust Trojan outbound supporting TCP and multiplexed UDP over TLS, REALITY, or plain TCP,
/// optional `ws`/`grpc`/`httpupgrade`/`xhttp` stream transports, and `detour` chaining.
pub struct TrojanOutbound {
    tag: String,
    server: TargetAddr,
    password_hash: [u8; 56],
    security: StreamSecurity,
    transport: StreamTransport,
    dial_opts: DialOptions,
    mux: Option<std::sync::Arc<MuxPool>>,
}

impl TrojanOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("trojan '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .filter(|&p| p != 0)
            .ok_or_else(|| anyhow::anyhow!("trojan '{}' missing server_port", cfg.tag))?;
        let password = cfg
            .password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("trojan '{}' missing password", cfg.tag))?;

        let hash_hex = hex::encode(Sha224::digest(password.as_bytes()));
        let mut password_hash = [0u8; 56];
        password_hash.copy_from_slice(hash_hex.as_bytes());

        let transport_cfg = match &cfg.transport {
            None => None,
            Some(tf) => Some(tf.as_config().ok_or_else(|| {
                anyhow::anyhow!("trojan '{}' transport must be a transport object", cfg.tag)
            })?),
        };
        let transport = StreamTransport::from_config(transport_cfg, cfg.tls.as_ref(), host)
            .with_context(|| format!("trojan '{}' transport config invalid", cfg.tag))?;
        let security = StreamSecurity::from_config(cfg.tls.as_ref(), host, &transport)
            .with_context(|| format!("trojan '{}' TLS/REALITY config invalid", cfg.tag))?;

        let mux = match &cfg.multiplex {
            Some(m) => MuxOptions::from_config(m)?.map(|o| std::sync::Arc::new(MuxPool::new(o))),
            None => None,
        };

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            password_hash,
            security,
            transport,
            dial_opts,
            mux,
        })
    }

    fn build_request_header(&self, cmd: u8, target: &TargetAddr) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(&self.password_hash);
        buf.extend_from_slice(b"\r\n");
        buf.push(cmd);
        target.encode_socks5(&mut buf)?;
        buf.extend_from_slice(b"\r\n");
        Ok(buf)
    }

    async fn dial_underlay(&self, early_hdr: &[u8]) -> Result<(ProxyStream, usize)> {
        let tcp = dial_tcp_stream(&self.server, &self.dial_opts)
            .await
            .with_context(|| format!("trojan '{}' dial server {}", self.tag, self.server))?;
        let hs_timeout = self.dial_opts.connect_timeout;
        let label = format!("trojan '{}'", self.tag);
        let secured = self
            .security
            .wrap_stream_with_resolver(tcp, Some(&self.dial_opts), hs_timeout, &label)
            .await?;
        self.transport
            .wrap(
                secured,
                self.security.is_reality(),
                Some(early_hdr),
                hs_timeout,
            )
            .await
            .with_context(|| format!("trojan '{}' transport handshake failed", self.tag))
    }
    async fn dial_raw_trojan_tcp(&self, target: &TargetAddr) -> Result<ProxyStream> {
        let req_hdr = self.build_request_header(TROJAN_CMD_TCP, target)?;
        let (stream, consumed) = self.dial_underlay(&req_hdr).await?;
        let rem = req_hdr[consumed..].to_vec();
        Ok(Box::new(TrojanTcpStream::new(stream, rem)) as ProxyStream)
    }
}

impl Outbound for TrojanOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Trojan"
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
        if let Some(mux) = &self.mux {
            mux.on_network_change();
        }
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            if let Some(mux) = &self.mux {
                let mux_dst = sing_mux_target();
                return mux
                    .dial_tcp(target, || self.dial_raw_trojan_tcp(&mux_dst))
                    .await;
            }
            self.dial_raw_trojan_tcp(target).await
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
                    .dial_udp(target, true, || self.dial_raw_trojan_tcp(&mux_dst))
                    .await;
            }
            let req_hdr = self.build_request_header(TROJAN_CMD_UDP, target)?;
            let (mut stream, consumed) = self.dial_underlay(&req_hdr).await?;
            if consumed < req_hdr.len() {
                tokio::time::timeout(self.dial_opts.connect_timeout, async {
                    stream.write_all(&req_hdr[consumed..]).await?;
                    stream.flush().await
                })
                .await
                .context("trojan UDP header write timeout")??;
            }
            let (reader, writer) = tokio::io::split(stream);
            Ok(Box::new(TrojanUdpStream {
                reader: Mutex::new(ReplayReader::new(reader)),
                writer: Mutex::new(writer),
            }) as Box<dyn PacketStream>)
        })
    }
}

/// Trojan TCP stream: bundles Trojan auth + destination header with the first write
/// (or flushes header on `poll_flush` for server-speaks-first protocols).
struct TrojanTcpStream<S> {
    inner: S,
    pending_req: Option<Vec<u8>>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl<S> TrojanTcpStream<S> {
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
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrojanTcpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrojanTcpStream<S> {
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
                        "Trojan inner stream closed",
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
                            "Trojan inner stream closed",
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
                        "Trojan inner stream closed",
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

struct TrojanUdpStream<R = ReadHalf<ProxyStream>, W = WriteHalf<ProxyStream>> {
    reader: Mutex<ReplayReader<R>>,
    writer: Mutex<W>,
}

impl<R, W> PacketStream for TrojanUdpStream<R, W>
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
            if data.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Trojan UDP datagram exceeds u16::MAX",
                ));
            }
            let mut pkt = Vec::with_capacity(32 + data.len());
            target.encode_socks5(&mut pkt)?;
            pkt.extend_from_slice(&(data.len() as u16).to_be_bytes());
            pkt.extend_from_slice(b"\r\n");
            pkt.extend_from_slice(data);

            let mut w = self.writer.lock().await;
            w.write_all(&pkt).await?;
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
            let addr = TargetAddr::decode_socks5_async(&mut *r).await?;
            let mut meta = [0u8; 4];
            r.read_exact(&mut meta).await?;
            let len = u16::from_be_bytes([meta[0], meta[1]]) as usize;
            if &meta[2..4] != b"\r\n" {
                r.commit();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed Trojan UDP frame (missing CRLF)",
                ));
            }
            let mut pkt = vec![0u8; len];
            r.read_exact(&mut pkt).await?;
            r.commit();
            let n = len.min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, addr))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn trojan_tcp_and_udp_wire_roundtrip() {
        let cfg = OutboundConfig {
            outbound_type: "trojan".to_string(),
            tag: "tj".to_string(),
            server: Some("127.0.0.1".to_string()),
            server_port: Some(443),
            password: Some("s3cr3t".to_string()),
            ..Default::default()
        };
        let ob = TrojanOutbound::from_config(&cfg, DialOptions::default()).unwrap();
        let target = TargetAddr::from_host_port("example.com", 443);
        let hdr = ob.build_request_header(TROJAN_CMD_TCP, &target).unwrap();
        let expected_hash = hex::encode(Sha224::digest(b"s3cr3t"));
        assert_eq!(expected_hash.len(), 56);
        assert_eq!(&hdr[..56], expected_hash.as_bytes());
        assert_eq!(&hdr[56..59], b"\r\n\x01");
        assert_eq!(&hdr[hdr.len() - 2..], b"\r\n");

        // Verify TrojanTcpStream bundles header + payload on first write
        let (mut srv, cli) = tokio::io::duplex(2048);
        let mut s = TrojanTcpStream::new(cli, hdr.clone());
        s.write_all(b"HELLO").await.unwrap();
        s.flush().await.unwrap();
        let mut got = vec![0u8; hdr.len() + 5];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..hdr.len()], hdr.as_slice());
        assert_eq!(&got[hdr.len()..], b"HELLO");

        // Verify TrojanUdpStream framing roundtrip
        let (srv_u, cli_u) = tokio::io::duplex(2048);
        let (sr, sw) = tokio::io::split(srv_u);
        let (cr, cw) = tokio::io::split(cli_u);
        let client_udp = TrojanUdpStream {
            reader: Mutex::new(ReplayReader::new(cr)),
            writer: Mutex::new(cw),
        };
        let server_udp = TrojanUdpStream {
            reader: Mutex::new(ReplayReader::new(sr)),
            writer: Mutex::new(sw),
        };
        let dst = TargetAddr::from_host_port("8.8.8.8", 53);
        client_udp.send_to(b"dns-query", &dst).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, got_dst) = server_udp.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"dns-query");
        assert_eq!(got_dst, dst);
    }
}
