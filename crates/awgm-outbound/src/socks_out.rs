use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, bail};
use base64::Engine;
use http::Uri;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;

use awgm_proto::config::OutboundConfig;
use awgm_proto::{BoxFuture, Outbound, PacketStream, ProxyStream, TargetAddr};

use crate::direct::{DialOptions, connect_udp_with_fallback, dial_tcp_stream, dial_udp_via_detour};
use crate::transport::{
    PrefixedStream, StreamSecurity, StreamTransport, validate_header_name, validate_header_val,
};

const MAX_HTTP_CONNECT_HDR: usize = 16_384;

/// Pure-Rust SOCKS5 outbound (RFC 1928 + RFC 1929 auth) supporting TCP CONNECT,
/// UDP ASSOCIATE, and `detour` chaining.
pub struct SocksOutbound {
    tag: String,
    server: TargetAddr,
    username: Option<String>,
    password: Option<String>,
    udp_enabled: bool,
    dial_opts: DialOptions,
}

impl SocksOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("socks '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .filter(|&p| p != 0)
            .ok_or_else(|| anyhow::anyhow!("socks '{}' missing server_port", cfg.tag))?;
        if let Some(ver) = cfg
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && ver != "5"
        {
            bail!(
                "socks '{}' unsupported version '{ver}' (only '5' supported)",
                cfg.tag
            );
        }
        let username = cfg.username.clone().filter(|s| !s.is_empty());
        let password = cfg.password.clone().filter(|s| !s.is_empty());
        if let Some(u) = &username
            && u.len() > 255
        {
            bail!("socks '{}' username exceeds 255 bytes", cfg.tag);
        }
        if let Some(p) = &password
            && p.len() > 255
        {
            bail!("socks '{}' password exceeds 255 bytes", cfg.tag);
        }
        let udp_enabled = cfg
            .network
            .as_deref()
            .map(|n| {
                let low = n.to_ascii_lowercase();
                low.is_empty() || low.contains("udp")
            })
            .unwrap_or(true);

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            username,
            password,
            udp_enabled,
            dial_opts,
        })
    }

    async fn handshake_and_command(
        &self,
        stream: &mut ProxyStream,
        cmd: u8,
        target: &TargetAddr,
    ) -> Result<TargetAddr> {
        let has_auth = self.username.is_some() || self.password.is_some();
        if has_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        stream.flush().await?;

        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice[0] != 0x05 {
            bail!("socks '{}' invalid server version {}", self.tag, choice[0]);
        }
        match choice[1] {
            0x00 => {}
            0x02 => {
                if !has_auth {
                    bail!(
                        "socks '{}' server demanded auth but no credentials configured",
                        self.tag
                    );
                }
                let u = self.username.as_deref().unwrap_or("").as_bytes();
                let p = self.password.as_deref().unwrap_or("").as_bytes();
                let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                auth.push(0x01);
                auth.push(u.len() as u8);
                auth.extend_from_slice(u);
                auth.push(p.len() as u8);
                auth.extend_from_slice(p);
                stream.write_all(&auth).await?;
                stream.flush().await?;

                let mut resp = [0u8; 2];
                stream.read_exact(&mut resp).await?;
                if resp[0] != 0x01 || resp[1] != 0x00 {
                    bail!(
                        "socks '{}' username/password authentication rejected (status={})",
                        self.tag,
                        resp[1]
                    );
                }
            }
            0xFF => bail!(
                "socks '{}' server rejected all authentication methods",
                self.tag
            ),
            other => bail!("socks '{}' unsupported auth method {other:#x}", self.tag),
        }

        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, cmd, 0x00]);
        target.encode_socks5(&mut req)?;
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut rep_hdr = [0u8; 3];
        stream.read_exact(&mut rep_hdr).await?;
        if rep_hdr[0] != 0x05 {
            bail!("socks '{}' invalid reply version {}", self.tag, rep_hdr[0]);
        }
        if rep_hdr[1] != 0x00 {
            bail!(
                "socks '{}' command {cmd:#x} failed with reply code {:#x}",
                self.tag,
                rep_hdr[1]
            );
        }
        let bnd_addr = TargetAddr::decode_socks5_async(stream).await?;
        Ok(bnd_addr)
    }
}

impl Outbound for SocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "Socks5"
    }

    fn supports_udp(&self) -> bool {
        if !self.udp_enabled {
            return false;
        }
        if let Some(detour) = &self.dial_opts.detour {
            return detour.supports_udp();
        }
        true
    }

    fn udp_multiplexes_targets(&self) -> bool {
        true
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let mut stream = dial_tcp_stream(&self.server, &self.dial_opts)
                .await
                .with_context(|| format!("socks '{}' dial server {}", self.tag, self.server))?;
            tokio::time::timeout(
                self.dial_opts.connect_timeout,
                self.handshake_and_command(&mut stream, 0x01, target),
            )
            .await
            .with_context(|| format!("socks '{}' CONNECT timeout", self.tag))??;
            Ok(stream)
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        Box::pin(async move {
            if !self.udp_enabled {
                bail!("socks '{}' UDP is disabled by network filter", self.tag);
            }
            let mut ctrl = dial_tcp_stream(&self.server, &self.dial_opts)
                .await
                .with_context(|| format!("socks '{}' dial server {}", self.tag, self.server))?;
            let zero = TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                0,
            ));
            let bnd = tokio::time::timeout(
                self.dial_opts.connect_timeout,
                self.handshake_and_command(&mut ctrl, 0x03, &zero),
            )
            .await
            .with_context(|| format!("socks '{}' UDP ASSOCIATE timeout", self.tag))??;

            // RFC 1928 NAT quirk: substitute server host if BND.ADDR is 0.0.0.0 or ::
            let relay_target = match &bnd {
                TargetAddr::Ip(sa) if sa.ip().is_unspecified() => {
                    TargetAddr::from_host_port(&self.server.host_string(), sa.port())
                }
                _ => bnd,
            };
            if relay_target.port() == 0 {
                bail!("socks '{}' UDP ASSOCIATE returned port 0", self.tag);
            }

            let backend = if self.dial_opts.detour.is_some() {
                let ps = dial_udp_via_detour(&relay_target, &self.dial_opts).await?;
                SocksUdpBackend::Detour(ps, relay_target)
            } else {
                let (sock, _) = connect_udp_with_fallback(&relay_target, &self.dial_opts).await?;
                SocksUdpBackend::Direct(sock)
            };

            // Monitor the SOCKS5 TCP control connection using a watch channel (zero lost wakeups):
            // per RFC 1928 §7, UDP association ends as soon as the TCP control connection closes.
            let (ctrl_closed_tx, ctrl_closed_rx) = watch::channel(false);
            let ctrl_task = tokio::spawn(async move {
                let mut discard = [0u8; 64];
                loop {
                    match ctrl.read(&mut discard).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                let _ = ctrl_closed_tx.send(true);
            });

            Ok(Box::new(Socks5UdpStream {
                ctrl_closed_rx,
                ctrl_task,
                backend,
                rx_scratch: tokio::sync::Mutex::new(vec![0u8; 65_535]),
            }) as Box<dyn PacketStream>)
        })
    }
}

enum SocksUdpBackend {
    Direct(UdpSocket),
    Detour(Box<dyn PacketStream>, TargetAddr),
}

struct Socks5UdpStream {
    ctrl_closed_rx: watch::Receiver<bool>,
    ctrl_task: tokio::task::JoinHandle<()>,
    backend: SocksUdpBackend,
    rx_scratch: tokio::sync::Mutex<Vec<u8>>,
}

impl Drop for Socks5UdpStream {
    fn drop(&mut self) {
        self.ctrl_task.abort();
    }
}

fn normalize_sa(sa: SocketAddr) -> SocketAddr {
    match sa {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => sa,
        },
        SocketAddr::V4(_) => sa,
    }
}

fn socks_relay_matches(expected: &TargetAddr, from: &TargetAddr) -> bool {
    match expected {
        TargetAddr::Ip(exp) => match from {
            TargetAddr::Ip(got) => normalize_sa(*got) == normalize_sa(*exp),
            TargetAddr::Domain(_, p) => *p == exp.port(),
        },
        TargetAddr::Domain(exp_d, exp_p) => match from {
            TargetAddr::Domain(got_d, p) => *p == *exp_p && got_d.eq_ignore_ascii_case(exp_d),
            TargetAddr::Ip(got) => got.port() == *exp_p,
        },
    }
}

impl PacketStream for Socks5UdpStream {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if *self.ctrl_closed_rx.borrow() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "SOCKS5 UDP control TCP connection closed",
                ));
            }
            let mut pkt = Vec::with_capacity(32 + data.len());
            pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(0)
            target.encode_socks5(&mut pkt)?;
            pkt.extend_from_slice(data);
            match &self.backend {
                SocksUdpBackend::Direct(sock) => {
                    sock.send(&pkt).await?;
                }
                SocksUdpBackend::Detour(ps, relay) => {
                    ps.send_to(&pkt, relay).await?;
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
            let mut raw = self.rx_scratch.lock().await;
            let mut closed_rx = self.ctrl_closed_rx.clone();
            loop {
                if *closed_rx.borrow() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "SOCKS5 UDP control TCP connection closed",
                    ));
                }
                if raw.len() < 65_535 {
                    raw.resize(65_535, 0);
                }
                let n = match &self.backend {
                    SocksUdpBackend::Direct(sock) => {
                        tokio::select! {
                            biased;
                            _ = closed_rx.wait_for(|&closed| closed) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "SOCKS5 UDP control TCP connection closed",
                                ));
                            }
                            res = sock.recv(&mut raw) => res?,
                        }
                    }
                    SocksUdpBackend::Detour(ps, relay) => {
                        let (rn, from_addr) = tokio::select! {
                            biased;
                            _ = closed_rx.wait_for(|&closed| closed) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "SOCKS5 UDP control TCP connection closed",
                                ));
                            }
                            res = ps.recv_from(&mut raw) => res?,
                        };
                        if !socks_relay_matches(relay, &from_addr) {
                            continue;
                        }
                        rn
                    }
                };
                if n < 4 || raw[0] != 0 || raw[1] != 0 || raw[2] != 0 {
                    continue;
                }
                let Ok((addr, consumed)) = TargetAddr::decode_socks5_slice(&raw[3..n]) else {
                    continue;
                };
                let payload = &raw[3 + consumed..n];
                let copy_n = payload.len().min(buf.len());
                buf[..copy_n].copy_from_slice(&payload[..copy_n]);
                return Ok((copy_n, addr));
            }
        })
    }
}

/// Pure-Rust HTTP CONNECT outbound supporting optional Basic Auth, TLS, custom headers, and `detour`.
pub struct HttpOutbound {
    tag: String,
    server: TargetAddr,
    auth_header: Option<String>,
    extra_headers: Vec<(String, String)>,
    security: StreamSecurity,
    dial_opts: DialOptions,
}

impl HttpOutbound {
    pub fn from_config(cfg: &OutboundConfig, dial_opts: DialOptions) -> Result<Self> {
        let host = cfg
            .server
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("http '{}' missing server", cfg.tag))?;
        let port = cfg
            .server_port
            .filter(|&p| p != 0)
            .ok_or_else(|| anyhow::anyhow!("http '{}' missing server_port", cfg.tag))?;

        let user = cfg.username.as_deref().unwrap_or("");
        let pass = cfg.password.as_deref().unwrap_or("");
        let auth_header = if !user.is_empty() || !pass.is_empty() {
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            Some(format!("Basic {encoded}"))
        } else {
            None
        };

        let mut extra_headers = Vec::new();
        for (k, vals) in &cfg.headers {
            // RFC 7230 OWS trimming (SP/HTAB only so leading/trailing CR/LF are rejected)
            let key = k.trim_matches(|c| c == ' ' || c == '\t');
            validate_header_name(key)?;
            if key.eq_ignore_ascii_case("host") || key.eq_ignore_ascii_case("proxy-authorization") {
                continue;
            }
            for raw_v in &vals.0 {
                let val = raw_v.trim_matches(|c| c == ' ' || c == '\t');
                validate_header_val(key, val)?;
                extra_headers.push((key.to_string(), val.to_string()));
            }
        }

        let security = StreamSecurity::from_config(cfg.tls.as_ref(), host, &StreamTransport::None)
            .with_context(|| format!("http '{}' TLS config invalid", cfg.tag))?;

        Ok(Self {
            tag: cfg.tag.clone(),
            server: TargetAddr::from_host_port(host, port),
            auth_header,
            extra_headers,
            security,
            dial_opts,
        })
    }
}

impl Outbound for HttpOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "HTTP"
    }

    fn supports_udp(&self) -> bool {
        false
    }

    fn detour_tag(&self) -> Option<&str> {
        self.dial_opts.detour_tag()
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>> {
        Box::pin(async move {
            let authority = format_validated_connect_authority(target)
                .with_context(|| format!("http '{}' invalid target authority", self.tag))?;

            let tcp = dial_tcp_stream(&self.server, &self.dial_opts)
                .await
                .with_context(|| format!("http '{}' dial server {}", self.tag, self.server))?;
            let label = format!("http '{}'", self.tag);
            let mut stream = self
                .security
                .wrap_stream_with_resolver(
                    tcp,
                    Some(&self.dial_opts),
                    self.dial_opts.connect_timeout,
                    &label,
                )
                .await?;

            let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
            if let Some(auth) = &self.auth_header {
                req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
            }
            for (k, v) in &self.extra_headers {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
            req.push_str("\r\n");

            let leftover = tokio::time::timeout(self.dial_opts.connect_timeout, async {
                stream.write_all(req.as_bytes()).await?;
                stream.flush().await?;

                let mut buf = Vec::with_capacity(512);
                let header_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    if buf.len() >= MAX_HTTP_CONNECT_HDR {
                        bail!(
                            "http '{}' CONNECT response headers exceeded {MAX_HTTP_CONNECT_HDR} bytes",
                            self.tag
                        );
                    }
                    let mut tmp = [0u8; 1024];
                    let n = stream.read(&mut tmp).await?;
                    if n == 0 {
                        bail!(
                            "http '{}' closed connection during CONNECT response",
                            self.tag
                        );
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };

                let head = std::str::from_utf8(&buf[..header_end])
                    .context("HTTP CONNECT response not UTF-8")?;
                let status_line = head.split("\r\n").next().unwrap_or("");
                let code = status_line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
                if !(200..300).contains(&code) {
                    bail!(
                        "http '{}' CONNECT rejected with HTTP {code} ({status_line})",
                        self.tag
                    );
                }
                Ok::<Vec<u8>, anyhow::Error>(buf[header_end + 4..].to_vec())
            })
            .await
            .with_context(|| format!("http '{}' CONNECT timeout", self.tag))??;

            if leftover.is_empty() {
                Ok(stream)
            } else {
                Ok(Box::new(PrefixedStream::new(stream, leftover)) as ProxyStream)
            }
        })
    }
}

fn format_validated_connect_authority(target: &TargetAddr) -> Result<String> {
    let authority = match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
        TargetAddr::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
        TargetAddr::Domain(host, port) => {
            let clean = host.trim_start_matches('[').trim_end_matches(']');
            if clean.is_empty()
                || clean
                    .bytes()
                    .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'?' | b'#'))
            {
                bail!("invalid CONNECT host '{host}'");
            }
            if clean.parse::<Ipv6Addr>().is_ok() {
                format!("[{clean}]:{port}")
            } else {
                format!("{clean}:{port}")
            }
        }
    };
    let uri = Uri::builder()
        .authority(authority.as_str())
        .build()
        .with_context(|| format!("invalid HTTP CONNECT authority '{authority}'"))?;
    let auth = uri
        .authority()
        .ok_or_else(|| anyhow::anyhow!("missing authority in '{authority}'"))?;
    if auth.host().is_empty() || auth.port_u16().is_none() || auth.as_str().contains('@') {
        bail!("invalid HTTP CONNECT authority '{authority}'");
    }
    Ok(authority)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn socks5_outbound_auth_and_tcp_connect_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 4];
            s.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x02, 0x00, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();

            let mut auth_hdr = [0u8; 2];
            s.read_exact(&mut auth_hdr).await.unwrap();
            assert_eq!(auth_hdr[0], 0x01);
            let mut u = vec![0u8; auth_hdr[1] as usize];
            s.read_exact(&mut u).await.unwrap();
            let plen = s.read_u8().await.unwrap() as usize;
            let mut p = vec![0u8; plen];
            s.read_exact(&mut p).await.unwrap();
            assert_eq!(u, b"alice");
            assert_eq!(p, b"secret");
            s.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req_hdr = [0u8; 3];
            s.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr, [0x05, 0x01, 0x00]);
            let dst = TargetAddr::decode_socks5_async(&mut s).await.unwrap();
            assert_eq!(dst, TargetAddr::from_host_port("example.com", 443));
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90])
                .await
                .unwrap();

            let mut msg = [0u8; 4];
            s.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"PING");
            s.write_all(b"PONG").await.unwrap();
        });

        let cfg = OutboundConfig {
            outbound_type: "socks".to_string(),
            tag: "s5".to_string(),
            server: Some(addr.ip().to_string()),
            server_port: Some(addr.port()),
            username: Some("alice".to_string()),
            password: Some("secret".to_string()),
            ..Default::default()
        };
        let ob = SocksOutbound::from_config(&cfg, DialOptions::default()).unwrap();
        let mut stream = ob
            .dial_tcp(&TargetAddr::from_host_port("example.com", 443))
            .await
            .unwrap();
        stream.write_all(b"PING").await.unwrap();
        stream.flush().await.unwrap();
        let mut got = [0u8; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"PONG");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_outbound_udp_associate_zero_bnd_and_ctrl_eof() {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let udp_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_relay.local_addr().unwrap().port();
        let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();

        let srv = tokio::spawn(async move {
            let (mut ctrl, _) = tcp_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            ctrl.read_exact(&mut g).await.unwrap();
            ctrl.write_all(&[0x05, 0x00]).await.unwrap();

            let mut req_hdr = [0u8; 3];
            ctrl.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr, [0x05, 0x03, 0x00]);
            let _ = TargetAddr::decode_socks5_async(&mut ctrl).await.unwrap();
            // Reply with 0.0.0.0:<udp_port> to verify RFC 1928 unspecified BND.ADDR substitution
            let mut rep = vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0];
            rep.extend_from_slice(&udp_port.to_be_bytes());
            ctrl.write_all(&rep).await.unwrap();
            ctrl.flush().await.unwrap();

            // Echo one SOCKS5 UDP datagram back
            let mut ubuf = [0u8; 2048];
            let (n, peer) = udp_relay.recv_from(&mut ubuf).await.unwrap();
            assert_eq!(&ubuf[0..3], &[0, 0, 0]);
            let (dst, consumed) = TargetAddr::decode_socks5_slice(&ubuf[3..n]).unwrap();
            assert_eq!(dst, TargetAddr::from_host_port("8.8.8.8", 53));
            assert_eq!(&ubuf[3 + consumed..n], b"QUERY");
            let mut reply = vec![0, 0, 0];
            dst.encode_socks5(&mut reply).unwrap();
            reply.extend_from_slice(b"ANSWER");
            udp_relay.send_to(&reply, peer).await.unwrap();

            let _ = close_rx.await;
            drop(ctrl);
        });

        let cfg = OutboundConfig {
            outbound_type: "socks".to_string(),
            tag: "s5-u".to_string(),
            server: Some(tcp_addr.ip().to_string()),
            server_port: Some(tcp_addr.port()),
            ..Default::default()
        };
        let ob = SocksOutbound::from_config(&cfg, DialOptions::default()).unwrap();
        let target = TargetAddr::from_host_port("8.8.8.8", 53);
        let ps = ob.dial_udp(&target).await.unwrap();
        ps.send_to(b"QUERY", &target).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n, from) = ps.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"ANSWER");
        assert_eq!(from, target);

        // Closing TCP control channel must wake and terminate recv_from promptly
        let _ = close_tx.send(());
        let err = tokio::time::timeout(std::time::Duration::from_secs(2), ps.recv_from(&mut rbuf))
            .await
            .expect("recv_from must wake on control TCP EOF")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn http_outbound_connect_auth_leftover_and_non_2xx_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            // Connection 1: 200 OK + leftover
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with("CONNECT example.org:443 HTTP/1.1\r\n"));
            let expected_auth = base64::engine::general_purpose::STANDARD.encode("bob:pw");
            assert!(req.contains(&format!("Proxy-Authorization: Basic {expected_auth}")));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nBANNER")
                .await
                .unwrap();
            let mut echo = [0u8; 2];
            s.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"OK");

            // Connection 2: 407 Proxy Authentication Required -> must error
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = s2.read(&mut buf).await.unwrap();
            s2.write_all(b"HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });

        let cfg = OutboundConfig {
            outbound_type: "http".to_string(),
            tag: "http-out".to_string(),
            server: Some(addr.ip().to_string()),
            server_port: Some(addr.port()),
            username: Some("bob".to_string()),
            password: Some("pw".to_string()),
            ..Default::default()
        };
        let ob = HttpOutbound::from_config(&cfg, DialOptions::default()).unwrap();
        let mut stream = ob
            .dial_tcp(&TargetAddr::from_host_port("example.org", 443))
            .await
            .unwrap();
        let mut got = [0u8; 6];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"BANNER");
        stream.write_all(b"OK").await.unwrap();
        stream.flush().await.unwrap();

        assert!(
            ob.dial_tcp(&TargetAddr::from_host_port("example.org", 443))
                .await
                .is_err()
        );
        srv.await.unwrap();

        // Trailing LF in header value must be rejected (OWS trimming only)
        let mut bad_hdrs = std::collections::HashMap::new();
        bad_hdrs.insert(
            "X-Test".to_string(),
            awgm_proto::config::StringOrVec(vec!["ok\r\n".to_string()]),
        );
        let bad_cfg = OutboundConfig {
            outbound_type: "http".to_string(),
            tag: "h-bad".to_string(),
            server: Some("127.0.0.1".to_string()),
            server_port: Some(8080),
            headers: bad_hdrs,
            ..Default::default()
        };
        assert!(HttpOutbound::from_config(&bad_cfg, DialOptions::default()).is_err());

        // CONNECT authority validation: rejects userinfo, path, empty host; brackets raw IPv6
        assert!(format_validated_connect_authority(&TargetAddr::Domain("".into(), 443)).is_err());
        assert!(
            format_validated_connect_authority(&TargetAddr::Domain("user@evil.test".into(), 443))
                .is_err()
        );
        assert!(
            format_validated_connect_authority(&TargetAddr::Domain("evil.test/path".into(), 443))
                .is_err()
        );
        assert_eq!(
            format_validated_connect_authority(&TargetAddr::Domain("2001:db8::1".into(), 443))
                .unwrap(),
            "[2001:db8::1]:443"
        );
    }
}
