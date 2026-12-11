use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use awgm_proto::{BoxFuture, PacketStream, ProxyStream, TargetAddr};

use crate::replay::ReplayReader;

pub const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";
const UOT_ATYP_IPV4: u8 = 0x00;
const UOT_ATYP_IPV6: u8 = 0x01;
const UOT_ATYP_DOMAIN: u8 = 0x02;

/// Bidirectional sing-box UoT v2 (`SagerNet/sing/common/uot`) packet stream over any `AsyncRead`/`AsyncWrite`.
pub struct UotV2PacketStream<R = ReadHalf<ProxyStream>, W = WriteHalf<ProxyStream>> {
    reader: Mutex<ReplayReader<R>>,
    writer: Mutex<W>,
}

impl UotV2PacketStream<ReadHalf<ProxyStream>, WriteHalf<ProxyStream>> {
    pub fn from_stream(stream: ProxyStream) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(ReplayReader::new(r)),
            writer: Mutex::new(w),
        }
    }
}

impl<R, W> UotV2PacketStream<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader: Mutex::new(ReplayReader::new(reader)),
            writer: Mutex::new(writer),
        }
    }
}

/// Encodes the sing-box UoT v2 request header (`is_connect = 0` + `SocksaddrSerializer(0.0.0.0:0)`).
/// Upstream `SagerNet/sing/common/uot/protocol.go` uses SOCKS5 ATYPs (`0x01=IPv4`) for `Request.Destination`,
/// distinct from `uot.AddrParser` (`0x00=IPv4`) used for per-packet headers inside `UotV2PacketStream`.
pub fn encode_uot_v2_request_header(out: &mut Vec<u8>) -> io::Result<()> {
    out.push(0x00); // is_connect = 0 (multi-destination packet mode)
    TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).encode_socks5(out)
}

/// Encodes `TargetAddr` in sing-box `SagerNet/sing/common/uot` `AddrParser` wire format
/// (`0x00=IPv4`, `0x01=IPv6`, `0x02=Domain`, followed by `port` in big-endian).
pub fn encode_uot_addr(target: &TargetAddr, out: &mut Vec<u8>) -> io::Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(UOT_ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(UOT_ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UoT v2 domain must be 1..=255 bytes",
                ));
            }
            out.push(UOT_ATYP_DOMAIN);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

pub async fn decode_uot_addr_async<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<TargetAddr> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    match atyp[0] {
        UOT_ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            r.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        UOT_ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            r.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        UOT_ATYP_DOMAIN => {
            let mut len_b = [0u8; 1];
            r.read_exact(&mut len_b).await?;
            let dlen = len_b[0] as usize;
            let mut buf = vec![0u8; dlen + 2];
            r.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf[..dlen].to_vec()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in UoT v2 domain")
            })?;
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            Ok(TargetAddr::Domain(host, port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported UoT v2 ATYP {other:#04x}"),
        )),
    }
}

impl<R, W> PacketStream for UotV2PacketStream<R, W>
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
                    "UoT v2 datagram exceeds u16::MAX",
                ));
            }
            let mut pkt = Vec::with_capacity(32 + data.len());
            encode_uot_addr(target, &mut pkt)?;
            pkt.extend_from_slice(&(data.len() as u16).to_be_bytes());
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
            let addr = decode_uot_addr_async(&mut *r).await?;
            let mut len_b = [0u8; 2];
            r.read_exact(&mut len_b).await?;
            let len = u16::from_be_bytes(len_b) as usize;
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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[tokio::test]
    async fn uot_v2_roundtrips_ipv4_ipv6_and_domain_packets() {
        let (srv, cli) = tokio::io::duplex(4096);
        let client_ps = UotV2PacketStream::from_stream(Box::new(cli));
        let server_ps = UotV2PacketStream::from_stream(Box::new(srv));

        let targets = [
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
                53,
            )),
            TargetAddr::Domain("dns.google".to_string(), 53),
        ];

        for (i, t) in targets.iter().enumerate() {
            let msg = format!("pkt-{i}");
            client_ps.send_to(msg.as_bytes(), t).await.unwrap();
            let mut buf = [0u8; 64];
            let (n, got_t) = server_ps.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], msg.as_bytes());
            assert_eq!(&got_t, t);
        }
    }
}
