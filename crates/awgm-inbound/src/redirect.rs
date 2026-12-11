use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::TcpListener;

use awgm_proto::TargetAddr;
use awgm_proto::config::InboundConfig;

use crate::relay::{
    InboundRuntime, is_self_listen_target, normalize_sockaddr, parse_listen_addr, relay_tcp,
};

pub async fn run_redirect_inbound(cfg: InboundConfig, rt: Arc<InboundRuntime>) -> Result<()> {
    let host = cfg.listen.as_deref().unwrap_or("0.0.0.0");
    let port = cfg
        .listen_port
        .ok_or_else(|| anyhow::anyhow!("redirect inbound '{}' missing listen_port", cfg.tag))?;
    let bind_addr = parse_listen_addr(host, port)?;

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("bind redirect inbound '{}' on {}", cfg.tag, bind_addr))?;
    log::info!("Redirect inbound '{}' listening on {}", cfg.tag, bind_addr);

    let cfg = Arc::new(cfg);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => match e.kind() {
                io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset => continue,
                _ => {
                    log::warn!("Redirect inbound '{}' accept error: {e}; retrying", cfg.tag);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        tokio::spawn(async move {
            let Ok(local_raw) = stream.local_addr() else {
                return;
            };
            let local = normalize_sockaddr(local_raw);
            match get_original_dst(&stream) {
                Ok(orig_raw) => {
                    let orig = normalize_sockaddr(orig_raw);
                    if orig == local || is_self_listen_target(orig, bind_addr) {
                        log::debug!(
                            "redirect '{}' dropping self-looped connection to {orig}",
                            cfg_c.tag
                        );
                        return;
                    }
                    let target = TargetAddr::Ip(orig);
                    if let Err(e) = relay_tcp(
                        rt_c,
                        &cfg_c.tag,
                        "redirect",
                        peer,
                        stream,
                        target,
                        None,
                        cfg_c.sniff,
                        cfg_c.sniff_override_destination,
                    )
                    .await
                    {
                        log::debug!("redirect {} -> {} error: {e:#}", peer, orig);
                    }
                }
                Err(e) => {
                    log::debug!("redirect SO_ORIGINAL_DST failed for {}: {e:#}", peer);
                }
            }
        });
    }
}

#[cfg(target_os = "linux")]
pub fn get_original_dst(stream: &tokio::net::TcpStream) -> Result<SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::unix::io::AsRawFd;

    const SO_ORIGINAL_DST: libc::c_int = 80;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

    let fd = stream.as_raw_fd();
    let local = stream.local_addr()?;
    // M11: On dual-stack `[::]` listeners, IPv4 clients arrive with IPv4-mapped IPv6 addresses
    // (`::ffff:a.b.c.d`) and must query IPv4 conntrack via `SOL_IP` / `SO_ORIGINAL_DST`.
    let is_v4 = match local.ip() {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
    };

    if is_v4 {
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                SO_ORIGINAL_DST,
                (&mut sa as *mut libc::sockaddr_in).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
        let port = u16::from_be(sa.sin_port);
        Ok(SocketAddr::new(IpAddr::V4(ip), port))
    } else {
        let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                IP6T_SO_ORIGINAL_DST,
                (&mut sa as *mut libc::sockaddr_in6).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
        let port = u16::from_be(sa.sin6_port);
        Ok(SocketAddr::new(IpAddr::V6(ip), port))
    }
}

#[cfg(not(target_os = "linux"))]
pub fn get_original_dst(_stream: &tokio::net::TcpStream) -> Result<SocketAddr> {
    anyhow::bail!("SO_ORIGINAL_DST redirect inbound is only supported on Linux")
}
