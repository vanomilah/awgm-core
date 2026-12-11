use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use awgm_proto::config::{InboundConfig, InboundUser};
use awgm_proto::{Network, PacketStream, TargetAddr};
use awgm_router::{MatchContext, RouteAction};

use crate::relay::{InboundRuntime, normalize_sockaddr, parse_listen_addr, relay_tcp};

const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_UDP_ASSOC_UPSTREAMS: usize = 64;

pub async fn run_socks_inbound(cfg: InboundConfig, rt: Arc<InboundRuntime>) -> Result<()> {
    let host = cfg.listen.as_deref().unwrap_or("127.0.0.1");
    let port = cfg
        .listen_port
        .ok_or_else(|| anyhow::anyhow!("socks inbound '{}' missing listen_port", cfg.tag))?;
    let bind_addr = parse_listen_addr(host, port)?;

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("bind socks inbound {} on {}", cfg.tag, bind_addr))?;
    log::info!("SOCKS5 inbound '{}' listening on {}", cfg.tag, bind_addr);

    let cfg = Arc::new(cfg);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("socks5 '{}' accept error: {e}", cfg.tag);
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let peer = normalize_sockaddr(peer);
        let _ = stream.set_nodelay(true);
        let cfg_c = Arc::clone(&cfg);
        let rt_c = Arc::clone(&rt);
        tokio::spawn(async move {
            if let Err(e) = handle_socks5_stream(stream, peer, &cfg_c, rt_c, false).await {
                log::debug!("socks5 {} error: {e:#}", peer);
            }
        });
    }
}

pub async fn handle_socks5_stream(
    mut stream: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
    version_already_read: bool,
) -> Result<()> {
    // L4: Bound the entire SOCKS5 greeting/auth/request handshake by timeout.
    let (cmd, target) = tokio::time::timeout(SOCKS_HANDSHAKE_TIMEOUT, async {
        if !version_already_read {
            let ver = stream.read_u8().await?;
            if ver != 0x05 {
                bail!("unsupported socks version {ver}");
            }
        }
        let nmethods = stream.read_u8().await? as usize;
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;

        let need_auth = !cfg.users.is_empty();
        if need_auth {
            if !methods.contains(&0x02) {
                stream.write_all(&[0x05, 0xFF]).await?;
                bail!("socks5 client does not support username/password auth");
            }
            stream.write_all(&[0x05, 0x02]).await?;
            verify_socks5_auth(&mut stream, &cfg.users).await?;
        } else {
            if !methods.contains(&0x00) {
                stream.write_all(&[0x05, 0xFF]).await?;
                bail!("socks5 client does not support no-auth");
            }
            stream.write_all(&[0x05, 0x00]).await?;
        }

        let mut hdr = [0u8; 3];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            bail!("invalid socks5 request version {}", hdr[0]);
        }
        let cmd = hdr[1];
        let target = TargetAddr::decode_socks5_async(&mut stream).await?;
        Ok::<(u8, TargetAddr), anyhow::Error>((cmd, target))
    })
    .await
    .context("socks5 handshake timeout")??;

    match cmd {
        0x01 => {
            let sniff_enabled =
                cfg.sniff || rt.router.sniff_config(&cfg.tag, Network::Tcp).is_some();
            let decision = rt.router.route(&MatchContext {
                inbound: cfg.tag.clone(),
                network: Network::Tcp,
                source_ip: Some(peer.ip()),
                target: target.clone(),
                protocol: None,
                sniffed_domain: None,
            });
            if decision.action == RouteAction::Reject
                && !(target.domain().is_none() && decision.needs_sniff && sniff_enabled)
            {
                let _ = stream
                    .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(());
            }
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            relay_tcp(
                rt,
                &cfg.tag,
                "socks",
                peer,
                stream,
                target,
                None,
                cfg.sniff,
                cfg.sniff_override_destination,
            )
            .await
        }
        0x03 => handle_socks5_udp_associate(stream, peer, cfg, rt).await,
        other => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported socks5 command {other:#x}");
        }
    }
}

async fn verify_socks5_auth(stream: &mut TcpStream, users: &[InboundUser]) -> Result<()> {
    let ver = stream.read_u8().await?;
    if ver != 0x01 {
        bail!("unsupported socks5 auth subnegotiation version {ver}");
    }
    let ulen = stream.read_u8().await? as usize;
    let mut ubuf = vec![0u8; ulen];
    stream.read_exact(&mut ubuf).await?;
    let plen = stream.read_u8().await? as usize;
    let mut pbuf = vec![0u8; plen];
    stream.read_exact(&mut pbuf).await?;

    let ok = users.iter().any(|u| {
        let eu = u.username.as_bytes();
        let ep = u.password.as_bytes();
        ubuf.len() == eu.len()
            && pbuf.len() == ep.len()
            && bool::from(ubuf.as_slice().ct_eq(eu) & pbuf.as_slice().ct_eq(ep))
    });
    if ok {
        stream.write_all(&[0x01, 0x00]).await?;
        Ok(())
    } else {
        let _ = stream.write_all(&[0x01, 0x01]).await;
        bail!("socks5 auth rejected");
    }
}

async fn handle_socks5_udp_associate(
    mut tcp_ctrl: TcpStream,
    peer: SocketAddr,
    cfg: &InboundConfig,
    rt: Arc<InboundRuntime>,
) -> Result<()> {
    let peer = normalize_sockaddr(peer);
    let local_ip = normalize_sockaddr(tcp_ctrl.local_addr()?).ip();
    let udp_bind = SocketAddr::new(local_ip, 0);
    let udp_sock = Arc::new(UdpSocket::bind(udp_bind).await?);
    let bound = udp_sock.local_addr()?;

    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    match bound.ip() {
        IpAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.octets());
        }
    }
    reply.extend_from_slice(&bound.port().to_be_bytes());
    tcp_ctrl.write_all(&reply).await?;

    let mut buf = vec![0u8; 65_535];
    let mut ctrl_buf = [0u8; 16];
    let mut client_udp: Option<SocketAddr> = None;

    struct UdpUpstreamEntry {
        stream: Arc<Box<dyn PacketStream>>,
        recv_task: tokio::task::JoinHandle<()>,
        last_used: Instant,
    }

    // M6: Couple upstream streams with their receiver tasks so errors and LRU eviction abort
    // tasks immediately without leaking memory or locking out new VLESS UDP destinations.
    let mut upstreams: HashMap<String, UdpUpstreamEntry> = HashMap::new();

    loop {
        tokio::select! {
            ctrl_res = tcp_ctrl.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            udp_res = tokio::time::timeout(Duration::from_secs(60), udp_sock.recv_from(&mut buf)) => {
                let Ok(Ok((n, src))) = udp_res else {
                    break;
                };
                let src = normalize_sockaddr(src);
                // Reject packets from any IP other than the authenticated TCP peer IP.
                if src.ip() != peer.ip() {
                    continue;
                }
                if let Some(bound_client) = client_udp {
                    if src != bound_client {
                        continue;
                    }
                } else {
                    client_udp = Some(src);
                }

                if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                    continue;
                }
                let Ok((target, consumed)) = TargetAddr::decode_socks5_slice(&buf[3..n]) else {
                    continue;
                };
                let payload = &buf[3 + consumed..n];

                let decision = rt.router.route(&MatchContext {
                    inbound: cfg.tag.clone(),
                    network: Network::Udp,
                    source_ip: Some(peer.ip()),
                    target: target.clone(),
                    protocol: None,
                    sniffed_domain: None,
                });
                if decision.action == RouteAction::Reject {
                    continue;
                }
                if decision.action == RouteAction::HijackDns {
                    if let Some(dns) = rt.dns.clone() {
                        let query = payload.to_vec();
                        let reply_target = target.clone();
                        let sock_tx = Arc::clone(&udp_sock);
                        let client_ip = peer.ip();
                        tokio::spawn(async move {
                            if let Some(reply) =
                                dns.handle_query_with_client(&query, Some(client_ip)).await
                            {
                                let mut frame = Vec::with_capacity(32 + reply.len());
                                frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                                if reply_target.encode_socks5(&mut frame).is_ok() {
                                    frame.extend_from_slice(&reply);
                                    let _ = sock_tx.send_to(&frame, src).await;
                                }
                            }
                        });
                    }
                    continue;
                }
                let dial_target = if let Some(d) = decision.resolved_domain {
                    TargetAddr::Domain(d, target.port())
                } else {
                    target
                };
                let Some(ob) = rt.outbounds.get(&decision.outbound) else {
                    continue;
                };

                // Prune finished receiver tasks so dead upstreams are redialed cleanly.
                upstreams.retain(|_, v| !v.recv_task.is_finished());

                // Resolve leaf outbound (through Selector/URLTest) to check whether UDP
                // multiplexes targets (false for VLESS; DirectPacketStream is dual-stack).
                // When the selected leaf is TCP-only (UDP routed to a dynamic backup), key per
                // target so health-check failover is never pinned to a stale shared backup entry.
                let chain = rt.outbounds.resolve_chain(&decision.outbound);
                let leaf_tag = chain
                    .last()
                    .map(|s| s.as_str())
                    .unwrap_or(decision.outbound.as_str());
                let leaf_supports_udp = rt
                    .outbounds
                    .get(leaf_tag)
                    .is_some_and(|leaf| leaf.supports_udp());
                let can_mux = leaf_supports_udp && ob.udp_multiplexes_targets();
                let mut cache_key = if !can_mux {
                    format!("{}|{}|{}", decision.outbound, leaf_tag, dial_target.to_host_port())
                } else {
                    format!("{}|{}", decision.outbound, leaf_tag)
                };

                let stream_arc = if let Some(existing) = upstreams.get_mut(&cache_key) {
                    existing.last_used = Instant::now();
                    Arc::clone(&existing.stream)
                } else {
                    if upstreams.len() >= MAX_UDP_ASSOC_UPSTREAMS
                        && let Some(oldest_key) = upstreams
                            .iter()
                            .min_by_key(|(_, v)| v.last_used)
                            .map(|(k, _)| k.clone())
                        && let Some(evicted) = upstreams.remove(&oldest_key)
                    {
                        evicted.recv_task.abort();
                    }
                    // Bounded so a hung upstream cannot stall the whole association loop.
                    let Ok(Ok(pkt_stream)) = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        awgm_proto::scope_client_ip(peer.ip(), ob.dial_udp(&dial_target)),
                    )
                    .await
                    else {
                        continue;
                    };
                    // Re-check multiplexing after async dial to close any TOCTOU window if a
                    // group selection switched to a non-multiplexing member while dialing.
                    if can_mux && !ob.udp_multiplexes_targets() {
                        cache_key = format!(
                            "{}|{}|{}",
                            decision.outbound,
                            leaf_tag,
                            dial_target.to_host_port()
                        );
                    }
                    let pkt_arc = Arc::new(pkt_stream);
                    let pkt_rx = Arc::clone(&pkt_arc);
                    let sock_tx = Arc::clone(&udp_sock);
                    let c_addr = src;
                    let recv_task = tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65_535];
                        let mut frame = Vec::with_capacity(65_535);
                        while let Ok((rn, from_addr)) = pkt_rx.recv_from(&mut rbuf).await {
                            frame.clear();
                            frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                            if from_addr.encode_socks5(&mut frame).is_ok() {
                                frame.extend_from_slice(&rbuf[..rn]);
                                let _ = sock_tx.send_to(&frame, c_addr).await;
                            }
                        }
                    });
                    if let Some(replaced) = upstreams.insert(
                        cache_key.clone(),
                        UdpUpstreamEntry {
                            stream: Arc::clone(&pkt_arc),
                            recv_task,
                            last_used: Instant::now(),
                        },
                    ) {
                        replaced.recv_task.abort();
                    }
                    pkt_arc
                };

                if stream_arc.send_to(payload, &dial_target).await.is_err()
                    && let Some(removed) = upstreams.remove(&cache_key)
                {
                    removed.recv_task.abort();
                }
            }
        }
    }

    for (_, entry) in upstreams {
        entry.recv_task.abort();
    }
    Ok(())
}
