use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};

use awgm_proto::config::{InboundConfig, InboundUser};
use awgm_proto::{Network, TargetAddr};
use awgm_router::{MatchContext, RouteAction};

use crate::relay::{
    InboundRuntime, canonicalize_inbound_target, normalize_sockaddr, parse_listen_addr, relay_tcp,
};

const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(target_pointer_width = "32")]
const MAX_SOCKS_UDP_ASSOCS: usize = 32;
#[cfg(not(target_pointer_width = "32"))]
const MAX_SOCKS_UDP_ASSOCS: usize = 128;
#[cfg(target_pointer_width = "32")]
const MAX_UDP_ASSOC_UPSTREAMS: usize = 16;
#[cfg(not(target_pointer_width = "32"))]
const MAX_UDP_ASSOC_UPSTREAMS: usize = 64;
#[cfg(target_pointer_width = "32")]
const SOCKS_UDP_BUF_SIZE: usize = 4096;
#[cfg(not(target_pointer_width = "32"))]
const SOCKS_UDP_BUF_SIZE: usize = 8192;
const MAX_SOCKS_DNS_TASKS: usize = 64;
const SOCKS_UDP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS_UDP_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

static SOCKS_UDP_ASSOC_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
static SOCKS_DNS_TASK_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn has_dynamic_selector_in_udp_path(
    root_tag: &str,
    outbounds: &awgm_outbound::OutboundRegistry,
) -> bool {
    let mut visited = HashSet::new();
    let mut stack = vec![root_tag.to_string()];
    while let Some(tag) = stack.pop() {
        if visited.len() >= 64 {
            return true;
        }
        if !visited.insert(tag.clone()) {
            continue;
        }
        let Some(ob) = outbounds.get(&tag) else {
            return true;
        };
        if ob.kind() == "Selector" {
            return true;
        }
        if let Some(members) = ob.all_members() {
            for m in members {
                if !visited.contains(&m) {
                    stack.push(m);
                }
            }
        } else if ob.kind().eq_ignore_ascii_case("direct")
            && let Some(detour) = ob.detour_tag()
            && !visited.contains(detour)
        {
            stack.push(detour.to_string());
        }
    }
    false
}

/// Resolve the concrete outbound to dial for a SOCKS5 UDP associate packet and whether its
/// `PacketStream` can safely be shared across multiple destinations (`can_mux`).
///
/// Unwraps top-level `Selector` groups to pin the chosen member before inspecting
/// `udp_multiplexes_targets()` and dialing, preventing a TOCTOU race where a concurrent Clash API
/// switch swaps a multiplexing member for a single-target one. Does not unwrap
/// `URLTest`/`Fallback` (preserving failover) or `detour` chains, and fails closed (`can_mux =
/// false`) if any nested `Selector` is reachable (including via `Direct` detours) or if the
/// currently selected primary leaf does not support UDP.
fn resolve_socks_udp_mux_policy(
    outbound_tag: &str,
    outbounds: &awgm_outbound::OutboundRegistry,
) -> Option<(awgm_proto::OutboundRef, String, String, bool)> {
    let mut dial_ob = outbounds.get(outbound_tag)?;
    let mut resolved_tag = outbound_tag.to_string();
    let mut seen_sel = HashSet::new();
    seen_sel.insert(resolved_tag.clone());
    for _ in 0..8 {
        if dial_ob.kind() != "Selector" {
            break;
        }
        let Some(next) = dial_ob.selected() else {
            break;
        };
        if !seen_sel.insert(next.clone()) {
            break;
        }
        let Some(next_ob) = outbounds.get(&next) else {
            break;
        };
        resolved_tag = next;
        dial_ob = next_ob;
    }

    let mut selected_ob = Arc::clone(&dial_ob);
    let mut seen_grp = HashSet::new();
    seen_grp.insert(resolved_tag.clone());
    for _ in 0..8 {
        let next = if let Some(sel) = selected_ob.selected() {
            sel
        } else if selected_ob.kind().eq_ignore_ascii_case("direct")
            && let Some(detour) = selected_ob.detour_tag()
        {
            detour.to_string()
        } else {
            break;
        };
        if !seen_grp.insert(next.clone()) {
            break;
        }
        let Some(next_ob) = outbounds.get(&next) else {
            break;
        };
        selected_ob = next_ob;
    }

    let chain = outbounds.resolve_chain(&resolved_tag);
    let leaf_tag = chain
        .last()
        .cloned()
        .unwrap_or_else(|| resolved_tag.clone());
    let selected_has_unresolved_direct_detour =
        selected_ob.kind().eq_ignore_ascii_case("direct") && selected_ob.detour_tag().is_some();
    let can_mux = dial_ob.kind() != "Selector"
        && selected_ob.selected().is_none()
        && !selected_has_unresolved_direct_detour
        && selected_ob.supports_udp()
        && dial_ob.supports_udp()
        && dial_ob.udp_multiplexes_targets()
        && !has_dynamic_selector_in_udp_path(&resolved_tag, outbounds);
    Some((dial_ob, resolved_tag, leaf_tag, can_mux))
}

fn socks_udp_assoc_sem() -> &'static Arc<Semaphore> {
    SOCKS_UDP_ASSOC_SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_SOCKS_UDP_ASSOCS)))
}

fn socks_dns_task_sem() -> &'static Arc<Semaphore> {
    SOCKS_DNS_TASK_SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_SOCKS_DNS_TASKS)))
}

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
        let raw_target = TargetAddr::decode_socks5_async(&mut stream).await?;
        let target = canonicalize_inbound_target(raw_target)?;
        Ok::<(u8, TargetAddr), anyhow::Error>((cmd, target))
    })
    .await
    .context("socks5 handshake timeout")??;

    match cmd {
        0x01 => {
            if target.port() == 0 {
                let _ = stream
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                bail!("socks5 CONNECT target port cannot be 0");
            }
            let sniff_enabled =
                cfg.sniff || rt.router.sniff_config(&cfg.tag, Network::Tcp).is_some();
            let decision = rt.router.route_peek(&MatchContext {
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
    let Ok(_assoc_permit) = Arc::clone(socks_udp_assoc_sem()).try_acquire_owned() else {
        let _ = tcp_ctrl
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        bail!("SOCKS5 UDP associate concurrency limit reached");
    };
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

    let mut buf = vec![0u8; SOCKS_UDP_BUF_SIZE + 512];
    let mut ctrl_buf = [0u8; 16];
    let mut client_udp: Option<SocketAddr> = None;

    struct AbortOnDrop(tokio::task::JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    struct UdpUpstreamEntry {
        tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
        task: AbortOnDrop,
        last_used: Instant,
    }

    // Couple each upstream relay (dial + TX + RX) in one task fed via bounded channel so slow
    // dials never freeze other flows or TCP control EOF, and eviction/close cancels cleanly.
    let mut upstreams: HashMap<String, UdpUpstreamEntry> = HashMap::new();
    let (down_act_tx, mut down_act_rx) = mpsc::channel::<()>(16);
    let deadline = tokio::time::sleep(SOCKS_UDP_IDLE_TIMEOUT);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            ctrl_res = tcp_ctrl.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            _ = &mut deadline => break,
            act = down_act_rx.recv() => {
                if act.is_none() {
                    break;
                }
                deadline.as_mut().reset(tokio::time::Instant::now() + SOCKS_UDP_IDLE_TIMEOUT);
            }
            udp_res = udp_sock.recv_from(&mut buf) => {
                let Ok((n, src)) = udp_res else {
                    break;
                };
                let src = normalize_sockaddr(src);
                // Reject packets from any IP other than the authenticated TCP peer IP.
                if src.ip() != peer.ip() {
                    continue;
                }
                if let Some(bound_client) = client_udp
                    && src != bound_client
                {
                    continue;
                }

                // Validate SOCKS5 UDP header and target BEFORE pinning `client_udp` or resetting
                // the idle timer so stray/malformed/fragmented datagrams cannot hijack or pin the session.
                if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                    continue;
                }
                let Ok((raw_target, consumed)) = TargetAddr::decode_socks5_slice(&buf[3..n]) else {
                    continue;
                };
                let Ok(target) = canonicalize_inbound_target(raw_target) else {
                    continue;
                };
                if target.port() == 0 {
                    continue;
                }
                if client_udp.is_none() {
                    client_udp = Some(src);
                }
                deadline.as_mut().reset(tokio::time::Instant::now() + SOCKS_UDP_IDLE_TIMEOUT);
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
                    if let Some(dns) = rt.dns.clone()
                        && let Ok(dns_permit) = Arc::clone(socks_dns_task_sem()).try_acquire_owned()
                    {
                        let query = payload.to_vec();
                        let reply_target = target.clone();
                        let sock_tx = Arc::clone(&udp_sock);
                        let act_tx = down_act_tx.clone();
                        let client_ip = peer.ip();
                        tokio::spawn(async move {
                            let _dns_permit = dns_permit;
                            if let Some(reply) =
                                dns.handle_query_with_client(&query, Some(client_ip)).await
                            {
                                let mut frame = Vec::with_capacity(32 + reply.len().min(4096));
                                frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                                if reply_target.encode_socks5(&mut frame).is_ok() {
                                    let max_payload = 65_507usize.saturating_sub(frame.len());
                                    let wire =
                                        awgm_router::dns::truncate_dns_reply_for_udp_with_limit(
                                            &query,
                                            &reply,
                                            max_payload,
                                        );
                                    let _ = act_tx.try_send(());
                                    frame.extend_from_slice(&wire);
                                    let _ = sock_tx.send_to(&frame, src).await;
                                }
                            }
                        });
                    }
                    continue;
                }
                // Preserve original FakeIP target so replies from the resolved real IP are
                // unmapped back to the client's FakeIP (required by QUIC/UDP stacks).
                let (dial_target, reply_override) = if let Some(d) = decision.resolved_domain {
                    (TargetAddr::Domain(d, target.port()), Some(target))
                } else {
                    (target, None)
                };
                // Prune finished upstream tasks so dead upstreams are redialed cleanly.
                upstreams.retain(|_, v| !v.task.0.is_finished());

                let Some((dial_ob, resolved_tag, leaf_tag, base_can_mux)) =
                    resolve_socks_udp_mux_policy(&decision.outbound, &rt.outbounds)
                else {
                    continue;
                };
                let can_mux = base_can_mux && reply_override.is_none();
                let cache_key = if let Some(ref fake_ip) = reply_override {
                    format!(
                        "{}|{}|{}|{}|{}",
                        decision.outbound,
                        resolved_tag,
                        leaf_tag,
                        fake_ip.to_host_port(),
                        dial_target.to_host_port()
                    )
                } else if !can_mux {
                    format!(
                        "{}|{}|{}|{}",
                        decision.outbound,
                        resolved_tag,
                        leaf_tag,
                        dial_target.to_host_port()
                    )
                } else {
                    format!("{}|{}|{}", decision.outbound, resolved_tag, leaf_tag)
                };

                if let Some(existing) = upstreams.get_mut(&cache_key) {
                    existing.last_used = Instant::now();
                    if let Err(mpsc::error::TrySendError::Closed(_)) =
                        existing.tx.try_send((payload.to_vec(), dial_target.clone()))
                    {
                        upstreams.remove(&cache_key);
                    } else {
                        continue;
                    }
                }

                if upstreams.len() >= MAX_UDP_ASSOC_UPSTREAMS
                    && let Some(oldest_key) = upstreams
                        .iter()
                        .min_by_key(|(_, v)| v.last_used)
                        .map(|(k, _)| k.clone())
                {
                    upstreams.remove(&oldest_key);
                }

                let (tx, mut rx) = mpsc::channel::<(Vec<u8>, TargetAddr)>(32);
                let _ = tx.try_send((payload.to_vec(), dial_target.clone()));
                let sock_tx = Arc::clone(&udp_sock);
                let act_tx = down_act_tx.clone();
                let c_addr = src;
                let client_ip = peer.ip();
                let first_target = dial_target;
                let task = AbortOnDrop(tokio::spawn(async move {
                    let Ok(Ok(pkt_stream)) = tokio::time::timeout(
                        SOCKS_UDP_DIAL_TIMEOUT,
                        awgm_proto::scope_client_ip(client_ip, dial_ob.dial_udp(&first_target)),
                    )
                    .await
                    else {
                        return;
                    };
                    let pkt_stream: Arc<dyn awgm_proto::PacketStream> = Arc::from(pkt_stream);
                    let rx_stream = Arc::clone(&pkt_stream);
                    let mut rx_task = AbortOnDrop(tokio::spawn(async move {
                        let mut rbuf = vec![0u8; SOCKS_UDP_BUF_SIZE];
                        let mut frame = Vec::with_capacity(SOCKS_UDP_BUF_SIZE + 64);
                        while let Ok((rn, from_addr)) = rx_stream.recv_from(&mut rbuf).await {
                            let _ = act_tx.try_send(());
                            frame.clear();
                            frame.extend_from_slice(&[0x00, 0x00, 0x00]);
                            let reply_addr = reply_override.as_ref().unwrap_or(&from_addr);
                            if reply_addr.encode_socks5(&mut frame).is_ok() {
                                frame.extend_from_slice(&rbuf[..rn]);
                                let _ = sock_tx.send_to(&frame, c_addr).await;
                            }
                        }
                    }));
                    loop {
                        tokio::select! {
                            _ = &mut rx_task.0 => break,
                            send_item = rx.recv() => {
                                let Some((data, tgt)) = send_item else {
                                    break;
                                };
                                match tokio::time::timeout(
                                    SOCKS_UDP_SEND_TIMEOUT,
                                    pkt_stream.send_to(&data, &tgt)
                                )
                                .await
                                {
                                    Ok(Ok(_)) => {}
                                    Ok(Err(e))
                                        if can_mux
                                            && is_nonfatal_mux_udp_send_err(&e) =>
                                    {
                                        log::debug!(
                                            "socks5 udp mux ignored per-target send error to {tgt}: {e}"
                                        );
                                        continue;
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                }));
                upstreams.insert(
                    cache_key,
                    UdpUpstreamEntry {
                        tx,
                        task,
                        last_used: Instant::now(),
                    },
                );
            }
        }
    }

    drop(upstreams);
    Ok(())
}

fn is_nonfatal_mux_udp_send_err(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidInput
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use awgm_outbound::OutboundRegistry;
    use awgm_proto::config::Config;

    #[test]
    fn socks_udp_mux_policy_handles_direct_detours_and_nested_selectors() {
        let cfg = Config::from_json_str(
            r#"{
                "outbounds": [
                    {"tag": "direct-a", "type": "direct"},
                    {"tag": "direct-b", "type": "direct"},
                    {"tag": "http-tcp", "type": "http", "server": "127.0.0.1", "server_port": 8080},
                    {"tag": "sel", "type": "selector", "outbounds": ["direct-a", "http-tcp"], "default": "direct-a"},
                    {"tag": "direct-via-sel", "type": "direct", "detour": "sel"},
                    {"tag": "auto-with-direct-sel", "type": "urltest", "outbounds": ["direct-via-sel", "direct-b"]},
                    {"tag": "auto-tcp-primary", "type": "fallback", "outbounds": ["http-tcp", "direct-a", "direct-b"]},
                    {"tag": "direct-via-tcp-auto", "type": "direct", "detour": "auto-tcp-primary"},
                    {"tag": "auto-all-udp", "type": "urltest", "outbounds": ["direct-a", "direct-b"]}
                ]
            }"#,
        )
        .unwrap();
        let reg = OutboundRegistry::from_config(&cfg).unwrap();

        // Plain Direct multiplexes safely.
        let (dial_ob, resolved, _, can_mux) =
            resolve_socks_udp_mux_policy("direct-a", &reg).unwrap();
        assert_eq!(dial_ob.tag(), "direct-a");
        assert_eq!(resolved, "direct-a");
        assert!(can_mux);

        // Top-level Selector pins the selected member directly and multiplexes safely.
        let (dial_ob, resolved, _, can_mux) = resolve_socks_udp_mux_policy("sel", &reg).unwrap();
        assert_eq!(dial_ob.tag(), "direct-a");
        assert_eq!(resolved, "direct-a");
        assert!(can_mux);

        // Direct detouring into a Selector must NOT multiplex (nested Selector TOCTOU).
        let (dial_ob, _, _, can_mux) =
            resolve_socks_udp_mux_policy("direct-via-sel", &reg).unwrap();
        assert_eq!(dial_ob.tag(), "direct-via-sel");
        assert!(!can_mux);

        // URLTest containing Direct(detour = Selector) must NOT multiplex.
        let (dial_ob, _, _, can_mux) =
            resolve_socks_udp_mux_policy("auto-with-direct-sel", &reg).unwrap();
        assert_eq!(dial_ob.tag(), "auto-with-direct-sel");
        assert!(!can_mux);

        // Fallback with TCP-only primary (and Direct detouring to it) must NOT multiplex.
        let (_, _, _, can_mux_auto) =
            resolve_socks_udp_mux_policy("auto-tcp-primary", &reg).unwrap();
        assert!(!can_mux_auto);
        let (_, _, _, can_mux_detour) =
            resolve_socks_udp_mux_policy("direct-via-tcp-auto", &reg).unwrap();
        assert!(!can_mux_detour);

        // URLTest whose primary and backups all multiplex UDP without nested Selectors multiplexes.
        let (dial_ob, _, _, can_mux) = resolve_socks_udp_mux_policy("auto-all-udp", &reg).unwrap();
        assert_eq!(dial_ob.tag(), "auto-all-udp");
        assert!(can_mux);
    }
}
