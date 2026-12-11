use std::net::SocketAddr;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::error::{DesyncError, Result};

/// Default TTL used as fallback when querying the current socket TTL fails.
pub const DEFAULT_FALLBACK_TTL: u8 = 64;

/// Normalizes IPv4-mapped IPv6 socket addresses (`[::ffff:a.b.c.d]:port`) into native
/// `SocketAddr::V4` so dual-stack Linux sockets emit valid IPv4 wire headers, checksums, and
/// raw/TTL operations.
pub(crate) const fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip4) => SocketAddr::V4(std::net::SocketAddrV4::new(ip4, v6.port())),
            None => SocketAddr::V6(v6),
        },
    }
}

/// Returns `true` for native IPv6 addresses, and `false` for IPv4 as well as IPv4-mapped IPv6
/// addresses (`::ffff:a.b.c.d`) on dual-stack Linux sockets where `IP_TTL` applies instead of
/// `IPV6_UNICAST_HOPS`.
pub(crate) const fn is_native_ipv6(addr: SocketAddr) -> bool {
    normalize_socket_addr(addr).is_ipv6()
}

/// Enables or disables `TCP_NODELAY` on a socket.
pub fn set_tcp_nodelay(sock: &Socket, enabled: bool) -> Result<()> {
    sock.set_nodelay(enabled)
        .map_err(|source| DesyncError::SocketOption {
            option: "TCP_NODELAY",
            source,
        })
}

/// Reads the current unicast IP TTL (`IP_TTL` for IPv4, `IPV6_UNICAST_HOPS` for IPv6).
pub fn get_ip_ttl(sock: &Socket, is_v6: bool) -> Result<u8> {
    let raw = if is_v6 {
        sock.unicast_hops_v6()
            .map_err(|source| DesyncError::SocketOption {
                option: "IPV6_UNICAST_HOPS",
                source,
            })?
    } else {
        sock.ttl().map_err(|source| DesyncError::SocketOption {
            option: "IP_TTL",
            source,
        })?
    };
    if (1..=255).contains(&raw) {
        Ok(raw as u8)
    } else {
        Ok(DEFAULT_FALLBACK_TTL)
    }
}

/// Sets the unicast IP TTL (`IP_TTL` for IPv4, `IPV6_UNICAST_HOPS` for IPv6).
///
/// Rejects `ttl == 0` to prevent invalid kernel hop limits.
pub fn set_ip_ttl(sock: &Socket, is_v6: bool, ttl: u8) -> Result<()> {
    if ttl == 0 {
        return Err(DesyncError::InvalidProfile(
            "TTL/hop limit must be in 1..=255".into(),
        ));
    }
    if is_v6 {
        sock.set_unicast_hops_v6(u32::from(ttl))
            .map_err(|source| DesyncError::SocketOption {
                option: "IPV6_UNICAST_HOPS",
                source,
            })
    } else {
        sock.set_ttl(u32::from(ttl))
            .map_err(|source| DesyncError::SocketOption {
                option: "IP_TTL",
                source,
            })
    }
}

/// RAII guard that temporarily overrides `IP_TTL` / `IPV6_UNICAST_HOPS` and always restores
/// the original value on drop.
pub struct TtlGuard<'a> {
    sock: &'a Socket,
    is_v6: bool,
    original_ttl: u8,
    restored: bool,
}

impl<'a> TtlGuard<'a> {
    /// Saves the current TTL (or falls back to [`DEFAULT_FALLBACK_TTL`]) and applies `temp_ttl`.
    pub fn enter(sock: &'a Socket, is_v6: bool, temp_ttl: u8) -> Result<Self> {
        if temp_ttl == 0 {
            return Err(DesyncError::InvalidProfile(
                "temporary TTL must be in 1..=255".into(),
            ));
        }
        let original_ttl = get_ip_ttl(sock, is_v6).unwrap_or(DEFAULT_FALLBACK_TTL);
        if temp_ttl != original_ttl {
            set_ip_ttl(sock, is_v6, temp_ttl)?;
        }
        Ok(Self {
            sock,
            is_v6,
            original_ttl,
            restored: temp_ttl == original_ttl,
        })
    }

    /// Returns the original TTL that will be restored when this guard drops.
    pub const fn original_ttl(&self) -> u8 {
        self.original_ttl
    }

    /// Restores the original TTL explicitly, returning any error from `setsockopt`.
    pub fn restore(mut self) -> Result<()> {
        if !self.restored {
            self.restored = true;
            set_ip_ttl(self.sock, self.is_v6, self.original_ttl)?;
        }
        Ok(())
    }
}

impl Drop for TtlGuard<'_> {
    fn drop(&mut self) {
        if !self.restored {
            self.restored = true;
            let _ = set_ip_ttl(self.sock, self.is_v6, self.original_ttl);
        }
    }
}

/// Low-level raw-fd `MSG_OOB` send returning `std::io::Result<usize>` (for Tokio `try_io`).
#[cfg(unix)]
pub(crate) fn send_oob_raw_fd(fd: std::os::fd::RawFd, byte: u8) -> std::io::Result<usize> {
    let buf = [byte];
    loop {
        // SAFETY: `fd` is a valid open socket descriptor owned by the caller, and `buf` points to
        // 1 readable byte for the duration of the syscall.
        let rc = unsafe {
            libc::send(
                fd,
                buf.as_ptr().cast::<libc::c_void>(),
                1,
                libc::MSG_OOB | msg_nosignal_flag(),
            )
        };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Sends a single TCP urgent / Out-Of-Band (`MSG_OOB`) byte on a connected stream socket.
#[cfg(unix)]
pub fn send_oob_byte(sock: &Socket, byte: u8) -> Result<usize> {
    use std::os::fd::AsRawFd;

    send_oob_raw_fd(sock.as_raw_fd(), byte).map_err(|source| DesyncError::SocketOption {
        option: "MSG_OOB",
        source,
    })
}

/// Sends a single TCP urgent / Out-Of-Band (`MSG_OOB`) byte (unsupported on non-Unix).
#[cfg(not(unix))]
pub fn send_oob_byte(_sock: &Socket, _byte: u8) -> Result<usize> {
    Err(DesyncError::Unsupported(
        "MSG_OOB send requires a Unix/Linux socket".into(),
    ))
}

#[cfg(target_os = "linux")]
const fn msg_nosignal_flag() -> libc::c_int {
    libc::MSG_NOSIGNAL
}

#[cfg(all(unix, not(target_os = "linux")))]
const fn msg_nosignal_flag() -> libc::c_int {
    0
}

/// Sets `SO_MARK` on Linux sockets for policy-based routing integration.
#[cfg(target_os = "linux")]
pub fn set_sock_mark(sock: &Socket, mark: u32) -> Result<()> {
    sock.set_mark(mark)
        .map_err(|source| DesyncError::SocketOption {
            option: "SO_MARK",
            source,
        })
}

/// Sets `SO_MARK` (no-op / unsupported on non-Linux).
#[cfg(not(target_os = "linux"))]
pub fn set_sock_mark(_sock: &Socket, _mark: u32) -> Result<()> {
    Err(DesyncError::Unsupported(
        "SO_MARK is only supported on Linux".into(),
    ))
}

/// Binds a socket to a network interface via `SO_BINDTODEVICE` on Linux.
#[cfg(target_os = "linux")]
pub fn bind_to_device(sock: &Socket, iface: &str) -> Result<()> {
    let name = iface.trim();
    if name.is_empty() || name.len() > 15 || name.contains('\0') {
        return Err(DesyncError::InvalidProfile(format!(
            "invalid interface name '{iface}'"
        )));
    }
    sock.bind_device(Some(name.as_bytes()))
        .map_err(|source| DesyncError::SocketOption {
            option: "SO_BINDTODEVICE",
            source,
        })
}

/// Binds a socket to a network interface (unsupported on non-Linux).
#[cfg(not(target_os = "linux"))]
pub fn bind_to_device(_sock: &Socket, _iface: &str) -> Result<()> {
    Err(DesyncError::Unsupported(
        "SO_BINDTODEVICE is only supported on Linux".into(),
    ))
}

/// Enables or disables `TCP_CORK` on Linux (no-op on non-Linux).
#[cfg(target_os = "linux")]
pub fn set_tcp_cork(sock: &Socket, enabled: bool) -> Result<()> {
    use std::io;
    use std::os::fd::AsRawFd;

    let val: libc::c_int = i32::from(enabled);
    // SAFETY: valid `c_int` option value passed to `setsockopt(IPPROTO_TCP, TCP_CORK)`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CORK,
            (&val as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(DesyncError::SocketOption {
            option: "TCP_CORK",
            source: io::Error::last_os_error(),
        })
    }
}

/// Enables or disables `TCP_CORK` (no-op on non-Linux).
#[cfg(not(target_os = "linux"))]
pub fn set_tcp_cork(_sock: &Socket, _enabled: bool) -> Result<()> {
    Ok(())
}

/// Sends a complete pre-built IPv4 or IPv6 raw packet (`IP_HDRINCL` / `IPV6_HDRINCL`) on Linux.
///
/// Requires `CAP_NET_RAW` (or root). Returns `DesyncError::Io` / `SocketOption` with `EPERM`
/// if unprivileged, allowing callers to fall back cleanly to non-raw socket desync.
#[cfg(target_os = "linux")]
pub fn send_raw_ip_packet(
    packet: &[u8],
    dst: SocketAddr,
    mark: Option<u32>,
    bind_dev: Option<&str>,
) -> Result<usize> {
    use std::io;
    use std::os::fd::AsRawFd;

    let dst = normalize_socket_addr(dst);
    let is_v6 = dst.is_ipv6();
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::RAW, Some(Protocol::from(libc::IPPROTO_RAW)))?;

    let one: libc::c_int = 1;
    let (level, opt, opt_name) = if is_v6 {
        // IPV6_HDRINCL == 36 on Linux UAPI across all architectures.
        (libc::IPPROTO_IPV6, 36 as libc::c_int, "IPV6_HDRINCL")
    } else {
        (libc::IPPROTO_IP, libc::IP_HDRINCL, "IP_HDRINCL")
    };
    // SAFETY: valid `c_int` option for `IP_HDRINCL` / `IPV6_HDRINCL`.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            (&one as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        // `IPV6_HDRINCL` (36) was added in Linux 4.5; on Linux 3.4 `AF_INET6`/`IPPROTO_RAW`
        // already includes the raw IPv6 header, so tolerate `ENOPROTOOPT`.
        if !(is_v6 && err.raw_os_error() == Some(libc::ENOPROTOOPT)) {
            return Err(DesyncError::SocketOption {
                option: opt_name,
                source: err,
            });
        }
    }

    if let Some(m) = mark {
        set_sock_mark(&sock, m)?;
    }
    if let Some(dev) = bind_dev {
        bind_to_device(&sock, dev)?;
    }

    // For raw IP sockets, port must be 0 in destination sockaddr (Linux rejects non-zero port on
    // IPv6 raw); mutate a copy of `dst` to preserve IPv6 `scope_id` and `flowinfo`.
    let mut raw_addr = dst;
    raw_addr.set_port(0);
    let raw_dst = SockAddr::from(raw_addr);
    loop {
        match sock.send_to(packet, &raw_dst) {
            Ok(sent) => return Ok(sent),
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DesyncError::Io(e)),
        }
    }
}

/// Sends a raw IP packet (unsupported on non-Linux).
#[cfg(not(target_os = "linux"))]
pub fn send_raw_ip_packet(
    _packet: &[u8],
    _dst: SocketAddr,
    _mark: Option<u32>,
    _bind_dev: Option<&str>,
) -> Result<usize> {
    let _ = (Domain::IPV4, Protocol::TCP, SockAddr::from, Type::RAW);
    Err(DesyncError::Unsupported(
        "raw IP packet injection requires Linux with CAP_NET_RAW".into(),
    ))
}

/// Snapshot of a connected TCP socket's sequence numbers and options, used for raw segment
/// injection (`fake`, `badseq`, `disorder`, `md5`, `badsum`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpRawContext {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub rcv_win: u16,
    pub pmtu: u16,
    pub hop_limit: u8,
    pub timestamp: Option<(u32, u32)>,
}

/// Infers an approximate fake TTL that expires 1 hop before the destination (`hops - 1`),
/// given the server's observed incoming TTL.
pub const fn infer_auto_ttl(incoming_ttl: u8, delta: i8, min_ttl: u8, max_ttl: u8) -> u8 {
    let init_ttl: i32 = if incoming_ttl <= 64 {
        64
    } else if incoming_ttl <= 128 {
        128
    } else {
        255
    };
    let hops = init_ttl - (incoming_ttl as i32);
    let raw = hops + (delta as i32);
    let lo = if min_ttl == 0 { 1 } else { min_ttl as i32 };
    let hi = if max_ttl < min_ttl || max_ttl == 0 {
        255
    } else {
        max_ttl as i32
    };
    if raw < lo {
        lo as u8
    } else if raw > hi {
        hi as u8
    } else {
        raw as u8
    }
}

/// Observed IPv4 SYN-ACK metadata captured during the TCP 3-way handshake for `autottl` and
/// TCP Timestamp echo (`ts_ecr`) in raw packet injection (`hoaxisr/firc` `desync_sock.c` parity).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SynAckObs {
    /// Suggested fake TTL (`hops - 1`, 0 = unknown).
    pub fake_ttl: u8,
    /// Raw incoming IPv4 TTL observed on the server's SYN-ACK (0 = unknown).
    pub incoming_ttl: u8,
    /// Peer's TCP TSval option from SYN-ACK, echoed as `ts_ecr` on forged raw TCP segments.
    pub peer_ts_val: Option<u32>,
}

/// Parses an IPv4 TCP SYN-ACK packet (starting at the IPv4 header) and extracts `(seen_ttl, peer_ts_val)`
/// if it matches `dst_ip:dst_port -> *:local_port` with `SYN|ACK` (`0x12`) flags set.
pub fn parse_ipv4_synack_packet(
    pkt: &[u8],
    dst_ip: [u8; 4],
    dst_port: u16,
    local_port: u16,
) -> Option<(u8, Option<u32>)> {
    if pkt.len() < 40 {
        return None;
    }
    if (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    if pkt[9] != 6 {
        return None;
    }
    if pkt[12..16] != dst_ip {
        return None;
    }
    let sp = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dp = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    if sp != dst_port || dp != local_port {
        return None;
    }
    let flags = pkt[ihl + 13];
    if (flags & 0x12) != 0x12 {
        return None;
    }
    let seen_ttl = pkt[8];
    if seen_ttl == 0 {
        return None;
    }
    let thl = usize::from(pkt[ihl + 12] >> 4) * 4;
    let mut peer_ts = None;
    if thl >= 20 {
        let opt_end = (ihl + thl).min(pkt.len());
        let mut op = ihl + 20;
        while op < opt_end {
            let kind = pkt[op];
            if kind == 0 {
                break;
            }
            if kind == 1 {
                op += 1;
                continue;
            }
            if op + 2 > opt_end {
                break;
            }
            let olen = usize::from(pkt[op + 1]);
            if olen < 2 || op + olen > opt_end {
                break;
            }
            if kind == 8 && olen == 10 {
                peer_ts = Some(u32::from_be_bytes([
                    pkt[op + 2],
                    pkt[op + 3],
                    pkt[op + 4],
                    pkt[op + 5],
                ]));
                break;
            }
            op += olen;
        }
    }
    Some((seen_ttl, peer_ts))
}

#[cfg(target_os = "linux")]
mod linux_raw {
    use super::*;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    // Linux architecture-independent TCP UAPI constants (`include/uapi/linux/tcp.h`).
    const TCP_INFO: libc::c_int = 11;
    const TCP_REPAIR: libc::c_int = 19;
    const TCP_REPAIR_QUEUE: libc::c_int = 20;
    const TCP_QUEUE_SEQ: libc::c_int = 21;
    const TCP_TIMESTAMP: libc::c_int = 24;
    const TCP_REPAIR_OFF: libc::c_int = 0;
    const TCP_REPAIR_ON: libc::c_int = 1;
    const TCP_REPAIR_OFF_NO_WP: libc::c_int = -1;
    const TCP_RECV_QUEUE: libc::c_int = 1;
    const TCP_SEND_QUEUE: libc::c_int = 2;
    const TCPI_OPT_TIMESTAMPS: u8 = 1;
    const TCPI_OPT_WSCALE: u8 = 4;
    const IPV6_HDRINCL: libc::c_int = 36;

    const AUTOTTL_CACHE_SZ: usize = 128;
    const AUTOTTL_TTL: Duration = Duration::from_secs(5 * 60);

    /// Linux UAPI `struct tcp_info` prefix through Linux 4.2+ byte counters (matching
    /// `desync_sock.c` ABI layout on 32-bit MIPS, 64-bit ARM64, and x86_64).
    #[repr(C)]
    struct LinuxTcpInfoPrefix {
        tcpi_state: u8,
        tcpi_ca_state: u8,
        tcpi_retransmits: u8,
        tcpi_probes: u8,
        tcpi_backoff: u8,
        tcpi_options: u8,
        tcpi_wscale: u8,
        tcpi_flags: u8,
        tcpi_rto: u32,
        tcpi_ato: u32,
        tcpi_snd_mss: u32,
        tcpi_rcv_mss: u32,
        tcpi_unacked: u32,
        tcpi_sacked: u32,
        tcpi_lost: u32,
        tcpi_retrans: u32,
        tcpi_fackets: u32,
        tcpi_last_data_sent: u32,
        tcpi_last_ack_sent: u32,
        tcpi_last_data_recv: u32,
        tcpi_last_ack_recv: u32,
        tcpi_pmtu: u32,
        tcpi_rcv_ssthresh: u32,
        tcpi_rtt: u32,
        tcpi_rttvar: u32,
        tcpi_snd_ssthresh: u32,
        tcpi_snd_cwnd: u32,
        tcpi_advmss: u32,
        tcpi_reordering: u32,
        tcpi_rcv_rtt: u32,
        tcpi_rcv_space: u32,
        tcpi_total_retrans: u32,
        tcpi_pacing_rate: u64,
        tcpi_max_pacing_rate: u64,
        tcpi_bytes_acked: u64,
        tcpi_bytes_received: u64,
    }

    const _: () = {
        assert!(std::mem::offset_of!(LinuxTcpInfoPrefix, tcpi_options) == 5);
        assert!(std::mem::offset_of!(LinuxTcpInfoPrefix, tcpi_wscale) == 6);
        assert!(std::mem::offset_of!(LinuxTcpInfoPrefix, tcpi_pmtu) == 60);
        assert!(std::mem::offset_of!(LinuxTcpInfoPrefix, tcpi_bytes_acked) == 120);
        assert!(std::mem::offset_of!(LinuxTcpInfoPrefix, tcpi_bytes_received) == 128);
        assert!(std::mem::size_of::<LinuxTcpInfoPrefix>() == 136);
    };

    #[derive(Clone, Copy)]
    struct AutoTtlEntry {
        ip: [u8; 4],
        port: u16,
        fake_ttl: u8,
        incoming_ttl: u8,
        expires: Instant,
    }

    struct AutoTtlCache {
        entries: Vec<AutoTtlEntry>,
        next_rr: usize,
    }

    impl AutoTtlCache {
        fn new() -> Self {
            Self {
                entries: Vec::new(),
                next_rr: 0,
            }
        }

        fn get(&self, ip: [u8; 4], port: u16) -> Option<(u8, u8)> {
            let now = Instant::now();
            self.entries
                .iter()
                .find(|e| e.fake_ttl > 0 && e.expires > now && e.port == port && e.ip == ip)
                .map(|e| (e.fake_ttl, e.incoming_ttl))
        }

        fn put(&mut self, ip: [u8; 4], port: u16, fake_ttl: u8, incoming_ttl: u8) {
            let expires = Instant::now() + AUTOTTL_TTL;
            if let Some(e) = self
                .entries
                .iter_mut()
                .find(|e| e.port == port && e.ip == ip)
            {
                e.fake_ttl = fake_ttl;
                e.incoming_ttl = incoming_ttl;
                e.expires = expires;
                return;
            }
            let entry = AutoTtlEntry {
                ip,
                port,
                fake_ttl,
                incoming_ttl,
                expires,
            };
            if self.entries.len() < AUTOTTL_CACHE_SZ {
                self.entries.push(entry);
            } else {
                let slot = self.next_rr % AUTOTTL_CACHE_SZ;
                self.next_rr = self.next_rr.wrapping_add(1);
                self.entries[slot] = entry;
            }
        }
    }

    static AUTOTTL_CACHE: OnceLock<Mutex<AutoTtlCache>> = OnceLock::new();
    static RAW_CAPABILITY: OnceLock<bool> = OnceLock::new();

    fn autottl_cache() -> &'static Mutex<AutoTtlCache> {
        AUTOTTL_CACHE.get_or_init(|| Mutex::new(AutoTtlCache::new()))
    }

    pub fn cached_autottl(ip: [u8; 4], port: u16) -> Option<(u8, u8)> {
        autottl_cache().lock().ok().and_then(|c| c.get(ip, port))
    }

    /// Probes once whether the current Linux process has BOTH `CAP_NET_RAW` (`SOCK_RAW` +
    /// `IP_HDRINCL`) and `CAP_NET_ADMIN` + kernel `TCP_REPAIR` support.
    pub fn probe_raw_tcp_capability() -> bool {
        *RAW_CAPABILITY.get_or_init(|| {
            let Ok(raw_sock) = Socket::new(
                Domain::IPV4,
                Type::RAW,
                Some(Protocol::from(libc::IPPROTO_TCP)),
            ) else {
                return false;
            };
            let one: libc::c_int = 1;
            // SAFETY: valid `c_int` option for `IP_HDRINCL` on an owned IPv4 raw socket.
            let hdr_rc = unsafe {
                libc::setsockopt(
                    raw_sock.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_HDRINCL,
                    (&one as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if hdr_rc != 0 {
                return false;
            }
            drop(raw_sock);

            let Ok(tcp_sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else {
                return false;
            };
            let repair_on: libc::c_int = TCP_REPAIR_ON;
            // SAFETY: valid `c_int` option for `TCP_REPAIR` on a temporary unbound TCP socket.
            let rep_rc = unsafe {
                libc::setsockopt(
                    tcp_sock.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    TCP_REPAIR,
                    (&repair_on as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            rep_rc == 0
        })
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    /// cBPF-filtered IPv4 raw TCP socket that observes the peer's `SYN|ACK` during `connect()`
    /// to learn `incoming_ttl` (`autottl`) and `peer_ts_val` (`ts_ecr`).
    pub struct SynAckObserver {
        sock: Socket,
        dst_ip: [u8; 4],
        dst_port: u16,
        cached_ttl: u8,
        cached_incoming_ttl: u8,
    }

    impl SynAckObserver {
        /// Opens an observer before `connect()`. Returns `None` cleanly if unprivileged or on
        /// non-IPv4 targets.
        pub fn open(dst: SocketAddr) -> Option<Self> {
            let SocketAddr::V4(v4) = normalize_socket_addr(dst) else {
                return None;
            };
            let dst_ip = v4.ip().octets();
            let dst_port = v4.port();
            let (cached_ttl, cached_incoming_ttl) =
                cached_autottl(dst_ip, dst_port).unwrap_or((0, 0));

            let sock = Socket::new(
                Domain::IPV4,
                Type::RAW,
                Some(Protocol::from(libc::IPPROTO_TCP)),
            )
            .ok()?;
            sock.set_nonblocking(true).ok()?;
            let rcvbuf: libc::c_int = 32_768;
            // SAFETY: valid `c_int` option for `SO_RCVBUF`.
            unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&rcvbuf as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }

            // Classic BPF on SOCK_RAW/AF_INET starts at offset 0 = IPv4 header.
            const BPF_LD: u16 = 0x00;
            const BPF_LDX: u16 = 0x01;
            const BPF_ALU: u16 = 0x04;
            const BPF_JMP: u16 = 0x05;
            const BPF_RET: u16 = 0x06;
            const BPF_W: u16 = 0x00;
            const BPF_H: u16 = 0x08;
            const BPF_B: u16 = 0x10;
            const BPF_ABS: u16 = 0x20;
            const BPF_IND: u16 = 0x40;
            const BPF_MSH: u16 = 0xa0;
            const BPF_JEQ: u16 = 0x10;
            const BPF_AND: u16 = 0x50;
            const BPF_K: u16 = 0x00;

            let ip_host = u32::from_be_bytes(dst_ip);
            let code: [SockFilter; 10] = [
                // Load IPv4 src addr at offset 12
                SockFilter {
                    code: BPF_LD | BPF_W | BPF_ABS,
                    jt: 0,
                    jf: 0,
                    k: 12,
                },
                SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: 0,
                    jf: 7,
                    k: ip_host,
                },
                // X = 4 * (pkt[0] & 0x0f) (IPv4 header length)
                SockFilter {
                    code: BPF_LDX | BPF_B | BPF_MSH,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                // Load TCP src port at X + 0
                SockFilter {
                    code: BPF_LD | BPF_H | BPF_IND,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: 0,
                    jf: 4,
                    k: u32::from(dst_port),
                },
                // Load TCP flags at X + 13 and check SYN|ACK (0x12)
                SockFilter {
                    code: BPF_LD | BPF_B | BPF_IND,
                    jt: 0,
                    jf: 0,
                    k: 13,
                },
                SockFilter {
                    code: BPF_ALU | BPF_AND | BPF_K,
                    jt: 0,
                    jf: 0,
                    k: 0x12,
                },
                SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: 0,
                    jf: 1,
                    k: 0x12,
                },
                SockFilter {
                    code: BPF_RET | BPF_K,
                    jt: 0,
                    jf: 0,
                    k: 128,
                },
                SockFilter {
                    code: BPF_RET | BPF_K,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
            ];
            let prog = SockFprog {
                len: code.len() as u16,
                filter: code.as_ptr(),
            };
            // SAFETY: `prog` points to a valid 10-instruction classic BPF program for the duration of the syscall.
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ATTACH_FILTER,
                    (&prog as *const SockFprog).cast::<libc::c_void>(),
                    std::mem::size_of::<SockFprog>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return None;
            }

            // Drain any unrelated packets queued between socket() and SO_ATTACH_FILTER.
            let mut drain = [0u8; 128];
            for _ in 0..32 {
                // SAFETY: `drain` is a writable stack buffer of 128 bytes.
                let n = unsafe {
                    libc::recv(
                        sock.as_raw_fd(),
                        drain.as_mut_ptr().cast::<libc::c_void>(),
                        drain.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n <= 0 {
                    break;
                }
            }

            Some(Self {
                sock,
                dst_ip,
                dst_port,
                cached_ttl,
                cached_incoming_ttl,
            })
        }

        fn drain_until_empty(&self, local_port: u16, deadline: Instant) -> DrainOutcome {
            loop {
                match drain_synack_fd(
                    self.sock.as_raw_fd(),
                    self.dst_ip,
                    self.dst_port,
                    local_port,
                ) {
                    DrainOutcome::MorePackets => {
                        if Instant::now() >= deadline {
                            return DrainOutcome::MorePackets;
                        }
                    }
                    other => return other,
                }
            }
        }

        fn fallback_cached(&self) -> SynAckObs {
            SynAckObs {
                fake_ttl: self.cached_ttl,
                incoming_ttl: self.cached_incoming_ttl,
                peer_ts_val: None,
            }
        }

        /// Reads the captured SYN-ACK matching `local_port` after `connect()` completes (sync).
        pub fn finish(self, local_port: u16) -> SynAckObs {
            let deadline = Instant::now() + Duration::from_millis(10);
            match self.drain_until_empty(local_port, deadline) {
                DrainOutcome::Found(obs) => return obs,
                DrainOutcome::Error | DrainOutcome::MorePackets => return self.fallback_cached(),
                DrainOutcome::WouldBlock => {}
            }
            while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                if rem.is_zero() {
                    break;
                }
                let ms = (rem.as_millis().min(10) as libc::c_int).max(1);
                let mut pf = libc::pollfd {
                    fd: self.sock.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: single valid pollfd bounded by the remaining 10ms deadline.
                let pr = unsafe { libc::poll(&mut pf, 1, ms) };
                if pr > 0 {
                    if (pf.revents & libc::POLLIN) == 0 {
                        break;
                    }
                    match self.drain_until_empty(local_port, deadline) {
                        DrainOutcome::Found(obs) => return obs,
                        DrainOutcome::Error => break,
                        DrainOutcome::WouldBlock | DrainOutcome::MorePackets => continue,
                    }
                }
                if pr < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            self.fallback_cached()
        }

        /// Async version of [`SynAckObserver::finish`] that uses Tokio `AsyncFd` instead of
        /// blocking the executor thread in `libc::poll`.
        pub async fn finish_async(self, local_port: u16) -> SynAckObs {
            let deadline = Instant::now() + Duration::from_millis(10);
            match self.drain_until_empty(local_port, deadline) {
                DrainOutcome::Found(obs) => return obs,
                DrainOutcome::Error | DrainOutcome::MorePackets => return self.fallback_cached(),
                DrainOutcome::WouldBlock => {}
            }
            let Self {
                sock,
                dst_ip,
                dst_port,
                cached_ttl,
                cached_incoming_ttl,
            } = self;
            // SAFETY: `sock` was set non-blocking in `SynAckObserver::open` (`set_nonblocking(true)`),
            // and `afd` takes sole ownership so its descriptor stays open and valid until dropped.
            if let Ok(afd) = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(
                    sock,
                    tokio::io::Interest::READABLE,
                )
            } {
                while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                    if rem.is_zero() {
                        break;
                    }
                    let Ok(Ok(mut guard)) = tokio::time::timeout(rem, afd.readable()).await else {
                        break;
                    };
                    loop {
                        match drain_synack_fd(
                            afd.get_ref().as_raw_fd(),
                            dst_ip,
                            dst_port,
                            local_port,
                        ) {
                            DrainOutcome::Found(obs) => return obs,
                            DrainOutcome::WouldBlock => {
                                // Confirmed EAGAIN before clearing edge-triggered readiness.
                                guard.clear_ready();
                                break;
                            }
                            DrainOutcome::MorePackets => {
                                if Instant::now() >= deadline {
                                    return SynAckObs {
                                        fake_ttl: cached_ttl,
                                        incoming_ttl: cached_incoming_ttl,
                                        peer_ts_val: None,
                                    };
                                }
                            }
                            DrainOutcome::Error => {
                                return SynAckObs {
                                    fake_ttl: cached_ttl,
                                    incoming_ttl: cached_incoming_ttl,
                                    peer_ts_val: None,
                                };
                            }
                        }
                    }
                }
            }
            SynAckObs {
                fake_ttl: cached_ttl,
                incoming_ttl: cached_incoming_ttl,
                peer_ts_val: None,
            }
        }
    }

    enum DrainOutcome {
        Found(SynAckObs),
        WouldBlock,
        MorePackets,
        Error,
    }

    fn drain_synack_fd(
        fd: std::os::fd::RawFd,
        dst_ip: [u8; 4],
        dst_port: u16,
        local_port: u16,
    ) -> DrainOutcome {
        let mut pkt = [0u8; 128];
        for _ in 0..64 {
            // SAFETY: `pkt` is a valid 128-byte mutable buffer on stack.
            let n = unsafe {
                libc::recv(
                    fd,
                    pkt.as_mut_ptr().cast::<libc::c_void>(),
                    pkt.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return DrainOutcome::WouldBlock;
                }
                return DrainOutcome::Error;
            }
            if (n as usize) < 40 {
                continue;
            }
            if let Some((seen_ttl, peer_ts)) =
                parse_ipv4_synack_packet(&pkt[..n as usize], dst_ip, dst_port, local_port)
            {
                let fake_ttl = infer_auto_ttl(seen_ttl, -1, 1, 255);
                if let Ok(mut cache) = autottl_cache().lock() {
                    cache.put(dst_ip, dst_port, fake_ttl, seen_ttl);
                }
                return DrainOutcome::Found(SynAckObs {
                    fake_ttl,
                    incoming_ttl: seen_ttl,
                    peer_ts_val: peer_ts,
                });
            }
        }
        DrainOutcome::MorePackets
    }

    fn inherit_raw_routing(
        raw_sock: &Socket,
        base_fd: std::os::fd::RawFd,
        src: SocketAddr,
    ) -> Result<()> {
        let mut dev = [0u8; libc::IFNAMSIZ];
        let mut dl = dev.len() as libc::socklen_t;
        // SAFETY: `dev` is a valid `IFNAMSIZ`-byte buffer for `getsockopt(SO_BINDTODEVICE)`.
        let dev_rc = unsafe {
            libc::getsockopt(
                base_fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                dev.as_mut_ptr().cast::<libc::c_void>(),
                &mut dl,
            )
        };
        if dev_rc == 0 && dl > 0 && dev[0] != 0 {
            let end = dev
                .iter()
                .take(dl as usize)
                .position(|&b| b == 0)
                .unwrap_or((dl as usize).min(dev.len()));
            if end > 0 {
                raw_sock.bind_device(Some(&dev[..end])).map_err(|source| {
                    DesyncError::SocketOption {
                        option: "SO_BINDTODEVICE(raw)",
                        source,
                    }
                })?;
            }
        }

        let mut mark: u32 = 0;
        let mut ml = std::mem::size_of::<u32>() as libc::socklen_t;
        // SAFETY: valid `u32` buffer for `getsockopt(SO_MARK)`.
        let mark_rc = unsafe {
            libc::getsockopt(
                base_fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mut mark as *mut u32).cast::<libc::c_void>(),
                &mut ml,
            )
        };
        if mark_rc == 0 && mark != 0 {
            set_sock_mark(raw_sock, mark)?;
        }

        let mut bind_addr = src;
        bind_addr.set_port(0);
        raw_sock
            .bind(&SockAddr::from(bind_addr))
            .map_err(|source| DesyncError::SocketOption {
                option: "bind(raw)",
                source,
            })?;
        Ok(())
    }

    fn sockaddr_from_fd(fd: std::os::fd::RawFd, peer: bool) -> Result<SocketAddr> {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: valid `sockaddr_storage` passed to `getsockname` / `getpeername`.
        let rc = unsafe {
            if peer {
                libc::getpeername(
                    fd,
                    (&mut storage as *mut libc::sockaddr_storage).cast(),
                    &mut len,
                )
            } else {
                libc::getsockname(
                    fd,
                    (&mut storage as *mut libc::sockaddr_storage).cast(),
                    &mut len,
                )
            }
        };
        if rc != 0 {
            return Err(DesyncError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `getsockname`/`getpeername` initialized `storage` up to `len` bytes.
        let sock_addr = unsafe { SockAddr::new(storage, len) };
        sock_addr
            .as_socket()
            .map(normalize_socket_addr)
            .ok_or_else(|| {
                DesyncError::InvalidProfile("socket endpoint is neither IPv4 nor IPv6".into())
            })
    }

    /// RAII Linux `TCP_REPAIR` + `SOCK_RAW`/`IP_HDRINCL` session for executing raw TCP desync
    /// plans (`disorder`, `fake`, `fake_split`, `fake_disorder`, `hostfakesplit`, `zapret-1..481`)
    /// directly on a live connected kernel TCP socket.
    ///
    /// Borrows the owning TCP descriptor via [`std::os::fd::BorrowedFd`] for I/O safety and
    /// guarantees `TCP_REPAIR` is exited on drop (including async task cancellation or error).
    pub struct LinuxRawTcpSession<'a> {
        tcp_fd: std::os::fd::BorrowedFd<'a>,
        raw_sock: Option<Socket>,
        in_repair: bool,
        carried_data: bool,
        raw_ctx: TcpRawContext,
    }

    impl<'a> LinuxRawTcpSession<'a> {
        pub fn open(
            tcp_fd: std::os::fd::BorrowedFd<'a>,
            keep_repair: bool,
            obs: Option<&SynAckObs>,
        ) -> Result<Self> {
            let raw_tcp_fd = tcp_fd.as_raw_fd();
            let src = sockaddr_from_fd(raw_tcp_fd, false)?;
            let dst = sockaddr_from_fd(raw_tcp_fd, true)?;
            if src.is_ipv6() != dst.is_ipv6() {
                return Err(DesyncError::InvalidProfile(
                    "TCP raw injection requires matching src/dst address families".into(),
                ));
            }
            let is_v6 = src.is_ipv6();

            let mut ti: LinuxTcpInfoPrefix = unsafe { std::mem::zeroed() };
            let mut til = std::mem::size_of::<LinuxTcpInfoPrefix>() as libc::socklen_t;
            // SAFETY: valid `LinuxTcpInfoPrefix` buffer passed to `getsockopt(TCP_INFO)`.
            let ti_rc = unsafe {
                libc::getsockopt(
                    raw_tcp_fd,
                    libc::IPPROTO_TCP,
                    TCP_INFO,
                    (&mut ti as *mut LinuxTcpInfoPrefix).cast::<libc::c_void>(),
                    &mut til,
                )
            };
            if ti_rc != 0 {
                return Err(DesyncError::SocketOption {
                    option: "TCP_INFO",
                    source: io::Error::last_os_error(),
                });
            }

            let mut carried_data = false;
            if (til as usize) >= 136 && ti.tcpi_bytes_received > 0 {
                carried_data = true;
            }
            if (til as usize) >= 128 && ti.tcpi_bytes_acked > 1 {
                carried_data = true;
            }
            if carried_data {
                return Ok(Self {
                    tcp_fd,
                    raw_sock: None,
                    in_repair: false,
                    carried_data: true,
                    raw_ctx: TcpRawContext {
                        src,
                        dst,
                        snd_nxt: 0,
                        rcv_nxt: 0,
                        rcv_win: 65535,
                        pmtu: 0,
                        hop_limit: DEFAULT_FALLBACK_TTL,
                        timestamp: None,
                    },
                });
            }

            let has_ts = (ti.tcpi_options & TCPI_OPT_TIMESTAMPS) != 0;
            let pmtu = ti.tcpi_pmtu.min(u32::from(u16::MAX)) as u16;

            let mut rcv_win: u16 = 65535;
            let mut rcvbuf: libc::c_int = 0;
            let mut rbl = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: valid `c_int` buffer for `getsockopt(SO_RCVBUF)`.
            let rb_rc = unsafe {
                libc::getsockopt(
                    raw_tcp_fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&mut rcvbuf as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut rbl,
                )
            };
            if rb_rc == 0 && rcvbuf > 0 {
                // Linux UAPI `struct tcp_info` byte 6: `__u8 tcpi_snd_wscale:4, tcpi_rcv_wscale:4;`
                let rws = if (ti.tcpi_options & TCPI_OPT_WSCALE) != 0 {
                    #[cfg(target_endian = "big")]
                    let raw_rws = u32::from(ti.tcpi_wscale & 0x0f);
                    #[cfg(target_endian = "little")]
                    let raw_rws = u32::from((ti.tcpi_wscale >> 4) & 0x0f);
                    raw_rws.min(14)
                } else {
                    0
                };
                let scaled = ((rcvbuf as u32) / 2) >> rws;
                rcv_win = scaled.clamp(32, 65535) as u16;
            }

            let mut hop_raw: libc::c_int = 0;
            let mut hl = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let (hop_lvl, hop_opt) = if is_v6 {
                (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
            } else {
                (libc::IPPROTO_IP, libc::IP_TTL)
            };
            // SAFETY: valid `c_int` buffer for `IP_TTL` / `IPV6_UNICAST_HOPS`.
            let hop_rc = unsafe {
                libc::getsockopt(
                    raw_tcp_fd,
                    hop_lvl,
                    hop_opt,
                    (&mut hop_raw as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut hl,
                )
            };
            let hop_limit = if hop_rc == 0 && (1..=255).contains(&hop_raw) {
                hop_raw as u8
            } else {
                DEFAULT_FALLBACK_TTL
            };

            let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
            // For IPv6 use `IPPROTO_RAW` so Linux 3.4 kernels (which lack `IPV6_HDRINCL`) still
            // accept full raw IPv6+TCP packets while Linux 4.5+ works identically.
            let raw_proto = if is_v6 {
                libc::IPPROTO_RAW
            } else {
                libc::IPPROTO_TCP
            };
            let raw_sock = Socket::new(domain, Type::RAW, Some(Protocol::from(raw_proto)))?;
            raw_sock.set_nonblocking(true)?;

            // Attach a 1-instruction drop-all cBPF filter so this send-only raw socket never
            // clones incoming WAN TCP packets into kernel skb receive queues.
            const BPF_RET_DROP: [SockFilter; 1] = [SockFilter {
                code: 0x06, // BPF_RET | BPF_K
                jt: 0,
                jf: 0,
                k: 0,
            }];
            let drop_prog = SockFprog {
                len: 1,
                filter: BPF_RET_DROP.as_ptr(),
            };
            // SAFETY: valid 1-instruction classic BPF program for `SO_ATTACH_FILTER`.
            unsafe {
                libc::setsockopt(
                    raw_sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ATTACH_FILTER,
                    (&drop_prog as *const SockFprog).cast::<libc::c_void>(),
                    std::mem::size_of::<SockFprog>() as libc::socklen_t,
                );
            }

            let one: libc::c_int = 1;
            let (hdr_lvl, hdr_opt, hdr_name) = if is_v6 {
                (libc::IPPROTO_IPV6, IPV6_HDRINCL, "IPV6_HDRINCL")
            } else {
                (libc::IPPROTO_IP, libc::IP_HDRINCL, "IP_HDRINCL")
            };
            // SAFETY: valid `c_int` option for `IP_HDRINCL` / `IPV6_HDRINCL`.
            let hrc = unsafe {
                libc::setsockopt(
                    raw_sock.as_raw_fd(),
                    hdr_lvl,
                    hdr_opt,
                    (&one as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if hrc != 0 {
                let err = io::Error::last_os_error();
                if !(is_v6 && err.raw_os_error() == Some(libc::ENOPROTOOPT)) {
                    return Err(DesyncError::SocketOption {
                        option: hdr_name,
                        source: err,
                    });
                }
            }
            inherit_raw_routing(&raw_sock, raw_tcp_fd, src)?;

            // Enter TCP_REPAIR to read exact kernel snd_nxt / rcv_nxt (and optionally keep repair active).
            let repair_on: libc::c_int = TCP_REPAIR_ON;
            // SAFETY: valid `c_int` option for `TCP_REPAIR` on caller's connected TCP socket.
            let rep_rc = unsafe {
                libc::setsockopt(
                    raw_tcp_fd,
                    libc::IPPROTO_TCP,
                    TCP_REPAIR,
                    (&repair_on as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rep_rc != 0 {
                return Err(DesyncError::SocketOption {
                    option: "TCP_REPAIR(on)",
                    source: io::Error::last_os_error(),
                });
            }

            let mut session = Self {
                tcp_fd,
                raw_sock: Some(raw_sock),
                in_repair: true,
                carried_data: false,
                raw_ctx: TcpRawContext {
                    src,
                    dst,
                    snd_nxt: 0,
                    rcv_nxt: 0,
                    rcv_win,
                    pmtu,
                    hop_limit,
                    timestamp: None,
                },
            };

            let read_queue_seq = |queue: libc::c_int, opt_name: &'static str| -> Result<u32> {
                // SAFETY: valid `c_int` queue selector while socket is in `TCP_REPAIR`.
                let qrc = unsafe {
                    libc::setsockopt(
                        raw_tcp_fd,
                        libc::IPPROTO_TCP,
                        TCP_REPAIR_QUEUE,
                        (&queue as *const libc::c_int).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                if qrc != 0 {
                    return Err(DesyncError::SocketOption {
                        option: opt_name,
                        source: io::Error::last_os_error(),
                    });
                }
                let mut seq: libc::c_int = 0;
                let mut sl = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: valid `c_int` buffer for `getsockopt(TCP_QUEUE_SEQ)`.
                let src_rc = unsafe {
                    libc::getsockopt(
                        raw_tcp_fd,
                        libc::IPPROTO_TCP,
                        TCP_QUEUE_SEQ,
                        (&mut seq as *mut libc::c_int).cast::<libc::c_void>(),
                        &mut sl,
                    )
                };
                if src_rc != 0 {
                    return Err(DesyncError::SocketOption {
                        option: "TCP_QUEUE_SEQ",
                        source: io::Error::last_os_error(),
                    });
                }
                Ok(seq as u32)
            };

            session.raw_ctx.snd_nxt = read_queue_seq(TCP_SEND_QUEUE, "TCP_REPAIR_QUEUE(send)")?;
            session.raw_ctx.rcv_nxt = read_queue_seq(TCP_RECV_QUEUE, "TCP_REPAIR_QUEUE(recv)")?;

            // Linux `do_tcp_getsockopt(TCP_TIMESTAMP)` requires `tp->repair` to be active (otherwise
            // it unconditionally returns `-EPERM`), so read it here while `TCP_REPAIR` is on.
            if has_ts {
                let mut ts: libc::c_int = 0;
                let mut tsl = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: valid `c_int` buffer for `getsockopt(TCP_TIMESTAMP)` under `TCP_REPAIR`.
                let ts_rc = unsafe {
                    libc::getsockopt(
                        raw_tcp_fd,
                        libc::IPPROTO_TCP,
                        TCP_TIMESTAMP,
                        (&mut ts as *mut libc::c_int).cast::<libc::c_void>(),
                        &mut tsl,
                    )
                };
                if ts_rc == 0 {
                    let ts_ecr = obs.and_then(|o| o.peer_ts_val).unwrap_or(0);
                    session.raw_ctx.timestamp = Some((ts as u32, ts_ecr));
                }
            }

            if !keep_repair {
                session.leave_repair()?;
            }
            Ok(session)
        }

        pub const fn carried_data(&self) -> bool {
            self.carried_data
        }

        pub const fn raw_ctx(&self) -> &TcpRawContext {
            &self.raw_ctx
        }

        /// Queues real flight bytes into the kernel `TCP_SEND_QUEUE` while in `TCP_REPAIR`,
        /// advancing `snd_nxt` and populating the RTO retransmit queue without transmitting on the wire.
        ///
        /// Never blocks on `POLLOUT`: while `TCP_REPAIR` is active the kernel transmits nothing
        /// and processes no ACKs, so `WouldBlock` (`sk_sndbuf` full) cannot drain and fails fast.
        pub fn queue_sent(&self, data: &[u8]) -> Result<()> {
            if !self.in_repair {
                return Err(DesyncError::InvalidProfile(
                    "TCP_REPAIR is not active for queue_sent".into(),
                ));
            }
            if data.is_empty() {
                return Ok(());
            }
            let raw_tcp_fd = self.tcp_fd.as_raw_fd();
            let q_send: libc::c_int = TCP_SEND_QUEUE;
            // SAFETY: valid `c_int` queue selector while `TCP_REPAIR` is active.
            let qrc = unsafe {
                libc::setsockopt(
                    raw_tcp_fd,
                    libc::IPPROTO_TCP,
                    TCP_REPAIR_QUEUE,
                    (&q_send as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if qrc != 0 {
                return Err(DesyncError::SocketOption {
                    option: "TCP_REPAIR_QUEUE(send)",
                    source: io::Error::last_os_error(),
                });
            }

            let mut sent = 0usize;
            while sent < data.len() {
                // SAFETY: `data[sent..]` is valid readable memory for the duration of `send`.
                let w = unsafe {
                    libc::send(
                        raw_tcp_fd,
                        data[sent..].as_ptr().cast::<libc::c_void>(),
                        data.len() - sent,
                        libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                    )
                };
                if w > 0 {
                    sent += w as usize;
                    continue;
                }
                if w < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(DesyncError::Io(err));
                }
                return Err(DesyncError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "TCP_REPAIR queue_sent closed",
                )));
            }
            Ok(())
        }

        /// Sends a complete pre-built IP+TCP raw packet over the session's bound raw socket (sync).
        pub fn send_raw_packet(&self, packet: &[u8], dst: SocketAddr) -> Result<usize> {
            let Some(ref raw_sock) = self.raw_sock else {
                return Err(DesyncError::InvalidProfile("raw socket not open".into()));
            };
            let mut raw_addr = normalize_socket_addr(dst);
            raw_addr.set_port(0);
            let raw_dst = SockAddr::from(raw_addr);
            let mut tries = 0u8;
            loop {
                match raw_sock.send_to(packet, &raw_dst) {
                    Ok(sent) => {
                        if sent != packet.len() {
                            return Err(DesyncError::Io(io::Error::new(
                                io::ErrorKind::WriteZero,
                                format!("short raw send ({sent}/{})", packet.len()),
                            )));
                        }
                        return Ok(sent);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && tries < 4 => {
                        tries += 1;
                        let mut pf = libc::pollfd {
                            fd: raw_sock.as_raw_fd(),
                            events: libc::POLLOUT,
                            revents: 0,
                        };
                        // SAFETY: single valid pollfd with 50ms timeout.
                        let pr = unsafe { libc::poll(&mut pf, 1, 50) };
                        if pr > 0 {
                            continue;
                        }
                        if pr < 0 {
                            let pe = io::Error::last_os_error();
                            if pe.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            return Err(DesyncError::Io(pe));
                        }
                        return Err(DesyncError::Io(e));
                    }
                    Err(e) => return Err(DesyncError::Io(e)),
                }
            }
        }

        /// Async version of [`LinuxRawTcpSession::send_raw_packet`] using Tokio `AsyncFd` on the
        /// rare `WouldBlock` slow path so executor threads never block in `libc::poll`.
        pub async fn send_raw_packet_async(
            &self,
            packet: &[u8],
            dst: SocketAddr,
            timeout: Duration,
        ) -> Result<usize> {
            let Some(ref raw_sock) = self.raw_sock else {
                return Err(DesyncError::InvalidProfile("raw socket not open".into()));
            };
            let mut raw_addr = normalize_socket_addr(dst);
            raw_addr.set_port(0);
            let raw_dst = SockAddr::from(raw_addr);

            // Fast path: non-blocking sendto succeeds immediately without epoll registration.
            loop {
                match raw_sock.send_to(packet, &raw_dst) {
                    Ok(sent) => {
                        if sent != packet.len() {
                            return Err(DesyncError::Io(io::Error::new(
                                io::ErrorKind::WriteZero,
                                format!("short raw send ({sent}/{})", packet.len()),
                            )));
                        }
                        return Ok(sent);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(DesyncError::Io(e)),
                }
            }

            let deadline = Instant::now()
                .checked_add(timeout)
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
            if deadline.saturating_duration_since(Instant::now()).is_zero() {
                return Err(DesyncError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "raw packet send timed out",
                )));
            }

            // Slow path: duplicate the raw socket via `try_clone()` (`F_DUPFD_CLOEXEC`) so `AsyncFd`
            // takes sole ownership of a distinct non-blocking fd. This preserves leak-safety even if
            // the caller `mem::forget`s the future and avoids `EPOLL_CTL_ADD` `EEXIST` collisions on
            // concurrent `&self` calls.
            let dup = raw_sock.try_clone().map_err(DesyncError::Io)?;
            dup.set_nonblocking(true).map_err(DesyncError::Io)?;
            // SAFETY: `dup` is a freshly duplicated non-blocking socket solely owned by `afd`, so
            // its fd stays open and registered until `afd` is dropped.
            let afd = unsafe {
                tokio::io::unix::AsyncFd::register_with_interest(dup, tokio::io::Interest::WRITABLE)
            }
            .map_err(|e| DesyncError::Io(e.into()))?;

            while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                if rem.is_zero() {
                    break;
                }
                let mut guard = match tokio::time::timeout(rem, afd.writable()).await {
                    Ok(Ok(g)) => g,
                    Ok(Err(e)) => return Err(DesyncError::Io(e)),
                    Err(_) => break,
                };
                loop {
                    match afd.get_ref().send_to(packet, &raw_dst) {
                        Ok(sent) => {
                            if sent != packet.len() {
                                return Err(DesyncError::Io(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    format!("short raw send ({sent}/{})", packet.len()),
                                )));
                            }
                            return Ok(sent);
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(e) => return Err(DesyncError::Io(e)),
                    }
                }
            }

            Err(DesyncError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "raw packet send timed out",
            )))
        }

        /// Exits `TCP_REPAIR` cleanly (`TCP_REPAIR_OFF_NO_WP` on Linux >= 4.19, automatic `EINVAL`
        /// fallback to `TCP_REPAIR_OFF` on Keenetic Linux 4.9 / 3.10).
        pub fn leave_repair(&mut self) -> Result<()> {
            if !self.in_repair {
                return Ok(());
            }
            self.in_repair = false;
            let raw_tcp_fd = self.tcp_fd.as_raw_fd();
            let mut repair_off: libc::c_int = TCP_REPAIR_OFF_NO_WP;
            // SAFETY: valid `c_int` option for leaving `TCP_REPAIR`.
            let rc = unsafe {
                libc::setsockopt(
                    raw_tcp_fd,
                    libc::IPPROTO_TCP,
                    TCP_REPAIR,
                    (&repair_off as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINVAL) {
                repair_off = TCP_REPAIR_OFF;
                // SAFETY: valid `c_int` fallback for Linux 4.9 / 3.10.
                let rc2 = unsafe {
                    libc::setsockopt(
                        raw_tcp_fd,
                        libc::IPPROTO_TCP,
                        TCP_REPAIR,
                        (&repair_off as *const libc::c_int).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                if rc2 == 0 {
                    return Ok(());
                }
                return Err(DesyncError::SocketOption {
                    option: "TCP_REPAIR(off)",
                    source: io::Error::last_os_error(),
                });
            }
            Err(DesyncError::SocketOption {
                option: "TCP_REPAIR(off_no_wp)",
                source: err,
            })
        }
    }

    impl Drop for LinuxRawTcpSession<'_> {
        fn drop(&mut self) {
            if self.in_repair {
                let _ = self.leave_repair();
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_raw::{LinuxRawTcpSession, SynAckObserver, cached_autottl, probe_raw_tcp_capability};

#[cfg(not(target_os = "linux"))]
pub fn probe_raw_tcp_capability() -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
pub struct SynAckObserver;

#[cfg(not(target_os = "linux"))]
impl SynAckObserver {
    pub fn open(_dst: SocketAddr) -> Option<Self> {
        None
    }

    pub fn finish(self, _local_port: u16) -> SynAckObs {
        SynAckObs::default()
    }

    pub async fn finish_async(self, _local_port: u16) -> SynAckObs {
        SynAckObs::default()
    }
}
