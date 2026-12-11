//! Pure-Rust Linux `NETLINK_NETFILTER` (`NFNL_SUBSYS_IPSET`) client — Phase 1 foundation for
//! replacing C `fircd`'s kernel ipset management (`setnl.c`) directly inside `awgm-core`.
//!
//! ABI constants are verified against Keenetic Linux 3.4 / 4.9 / 5.x kernels across x86_64,
//! aarch64, mipsel (LE), and mips (BE).

use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;

// ---- Linux Netlink & Netfilter ipset ABI constants ----

#[cfg(target_os = "linux")]
const NETLINK_NETFILTER: libc::c_int = 12;

const NFNL_SUBSYS_IPSET: u16 = 6;
const NFNETLINK_V0: u8 = 0;
const IPSET_PROTOCOL: u8 = 6;
pub const IPSET_MAXNAMELEN: usize = 32;

const IPSET_CMD_PROTOCOL: u8 = 1;
const IPSET_CMD_CREATE: u8 = 2;
const IPSET_CMD_DESTROY: u8 = 3;
const IPSET_CMD_FLUSH: u8 = 4;
const IPSET_CMD_RENAME: u8 = 5;
const IPSET_CMD_SWAP: u8 = 6;
const IPSET_CMD_LIST: u8 = 7;
const IPSET_CMD_ADD: u8 = 9;
const IPSET_CMD_DEL: u8 = 10;
const IPSET_CMD_TYPE: u8 = 13;

const IPSET_ATTR_PROTOCOL: u16 = 1;
const IPSET_ATTR_SETNAME: u16 = 2;
const IPSET_ATTR_TYPENAME: u16 = 3;
const IPSET_ATTR_SETNAME2: u16 = 3;
const IPSET_ATTR_REVISION: u16 = 4;
const IPSET_ATTR_FAMILY: u16 = 5;
const IPSET_ATTR_FLAGS: u16 = 6;
const IPSET_ATTR_DATA: u16 = 7;

const IPSET_ATTR_IP: u16 = 1;
const IPSET_ATTR_CIDR: u16 = 3;
const IPSET_ATTR_HASHSIZE: u16 = 18;
const IPSET_ATTR_MAXELEM: u16 = 19;

const IPSET_ATTR_IPADDR_IPV4: u16 = 1;
const IPSET_ATTR_IPADDR_IPV6: u16 = 2;

const IPSET_FLAG_LIST_SETNAME: u32 = 2;

const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;

const NLA_F_NESTED: u16 = 0x8000;
const NLA_F_NET_BYTEORDER: u16 = 0x4000;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | NLA_F_NET_BYTEORDER);

const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;
const NLA_HDRLEN: usize = 4;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_ROOT: u16 = 0x0100;
const NLM_F_MATCH: u16 = 0x0200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
const NLM_F_EXCL: u16 = 0x0200;

const IPSET_ERR_FIND_TYPE: i32 = 4098;
const IPSET_ERR_BUSY: i32 = 4100;
const IPSET_ERR_EXIST_SETNAME2: i32 = 4101;
const IPSET_ERR_INVALID_FAMILY: i32 = 4106;
const IPSET_ERR_REFERENCED: i32 = 4108;

const IPSET_MIN_SIZE: u32 = 1024;
#[cfg(target_os = "linux")]
const SETNL_MAX_DATAGRAM: usize = 32 * 1024;
#[cfg(target_os = "linux")]
const SETNL_RECV_BUF: usize = 32 * 1024;
#[cfg(target_os = "linux")]
const SETNL_SINGLE_MSG_HEADROOM: usize = 256;
#[cfg(target_os = "linux")]
const SETNL_ROUND_TIMEOUT_MS: i32 = 2_000;

/// Kernel `ip_set` capability probe result for `hash:net` IPv4/IPv6 sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpsetCaps {
    pub has_hash_net: bool,
    pub has_hash_net_v4: bool,
    pub has_hash_net_v6: bool,
    pub rev4: u8,
    pub rev6: u8,
}

/// Validates a Linux `ipset` name (1..31 ASCII bytes, matching `IPSET_MAXNAMELEN = 32` incl. NUL).
pub fn validate_ipset_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() >= IPSET_MAXNAMELEN {
        bail!(
            "ipset name '{name}' must be 1..{} bytes long",
            IPSET_MAXNAMELEN - 1
        );
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        bail!("ipset name '{name}' contains disallowed characters");
    }
    Ok(())
}

/// Validates a prefix list against the target address family and Linux `hash:net` bounds
/// (prefix length must be `1..=32` for IPv4 or `1..=128` for IPv6).
pub fn validate_prefixes(is_v6: bool, prefixes: &[IpNet]) -> Result<()> {
    let max_prefix = if is_v6 { 128 } else { 32 };
    for net in prefixes {
        let net_is_v6 = matches!(net, IpNet::V6(_));
        if net_is_v6 != is_v6 {
            bail!(
                "ipset family mismatch: expected {} prefix, got '{net}'",
                if is_v6 { "IPv6" } else { "IPv4" }
            );
        }
        let p = net.prefix_len();
        if p == 0 || p > max_prefix {
            bail!(
                "ipset hash:net rejects prefix length /{p} in '{net}' (must be 1..={max_prefix})"
            );
        }
    }
    Ok(())
}

#[inline]
fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Binary encoder for a single `NETLINK_NETFILTER` `ipset` message.
struct NlMsgWriter<'a> {
    buf: &'a mut Vec<u8>,
    start: usize,
}

impl<'a> NlMsgWriter<'a> {
    fn begin(buf: &'a mut Vec<u8>, cmd: u8, flags: u16, seq: u32) -> Self {
        let start = buf.len();
        let msg_type = (NFNL_SUBSYS_IPSET << 8) | u16::from(cmd);
        let nl_flags = NLM_F_REQUEST | flags;
        // Reserve 16-byte nlmsghdr (native endian) + 4-byte nfgenmsg
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len (patched on finish)
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&nl_flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        buf.push(NFPROTO_IPV4); // nfgen_family
        buf.push(NFNETLINK_V0); // version
        buf.extend_from_slice(&0u16.to_be_bytes()); // res_id
        let mut w = Self { buf, start };
        w.put_u8(IPSET_ATTR_PROTOCOL, IPSET_PROTOCOL);
        w
    }

    fn put_attr(&mut self, attr_type: u16, payload: &[u8]) {
        let total = NLA_HDRLEN + payload.len();
        let aligned = nlmsg_align(total);
        self.buf.extend_from_slice(&(total as u16).to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.buf.resize(self.buf.len() + (aligned - total), 0);
    }

    fn put_u8(&mut self, attr_type: u16, v: u8) {
        self.put_attr(attr_type, &[v]);
    }

    fn put_be32(&mut self, attr_type: u16, v: u32) {
        self.put_attr(attr_type | NLA_F_NET_BYTEORDER, &v.to_be_bytes());
    }

    fn put_strz(&mut self, attr_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.put_attr(attr_type, &bytes);
    }

    fn nest_start(&mut self, attr_type: u16) -> usize {
        let pos = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
        pos
    }

    fn nest_end(&mut self, nest_pos: usize) {
        let len = (self.buf.len() - nest_pos) as u16;
        self.buf[nest_pos..nest_pos + 2].copy_from_slice(&len.to_ne_bytes());
    }

    fn finish(self) -> usize {
        let len = self.buf.len() - self.start;
        self.buf[self.start..self.start + 4].copy_from_slice(&(len as u32).to_ne_bytes());
        len
    }
}

pub fn build_protocol_msg(seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    let w = NlMsgWriter::begin(&mut buf, IPSET_CMD_PROTOCOL, NLM_F_ACK, seq);
    w.finish();
    buf
}

pub fn build_type_probe_msg(seq: u32, is_v6: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    let mut w = NlMsgWriter::begin(&mut buf, IPSET_CMD_TYPE, NLM_F_ACK, seq);
    w.put_strz(IPSET_ATTR_TYPENAME, "hash:net");
    w.put_u8(
        IPSET_ATTR_FAMILY,
        if is_v6 { NFPROTO_IPV6 } else { NFPROTO_IPV4 },
    );
    w.finish();
    buf
}

pub fn build_create_hash_net_msg(
    seq: u32,
    name: &str,
    is_v6: bool,
    revision: u8,
    expected_elems: usize,
) -> Result<Vec<u8>> {
    validate_ipset_name(name)?;
    let maxelem = (expected_elems.min(u32::MAX as usize) as u32).max(IPSET_MIN_SIZE);
    let want = ((expected_elems / 2).min(u32::MAX as usize) as u32).max(IPSET_MIN_SIZE);
    let mut hashsize = IPSET_MIN_SIZE;
    while hashsize < want && hashsize < (1u32 << 24) {
        hashsize <<= 1;
    }
    let mut buf = Vec::with_capacity(160);
    let mut w = NlMsgWriter::begin(&mut buf, IPSET_CMD_CREATE, NLM_F_ACK | NLM_F_EXCL, seq);
    w.put_strz(IPSET_ATTR_SETNAME, name);
    w.put_strz(IPSET_ATTR_TYPENAME, "hash:net");
    w.put_u8(IPSET_ATTR_REVISION, revision);
    w.put_u8(
        IPSET_ATTR_FAMILY,
        if is_v6 { NFPROTO_IPV6 } else { NFPROTO_IPV4 },
    );
    let data = w.nest_start(IPSET_ATTR_DATA);
    w.put_be32(IPSET_ATTR_HASHSIZE, hashsize);
    w.put_be32(IPSET_ATTR_MAXELEM, maxelem);
    w.nest_end(data);
    w.finish();
    Ok(buf)
}

pub fn build_destroy_msg(seq: u32, name: &str) -> Result<Vec<u8>> {
    validate_ipset_name(name)?;
    let mut buf = Vec::with_capacity(96);
    let mut w = NlMsgWriter::begin(&mut buf, IPSET_CMD_DESTROY, NLM_F_ACK, seq);
    w.put_strz(IPSET_ATTR_SETNAME, name);
    w.finish();
    Ok(buf)
}

pub fn build_flush_msg(seq: u32, name: &str) -> Result<Vec<u8>> {
    validate_ipset_name(name)?;
    let mut buf = Vec::with_capacity(96);
    let mut w = NlMsgWriter::begin(&mut buf, IPSET_CMD_FLUSH, NLM_F_ACK, seq);
    w.put_strz(IPSET_ATTR_SETNAME, name);
    w.finish();
    Ok(buf)
}

pub fn build_two_name_msg(seq: u32, cmd: u8, from: &str, to: &str) -> Result<Vec<u8>> {
    validate_ipset_name(from)?;
    validate_ipset_name(to)?;
    let mut buf = Vec::with_capacity(128);
    let mut w = NlMsgWriter::begin(&mut buf, cmd, NLM_F_ACK, seq);
    w.put_strz(IPSET_ATTR_SETNAME, from);
    w.put_strz(IPSET_ATTR_SETNAME2, to);
    w.finish();
    Ok(buf)
}

pub fn build_list_names_msg(seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    let mut w = NlMsgWriter::begin(&mut buf, IPSET_CMD_LIST, NLM_F_DUMP, seq);
    w.put_be32(IPSET_ATTR_FLAGS, IPSET_FLAG_LIST_SETNAME);
    w.finish();
    buf
}

pub fn append_prefix_op_msg(
    buf: &mut Vec<u8>,
    seq: u32,
    cmd: u8,
    flags: u16,
    name: &str,
    net: IpNet,
) -> Result<usize> {
    validate_ipset_name(name)?;
    let cidr = net.prefix_len();
    let max_cidr = match net {
        IpNet::V4(_) => 32,
        IpNet::V6(_) => 128,
    };
    if cidr == 0 || cidr > max_cidr {
        bail!("invalid ipset hash:net prefix length /{cidr} in '{net}'");
    }
    let mut w = NlMsgWriter::begin(buf, cmd, flags, seq);
    w.put_strz(IPSET_ATTR_SETNAME, name);
    let data = w.nest_start(IPSET_ATTR_DATA);
    let ip_nest = w.nest_start(IPSET_ATTR_IP);
    match net.network() {
        IpAddr::V4(v4) => {
            w.put_attr(IPSET_ATTR_IPADDR_IPV4 | NLA_F_NET_BYTEORDER, &v4.octets());
        }
        IpAddr::V6(v6) => {
            w.put_attr(IPSET_ATTR_IPADDR_IPV6 | NLA_F_NET_BYTEORDER, &v6.octets());
        }
    }
    w.nest_end(ip_nest);
    w.put_u8(IPSET_ATTR_CIDR, cidr);
    w.nest_end(data);
    Ok(w.finish())
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedNlMsg<'a> {
    Error { seq: u32, err_code: i32 },
    Done { seq: u32 },
    Ipset { seq: u32, cmd: u8, attrs: &'a [u8] },
    Other,
}

fn parse_nl_messages(datagram: &[u8]) -> Vec<ParsedNlMsg<'_>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while datagram.len().saturating_sub(off) >= NLMSG_HDRLEN {
        let nlmsg_len = u32::from_ne_bytes(datagram[off..off + 4].try_into().unwrap()) as usize;
        if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > datagram.len() - off {
            break;
        }
        let nlmsg_type = u16::from_ne_bytes(datagram[off + 4..off + 6].try_into().unwrap());
        let seq = u32::from_ne_bytes(datagram[off + 8..off + 12].try_into().unwrap());
        let payload = &datagram[off + NLMSG_HDRLEN..off + nlmsg_len];

        if nlmsg_type == NLMSG_ERROR {
            if payload.len() >= 4 {
                let raw = i32::from_ne_bytes(payload[..4].try_into().unwrap());
                let code = if raw < 0 { raw.saturating_neg() } else { raw };
                out.push(ParsedNlMsg::Error {
                    seq,
                    err_code: code,
                });
            }
        } else if nlmsg_type == NLMSG_DONE {
            out.push(ParsedNlMsg::Done { seq });
        } else if (nlmsg_type >> 8) == NFNL_SUBSYS_IPSET && payload.len() >= NFGENMSG_LEN {
            out.push(ParsedNlMsg::Ipset {
                seq,
                cmd: (nlmsg_type & 0xff) as u8,
                attrs: &payload[NFGENMSG_LEN..],
            });
        } else {
            out.push(ParsedNlMsg::Other);
        }

        let step = nlmsg_align(nlmsg_len);
        let Some(next_off) = off.checked_add(step) else {
            break;
        };
        if step == 0 || next_off > datagram.len() {
            break;
        }
        off = next_off;
    }
    out
}

fn iter_nlattrs(mut slice: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attrs = Vec::new();
    while slice.len() >= NLA_HDRLEN {
        let len = u16::from_ne_bytes([slice[0], slice[1]]) as usize;
        let kind = u16::from_ne_bytes([slice[2], slice[3]]) & NLA_TYPE_MASK;
        if len < NLA_HDRLEN || len > slice.len() {
            break;
        }
        attrs.push((kind, &slice[NLA_HDRLEN..len]));
        let step = nlmsg_align(len);
        if step == 0 || step > slice.len() {
            break;
        }
        slice = &slice[step..];
    }
    attrs
}

fn extract_revision_from_attrs(attrs: &[u8]) -> Option<u8> {
    for (kind, val) in iter_nlattrs(attrs) {
        if kind == IPSET_ATTR_REVISION && val.len() == 1 {
            return Some(val[0]);
        }
    }
    None
}

fn extract_setname_from_attrs(attrs: &[u8]) -> Option<String> {
    for (kind, val) in iter_nlattrs(attrs) {
        if kind == IPSET_ATTR_SETNAME {
            let nul = val.iter().position(|&b| b == 0)?;
            let s = std::str::from_utf8(&val[..nul]).ok()?;
            return Some(s.to_string());
        }
    }
    None
}

fn format_ipset_error(code: i32) -> anyhow::Error {
    match code {
        IPSET_ERR_FIND_TYPE => anyhow::anyhow!("kernel lacks ipset hash:net module (code {code})"),
        IPSET_ERR_BUSY => anyhow::anyhow!("ipset is busy (code {code})"),
        IPSET_ERR_EXIST_SETNAME2 => anyhow::anyhow!("target ipset does not exist (code {code})"),
        IPSET_ERR_REFERENCED => {
            anyhow::anyhow!("ipset is still referenced by iptables (code {code})")
        }
        c if c < 4096 => anyhow::anyhow!(
            "ipset netlink errno {c}: {}",
            std::io::Error::from_raw_os_error(c)
        ),
        c => anyhow::anyhow!("ipset kernel error code {c}"),
    }
}

/// Live Linux `NETLINK_NETFILTER` client for zero-fork kernel `ipset` management.
#[cfg(target_os = "linux")]
pub struct IpsetClient {
    fd: libc::c_int,
    seq: u32,
    caps: Option<IpsetCaps>,
    recv_buf: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl Drop for IpsetClient {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl IpsetClient {
    pub fn open() -> Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("open NETLINK_NETFILTER socket for ipset");
        }
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let rc = unsafe {
            libc::bind(
                fd,
                (&sa as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(err).context("bind NETLINK_NETFILTER socket");
        }
        Ok(Self {
            fd,
            seq: 0,
            caps: None,
            recv_buf: vec![0u8; SETNL_RECV_BUF],
        })
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            self.seq = 1;
        }
        self.seq
    }

    fn round_trip<F>(
        &mut self,
        msg: &[u8],
        first_seq: u32,
        last_seq: u32,
        is_dump: bool,
        mut on_ipset: F,
    ) -> Result<i32>
    where
        F: FnMut(u8, &[u8]),
    {
        let sent = unsafe { libc::send(self.fd, msg.as_ptr().cast(), msg.len(), 0) };
        if sent < 0 {
            return Err(std::io::Error::last_os_error()).context("send ipset netlink message");
        }
        if (sent as usize) != msg.len() {
            bail!(
                "short send on ipset netlink socket ({sent} != {})",
                msg.len()
            );
        }

        let deadline = std::time::Instant::now()
            + std::time::Duration::from_millis(SETNL_ROUND_TIMEOUT_MS as u64);
        let mut first_err: i32 = 0;

        loop {
            let rem = deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or_else(|| anyhow::anyhow!("ipset netlink reply timed out"))?;
            let wait_ms = rem.as_millis().clamp(1, SETNL_ROUND_TIMEOUT_MS as u128) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let pr = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
            if pr == 0 {
                bail!("ipset netlink reply timed out");
            }
            if pr < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err).context("poll ipset netlink socket");
            }

            let got = unsafe {
                libc::recv(
                    self.fd,
                    self.recv_buf.as_mut_ptr().cast(),
                    self.recv_buf.len(),
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                )
            };
            if got < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) {
                    continue;
                }
                return Err(err).context("recv ipset netlink reply");
            }
            let got_usize = got as usize;
            if got_usize == 0 || got_usize > self.recv_buf.len() {
                bail!("unexpected ipset netlink datagram length ({got_usize})");
            }

            for parsed in parse_nl_messages(&self.recv_buf[..got_usize]) {
                match parsed {
                    ParsedNlMsg::Error { seq, err_code } => {
                        if seq.wrapping_sub(first_seq) <= last_seq.wrapping_sub(first_seq) {
                            if err_code != 0 && first_err == 0 {
                                first_err = err_code;
                            }
                            if is_dump || seq == last_seq {
                                return Ok(first_err);
                            }
                        }
                    }
                    ParsedNlMsg::Done { seq } => {
                        if is_dump
                            && seq.wrapping_sub(first_seq) <= last_seq.wrapping_sub(first_seq)
                        {
                            return Ok(first_err);
                        }
                    }
                    ParsedNlMsg::Ipset { seq, cmd, attrs } => {
                        if seq.wrapping_sub(first_seq) <= last_seq.wrapping_sub(first_seq) {
                            on_ipset(cmd, attrs);
                        }
                    }
                    ParsedNlMsg::Other => {}
                }
            }
        }
    }

    pub fn probe(&mut self) -> Result<IpsetCaps> {
        let seq = self.next_seq();
        let msg = build_protocol_msg(seq);
        let code = self.round_trip(&msg, seq, seq, false, |_, _| {})?;
        if code != 0 {
            return Err(format_ipset_error(code));
        }

        let mut revs = [0u8; 2];
        let mut has_family = [false; 2];
        for (idx, is_v6) in [false, true].into_iter().enumerate() {
            let seq = self.next_seq();
            let msg = build_type_probe_msg(seq, is_v6);
            let mut got_rev = None;
            let code = self.round_trip(&msg, seq, seq, false, |cmd, attrs| {
                if cmd == IPSET_CMD_TYPE {
                    got_rev = extract_revision_from_attrs(attrs);
                }
            })?;
            if code == IPSET_ERR_FIND_TYPE
                || (is_v6 && matches!(code, IPSET_ERR_INVALID_FAMILY | libc::EAFNOSUPPORT))
            {
                has_family[idx] = false;
                continue;
            }
            if code != 0 {
                return Err(format_ipset_error(code));
            }
            revs[idx] = got_rev.ok_or_else(|| anyhow::anyhow!("missing IPSET_ATTR_REVISION"))?;
            has_family[idx] = true;
        }

        let caps = IpsetCaps {
            has_hash_net: has_family[0] || has_family[1],
            has_hash_net_v4: has_family[0],
            has_hash_net_v6: has_family[1],
            rev4: revs[0],
            rev6: revs[1],
        };
        self.caps = Some(caps);
        Ok(caps)
    }

    pub fn list_names(&mut self) -> Result<Vec<String>> {
        let seq = self.next_seq();
        let msg = build_list_names_msg(seq);
        let mut names = Vec::new();
        let code = self.round_trip(&msg, seq, seq, true, |cmd, attrs| {
            if cmd == IPSET_CMD_LIST
                && let Some(n) = extract_setname_from_attrs(attrs)
            {
                names.push(n);
            }
        })?;
        if code != 0 {
            return Err(format_ipset_error(code));
        }
        names.sort();
        Ok(names)
    }

    pub fn destroy(&mut self, name: &str) -> Result<()> {
        let seq = self.next_seq();
        let msg = build_destroy_msg(seq, name)?;
        let code = self.round_trip(&msg, seq, seq, false, |_, _| {})?;
        if code == 0 || code == libc::ENOENT {
            Ok(())
        } else {
            Err(format_ipset_error(code))
        }
    }

    pub fn flush(&mut self, name: &str) -> Result<()> {
        let seq = self.next_seq();
        let msg = build_flush_msg(seq, name)?;
        let code = self.round_trip(&msg, seq, seq, false, |_, _| {})?;
        if code == 0 {
            Ok(())
        } else {
            Err(format_ipset_error(code))
        }
    }

    pub fn del_prefix(&mut self, name: &str, net: IpNet) -> Result<()> {
        let seq = self.next_seq();
        let mut buf = Vec::with_capacity(128);
        append_prefix_op_msg(&mut buf, seq, IPSET_CMD_DEL, NLM_F_ACK, name, net)?;
        let code = self.round_trip(&buf, seq, seq, false, |_, _| {})?;
        if code == 0 || code == libc::ENOENT {
            Ok(())
        } else {
            Err(format_ipset_error(code))
        }
    }

    pub fn atomic_replace(
        &mut self,
        live: &str,
        scratch: &str,
        is_v6: bool,
        prefixes: &[IpNet],
    ) -> Result<()> {
        validate_ipset_name(live)?;
        validate_ipset_name(scratch)?;
        if live == scratch {
            bail!("live and scratch ipset names must differ");
        }
        validate_prefixes(is_v6, prefixes)?;

        let caps = match self.caps {
            Some(c) => c,
            None => self.probe()?,
        };
        let family_ok = if is_v6 {
            caps.has_hash_net_v6
        } else {
            caps.has_hash_net_v4
        };
        if !family_ok {
            bail!(
                "kernel does not support {} ipset hash:net",
                if is_v6 { "IPv6" } else { "IPv4" }
            );
        }

        self.destroy(scratch)?;
        let rev = if is_v6 { caps.rev6 } else { caps.rev4 };
        let seq = self.next_seq();
        let create_msg = build_create_hash_net_msg(seq, scratch, is_v6, rev, prefixes.len())?;
        let code = self.round_trip(&create_msg, seq, seq, false, |_, _| {})?;
        if code != 0 {
            return Err(format_ipset_error(code));
        }

        let res = (|| -> Result<()> {
            self.batch_add_prefixes(scratch, prefixes)?;
            let swap_seq = self.next_seq();
            let swap_msg = build_two_name_msg(swap_seq, IPSET_CMD_SWAP, scratch, live)?;
            let code = self.round_trip(&swap_msg, swap_seq, swap_seq, false, |_, _| {})?;
            if code == IPSET_ERR_EXIST_SETNAME2 {
                let ren_seq = self.next_seq();
                let ren_msg = build_two_name_msg(ren_seq, IPSET_CMD_RENAME, scratch, live)?;
                let rc = self.round_trip(&ren_msg, ren_seq, ren_seq, false, |_, _| {})?;
                if rc != 0 {
                    return Err(format_ipset_error(rc));
                }
                return Ok(());
            }
            if code != 0 {
                return Err(format_ipset_error(code));
            }
            let _ = self.destroy(scratch);
            Ok(())
        })();

        if res.is_err() {
            let _ = self.destroy(scratch);
        }
        res
    }

    fn batch_add_prefixes(&mut self, name: &str, prefixes: &[IpNet]) -> Result<()> {
        let mut batch = Vec::with_capacity(SETNL_MAX_DATAGRAM);
        let mut first_seq = 0u32;
        let mut last_seq = 0u32;
        let mut last_msg_start = 0usize;

        for &net in prefixes {
            if !batch.is_empty() && batch.len() + SETNL_SINGLE_MSG_HEADROOM > SETNL_MAX_DATAGRAM {
                patch_nlmsg_flag(&mut batch, last_msg_start, NLM_F_ACK);
                let code = self.round_trip(&batch, first_seq, last_seq, false, |_, _| {})?;
                if code != 0 {
                    return Err(format_ipset_error(code));
                }
                batch.clear();
            }
            let seq = self.next_seq();
            if batch.is_empty() {
                first_seq = seq;
            }
            last_seq = seq;
            last_msg_start = batch.len();
            append_prefix_op_msg(&mut batch, seq, IPSET_CMD_ADD, 0, name, net)?;
        }

        if !batch.is_empty() {
            patch_nlmsg_flag(&mut batch, last_msg_start, NLM_F_ACK);
            let code = self.round_trip(&batch, first_seq, last_seq, false, |_, _| {})?;
            if code != 0 {
                return Err(format_ipset_error(code));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn patch_nlmsg_flag(buf: &mut [u8], msg_start: usize, flag: u16) {
    let cur = u16::from_ne_bytes([buf[msg_start + 6], buf[msg_start + 7]]);
    buf[msg_start + 6..msg_start + 8].copy_from_slice(&(cur | flag).to_ne_bytes());
}

/// CLI entrypoint for `awgm-core ipset <probe|list|replace|destroy>`.
pub fn cmd_ipset_sync(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    match sub {
        "" | "-h" | "--help" | "help" => {
            println!(
                "USAGE:\n\
                 \tawgm-core ipset probe\n\
                 \tawgm-core ipset list\n\
                 \tawgm-core ipset replace <setname> <v4|v6> [cidr...]\n\
                 \tawgm-core ipset del <setname> <cidr>\n\
                 \tawgm-core ipset flush <setname>\n\
                 \tawgm-core ipset destroy <setname>"
            );
            Ok(())
        }
        #[cfg(target_os = "linux")]
        "probe" => {
            let mut client = IpsetClient::open()?;
            let caps = client.probe()?;
            println!(
                "{}",
                serde_json::json!({
                    "has_hash_net": caps.has_hash_net,
                    "rev4": caps.rev4,
                    "rev6": caps.rev6,
                })
            );
            Ok(())
        }
        #[cfg(target_os = "linux")]
        "list" => {
            let mut client = IpsetClient::open()?;
            let names = client.list_names()?;
            println!("{}", serde_json::to_string(&names)?);
            Ok(())
        }
        #[cfg(target_os = "linux")]
        "replace" => {
            if rest.len() < 2 {
                bail!("usage: awgm-core ipset replace <setname> <v4|v6> [cidr...]");
            }
            let live = &rest[0];
            validate_ipset_name(live)?;
            let is_v6 = match rest[1].as_str() {
                "v4" | "4" | "ipv4" => false,
                "v6" | "6" | "ipv6" => true,
                other => bail!("expected family 'v4' or 'v6', got '{other}'"),
            };
            let mut prefixes = Vec::with_capacity(rest.len().saturating_sub(2));
            for raw in &rest[2..] {
                let net: IpNet = if raw.contains('/') {
                    raw.parse()
                        .with_context(|| format!("invalid CIDR '{raw}'"))?
                } else {
                    let ip: IpAddr = raw.parse().with_context(|| format!("invalid IP '{raw}'"))?;
                    IpNet::from(ip)
                };
                prefixes.push(net);
            }
            let scratch = make_scratch_name(live);
            let mut client = IpsetClient::open()?;
            client.atomic_replace(live, &scratch, is_v6, &prefixes)?;
            println!("OK: replaced ipset '{live}' ({} prefixes)", prefixes.len());
            Ok(())
        }
        #[cfg(target_os = "linux")]
        "del" => {
            if rest.len() != 2 {
                bail!("usage: awgm-core ipset del <setname> <cidr>");
            }
            let name = &rest[0];
            validate_ipset_name(name)?;
            let raw = &rest[1];
            let net: IpNet = if raw.contains('/') {
                raw.parse()
                    .with_context(|| format!("invalid CIDR '{raw}'"))?
            } else {
                let ip: IpAddr = raw.parse().with_context(|| format!("invalid IP '{raw}'"))?;
                IpNet::from(ip)
            };
            let mut client = IpsetClient::open()?;
            client.del_prefix(name, net)?;
            println!("OK: deleted '{net}' from ipset '{name}'");
            Ok(())
        }
        #[cfg(target_os = "linux")]
        "flush" => {
            if rest.len() != 1 {
                bail!("usage: awgm-core ipset flush <setname>");
            }
            let name = &rest[0];
            let mut client = IpsetClient::open()?;
            client.flush(name)?;
            println!("OK: flushed ipset '{name}'");
            Ok(())
        }
        #[cfg(target_os = "linux")]
        "destroy" => {
            if rest.len() != 1 {
                bail!("usage: awgm-core ipset destroy <setname>");
            }
            let name = &rest[0];
            let mut client = IpsetClient::open()?;
            client.destroy(name)?;
            println!("OK: destroyed ipset '{name}'");
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        "probe" | "list" | "replace" | "del" | "flush" | "destroy" => {
            let _ = rest;
            bail!("ipset netlink operations are only supported on Linux")
        }
        other => bail!("unknown ipset subcommand '{other}'"),
    }
}

#[cfg(any(target_os = "linux", test))]
fn make_scratch_name(live: &str) -> String {
    let suffix = ".tmp";
    let max_prefix = (IPSET_MAXNAMELEN - 1).saturating_sub(suffix.len());
    let base: String = live.chars().take(max_prefix).collect();
    let cand = format!("{base}{suffix}");
    if cand == live {
        format!("_{}", &base[..base.len().saturating_sub(1)])
    } else {
        cand
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ipset_names_and_prefixes() {
        assert!(validate_ipset_name("firc_v4").is_ok());
        assert!(validate_ipset_name("awgm-test:1.0").is_ok());
        assert!(validate_ipset_name("").is_err());
        assert!(validate_ipset_name(&"a".repeat(32)).is_err());
        assert!(validate_ipset_name("bad name").is_err());
        assert!(validate_ipset_name("bad/name").is_err());

        let v4: Vec<IpNet> = vec!["1.1.1.0/24".parse().unwrap(), "8.8.8.8/32".parse().unwrap()];
        assert!(validate_prefixes(false, &v4).is_ok());
        assert!(validate_prefixes(true, &v4).is_err());
        assert!(validate_prefixes(false, &["0.0.0.0/0".parse().unwrap()]).is_err());

        let v6: Vec<IpNet> = vec!["2001:db8::/32".parse().unwrap()];
        assert!(validate_prefixes(true, &v6).is_ok());
        assert!(validate_prefixes(true, &["::/0".parse().unwrap()]).is_err());

        let sc = make_scratch_name(&"x".repeat(31));
        assert!(validate_ipset_name(&sc).is_ok());
        assert_ne!(sc, "x".repeat(31));
    }

    #[test]
    fn encodes_and_parses_ipset_netlink_messages_with_exact_abi() {
        let create = build_create_hash_net_msg(7, "awgm_t4", false, 6, 2000).unwrap();
        assert_eq!(create.len() % 4, 0);
        let parsed = parse_nl_messages(&create);
        assert_eq!(parsed.len(), 1);
        match &parsed[0] {
            ParsedNlMsg::Ipset { seq, cmd, attrs } => {
                assert_eq!(*seq, 7);
                assert_eq!(*cmd, IPSET_CMD_CREATE);
                assert_eq!(
                    extract_setname_from_attrs(attrs).as_deref(),
                    Some("awgm_t4")
                );
                assert_eq!(extract_revision_from_attrs(attrs), Some(6));
                let attr_list = iter_nlattrs(attrs);
                assert!(
                    attr_list
                        .iter()
                        .any(|(k, v)| *k == IPSET_ATTR_PROTOCOL && *v == [6])
                );
                assert!(
                    attr_list
                        .iter()
                        .any(|(k, v)| *k == IPSET_ATTR_FAMILY && *v == [NFPROTO_IPV4])
                );
                let data = attr_list
                    .iter()
                    .find(|(k, _)| *k == IPSET_ATTR_DATA)
                    .unwrap()
                    .1;
                let data_attrs = iter_nlattrs(data);
                let hs = data_attrs
                    .iter()
                    .find(|(k, _)| *k == IPSET_ATTR_HASHSIZE)
                    .unwrap()
                    .1;
                let me = data_attrs
                    .iter()
                    .find(|(k, _)| *k == IPSET_ATTR_MAXELEM)
                    .unwrap()
                    .1;
                assert_eq!(u32::from_be_bytes(hs.try_into().unwrap()), 1024);
                assert_eq!(u32::from_be_bytes(me.try_into().unwrap()), 2000);
            }
            other => panic!("unexpected parsed msg: {other:?}"),
        }

        // Batch IPv4 + IPv6 ADD messages
        let mut batch = Vec::new();
        append_prefix_op_msg(
            &mut batch,
            10,
            IPSET_CMD_ADD,
            0,
            "awgm_t4",
            "203.0.113.99/24".parse().unwrap(),
        )
        .unwrap();
        append_prefix_op_msg(
            &mut batch,
            11,
            IPSET_CMD_ADD,
            NLM_F_ACK,
            "awgm_t6",
            "2001:db8::1/48".parse().unwrap(),
        )
        .unwrap();
        let msgs = parse_nl_messages(&batch);
        assert_eq!(msgs.len(), 2);
        match &msgs[0] {
            ParsedNlMsg::Ipset { seq, cmd, attrs } => {
                assert_eq!(*seq, 10);
                assert_eq!(*cmd, IPSET_CMD_ADD);
                let data = iter_nlattrs(attrs)
                    .into_iter()
                    .find(|(k, _)| *k == IPSET_ATTR_DATA)
                    .unwrap()
                    .1;
                let d_attrs = iter_nlattrs(data);
                let ip_nested = d_attrs.iter().find(|(k, _)| *k == IPSET_ATTR_IP).unwrap().1;
                let ip_val = iter_nlattrs(ip_nested)
                    .into_iter()
                    .find(|(k, _)| *k == IPSET_ATTR_IPADDR_IPV4)
                    .unwrap()
                    .1;
                // Masked network address 203.0.113.0
                assert_eq!(ip_val, &[203, 0, 113, 0]);
                let cidr = d_attrs
                    .iter()
                    .find(|(k, _)| *k == IPSET_ATTR_CIDR)
                    .unwrap()
                    .1;
                assert_eq!(cidr, &[24]);
            }
            other => panic!("unexpected msg[0]: {other:?}"),
        }

        // FLUSH + DEL message encoding
        let flush_msg = build_flush_msg(12, "awgm_t4").unwrap();
        match &parse_nl_messages(&flush_msg)[0] {
            ParsedNlMsg::Ipset { seq, cmd, attrs } => {
                assert_eq!(*seq, 12);
                assert_eq!(*cmd, IPSET_CMD_FLUSH);
                assert_eq!(
                    extract_setname_from_attrs(attrs).as_deref(),
                    Some("awgm_t4")
                );
            }
            other => panic!("unexpected flush msg: {other:?}"),
        }
        let mut del_msg = Vec::new();
        append_prefix_op_msg(
            &mut del_msg,
            13,
            IPSET_CMD_DEL,
            NLM_F_ACK,
            "awgm_t4",
            "203.0.113.10/32".parse().unwrap(),
        )
        .unwrap();
        match &parse_nl_messages(&del_msg)[0] {
            ParsedNlMsg::Ipset { seq, cmd, .. } => {
                assert_eq!(*seq, 13);
                assert_eq!(*cmd, IPSET_CMD_DEL);
            }
            other => panic!("unexpected del msg: {other:?}"),
        }

        // Synthetic NLMSG_ERROR with -IPSET_ERR_EXIST_SETNAME2 (-4101)
        let mut err_pkt = Vec::new();
        err_pkt.extend_from_slice(&20u32.to_ne_bytes());
        err_pkt.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        err_pkt.extend_from_slice(&0u16.to_ne_bytes());
        err_pkt.extend_from_slice(&42u32.to_ne_bytes());
        err_pkt.extend_from_slice(&0u32.to_ne_bytes());
        err_pkt.extend_from_slice(&(-IPSET_ERR_EXIST_SETNAME2).to_ne_bytes());
        assert_eq!(
            parse_nl_messages(&err_pkt),
            vec![ParsedNlMsg::Error {
                seq: 42,
                err_code: IPSET_ERR_EXIST_SETNAME2,
            }]
        );

        // Malformed trailing nlmsghdr with u32::MAX length must not overflow on 32-bit targets
        let mut overflow_pkt = err_pkt.clone();
        overflow_pkt.extend_from_slice(&u32::MAX.to_ne_bytes());
        overflow_pkt.extend_from_slice(&[0u8; 16]);
        assert_eq!(parse_nl_messages(&overflow_pkt).len(), 1);
    }
}
