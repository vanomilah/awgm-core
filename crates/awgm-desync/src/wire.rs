use std::net::{IpAddr, SocketAddr};

use crate::error::{DesyncError, Result};
use crate::parser::{
    is_valid_hostname_bytes, parse_tls_client_hello, parse_tls_handshake_client_hello,
};

/// Maximum TCP payload size accepted for a single raw-injected packet.
pub const MAX_RAW_TCP_PAYLOAD: usize = 60_000;

/// IPv6 extension header inserted before the TCP header for DPI fooling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ipv6ExtHeader {
    #[default]
    None,
    /// Hop-by-Hop Options (next header = 0) with PadN(6).
    HopByHop,
    /// Destination Options (next header = 60) with PadN(6).
    DestOpt,
}

/// Parameters for synthesizing a complete IPv4/IPv6 + TCP packet.
#[derive(Debug, Clone)]
pub struct TcpSegmentParams<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub window: u16,
    pub ttl: u8,
    pub ip_id: u16,
    /// Base TCP flags; defaults to `0x18` (`PSH | ACK`) when `0`.
    pub tcp_flags: u8,
    pub flags_set: u8,
    pub flags_unset: u8,
    /// Clear the TCP ACK flag (`datanoack` fooling).
    pub data_no_ack: bool,
    /// Set the TCP URG flag with urgent pointer = payload length (or 1 if empty).
    pub urgent: bool,
    /// Corrupt TCP checksum (`badsum` fooling).
    pub corrupt_checksum: bool,
    /// Optional TCP Timestamp option `(ts_val, ts_ecr)`.
    pub timestamp: Option<(u32, u32)>,
    /// Place TCP Timestamp option ahead of NOP padding (`tcp_ts_up`).
    pub ts_first: bool,
    /// Optional 16-byte TCP MD5 Signature option (RFC 2385, option kind 19).
    pub md5_sig: Option<[u8; 16]>,
    pub ipv6_ext: Ipv6ExtHeader,
    pub payload: &'a [u8],
}

/// Computes an RFC 1071 16-bit one's-complement checksum in host byte order.
pub fn inet_checksum(data: &[u8], initial_sum: u32) -> u16 {
    let sum = u64::from(initial_sum) + sum_words(data);
    finalize_checksum(sum)
}

/// Corrupts a valid RFC 1071 TCP checksum without hitting the `0x0000`/`0xffff` zero-equivalence trap.
pub const fn corrupt_checksum(valid: u16) -> u16 {
    // XOR with 0x55aa flips 8 bits and can never produce either `valid` or `!valid`.
    valid ^ 0x55aa
}

/// Synthesizes a complete IPv4 or IPv6 + optional extension header + TCP packet.
pub fn build_tcp_packet(p: &TcpSegmentParams<'_>) -> Result<Vec<u8>> {
    if p.payload.len() > MAX_RAW_TCP_PAYLOAD {
        return Err(DesyncError::InvalidProfile(format!(
            "raw TCP payload {} exceeds {MAX_RAW_TCP_PAYLOAD} bytes",
            p.payload.len()
        )));
    }
    let src = crate::sock::normalize_socket_addr(p.src);
    let dst = crate::sock::normalize_socket_addr(p.dst);
    if src.is_ipv6() != dst.is_ipv6() {
        return Err(DesyncError::InvalidProfile(
            "source and destination IP families must match".into(),
        ));
    }

    let mut opts = Vec::with_capacity(32);
    if let Some((ts_val, ts_ecr)) = p.timestamp {
        if p.ts_first {
            opts.extend_from_slice(&[8, 10]);
            opts.extend_from_slice(&ts_val.to_be_bytes());
            opts.extend_from_slice(&ts_ecr.to_be_bytes());
            opts.extend_from_slice(&[1, 1]);
        } else {
            opts.extend_from_slice(&[1, 1, 8, 10]);
            opts.extend_from_slice(&ts_val.to_be_bytes());
            opts.extend_from_slice(&ts_ecr.to_be_bytes());
        }
    }
    if let Some(sig) = p.md5_sig {
        opts.extend_from_slice(&[19, 18]);
        opts.extend_from_slice(&sig);
        opts.extend_from_slice(&[1, 1]);
    }
    while (opts.len() % 4) != 0 {
        opts.push(1);
    }
    if opts.len() > 40 {
        return Err(DesyncError::InvalidProfile(
            "TCP options exceed 40-byte maximum".into(),
        ));
    }

    let tcp_hdr_len = 20 + opts.len();
    let tcp_len = tcp_hdr_len + p.payload.len();
    if tcp_len > u16::MAX as usize {
        return Err(DesyncError::InvalidProfile(
            "TCP segment exceeds 65535 bytes".into(),
        ));
    }

    let mut flags = if p.tcp_flags == 0 { 0x18 } else { p.tcp_flags };
    flags |= p.flags_set;
    flags &= !p.flags_unset;
    if p.data_no_ack {
        flags &= !0x10;
    }
    let urg_ptr: u16 = if p.urgent {
        flags |= 0x20;
        if p.payload.is_empty() {
            1
        } else {
            p.payload.len().min(u16::MAX as usize) as u16
        }
    } else {
        0
    };
    let window = if p.window == 0 { 65_535 } else { p.window };
    let ttl = if p.ttl == 0 { 64 } else { p.ttl };

    let mut tcp = Vec::with_capacity(tcp_len);
    tcp.extend_from_slice(&p.src.port().to_be_bytes());
    tcp.extend_from_slice(&p.dst.port().to_be_bytes());
    tcp.extend_from_slice(&p.seq.to_be_bytes());
    tcp.extend_from_slice(&p.ack.to_be_bytes());
    tcp.push(((tcp_hdr_len / 4) as u8) << 4);
    tcp.push(flags);
    tcp.extend_from_slice(&window.to_be_bytes());
    tcp.extend_from_slice(&[0, 0]); // checksum placeholder
    tcp.extend_from_slice(&urg_ptr.to_be_bytes());
    tcp.extend_from_slice(&opts);
    tcp.extend_from_slice(p.payload);

    match (src.ip(), dst.ip()) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            let total_len = 20 + tcp_len;
            if total_len > u16::MAX as usize {
                return Err(DesyncError::InvalidProfile(
                    "IPv4 packet exceeds 65535 bytes".into(),
                ));
            }
            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&src4.octets());
            pseudo[4..8].copy_from_slice(&dst4.octets());
            pseudo[9] = 6; // IPPROTO_TCP
            pseudo[10..12].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            let mut sum = sum_words(&pseudo);
            sum += sum_words(&tcp);
            let mut csum = finalize_checksum(sum);
            if p.corrupt_checksum {
                csum = corrupt_checksum(csum);
            }
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());

            let mut pkt = Vec::with_capacity(total_len);
            pkt.push(0x45);
            pkt.push(0);
            pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
            pkt.extend_from_slice(&p.ip_id.to_be_bytes());
            pkt.extend_from_slice(&[0x40, 0x00]); // DF
            pkt.push(ttl);
            pkt.push(6); // IPPROTO_TCP
            pkt.extend_from_slice(&[0, 0]); // IPv4 checksum placeholder
            pkt.extend_from_slice(&src4.octets());
            pkt.extend_from_slice(&dst4.octets());
            let ip_csum = inet_checksum(&pkt[..20], 0);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            pkt.extend_from_slice(&tcp);
            Ok(pkt)
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            let ext_len = if p.ipv6_ext == Ipv6ExtHeader::None {
                0usize
            } else {
                8usize
            };
            let payload_len = ext_len + tcp_len;
            if payload_len > u16::MAX as usize {
                return Err(DesyncError::InvalidProfile(
                    "IPv6 payload exceeds 65535 bytes".into(),
                ));
            }
            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&src6.octets());
            pseudo[16..32].copy_from_slice(&dst6.octets());
            pseudo[32..36].copy_from_slice(&(tcp_len as u32).to_be_bytes());
            pseudo[39] = 6; // IPPROTO_TCP
            let mut sum = sum_words(&pseudo);
            sum += sum_words(&tcp);
            let mut csum = finalize_checksum(sum);
            if p.corrupt_checksum {
                csum = corrupt_checksum(csum);
            }
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());

            let next_hdr = match p.ipv6_ext {
                Ipv6ExtHeader::None => 6u8,
                Ipv6ExtHeader::HopByHop => 0u8,
                Ipv6ExtHeader::DestOpt => 60u8,
            };

            let mut pkt = Vec::with_capacity(40 + payload_len);
            pkt.extend_from_slice(&[0x60, 0, 0, 0]);
            pkt.extend_from_slice(&(payload_len as u16).to_be_bytes());
            pkt.push(next_hdr);
            pkt.push(ttl);
            pkt.extend_from_slice(&src6.octets());
            pkt.extend_from_slice(&dst6.octets());
            if ext_len > 0 {
                // Next header = TCP (6), Hdr Ext Len = 0 (8 bytes), PadN (type=1, len=4, 4 zero bytes).
                pkt.extend_from_slice(&[6, 0, 1, 4, 0, 0, 0, 0]);
            }
            pkt.extend_from_slice(&tcp);
            Ok(pkt)
        }
        _ => unreachable!("IP family mismatch already rejected"),
    }
}

fn sum_words(data: &[u8]) -> u64 {
    let mut sum = 0u64;
    let (chunks, remainder) = data.as_chunks::<2>();
    for &[hi, lo] in chunks {
        sum += u64::from(u16::from_be_bytes([hi, lo]));
    }
    if let Some(&last) = remainder.first() {
        sum += u64::from(last) << 8;
    }
    sum
}

fn finalize_checksum(mut sum: u64) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Fragments a complete IPv4 or IPv6 packet into 8-byte aligned IP fragments.
///
/// If `frag_size == 0` or the packet already fits into one fragment, returns `vec![frame.to_vec()]`.
pub fn fragment_ip_packet(frame: &[u8], frag_size: usize, frag_id: u32) -> Result<Vec<Vec<u8>>> {
    if frame.is_empty() {
        return Err(DesyncError::Parse(
            "empty IP packet for fragmentation".into(),
        ));
    }
    if frag_size == 0 {
        return Ok(vec![frame.to_vec()]);
    }
    let aligned = (frag_size & !7usize).max(8);
    let version = frame[0] >> 4;
    match version {
        4 => {
            if frame.len() < 20 || frame.len() > u16::MAX as usize {
                return Err(DesyncError::Parse("invalid IPv4 packet length".into()));
            }
            let ihl = ((frame[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ihl > frame.len() {
                return Err(DesyncError::Parse("invalid IPv4 IHL".into()));
            }
            let max_aligned = (u16::MAX as usize - ihl) & !7usize;
            let aligned = aligned.clamp(8, max_aligned);
            let payload = &frame[ihl..];
            if payload.len() <= aligned {
                return Ok(vec![frame.to_vec()]);
            }
            let mut frags = Vec::new();
            let mut off = 0usize;
            let id_be = if frame[4] == 0 && frame[5] == 0 {
                let id16 = frag_id as u16;
                (if id16 == 0 { 1u16 } else { id16 }).to_be_bytes()
            } else {
                [frame[4], frame[5]]
            };
            while off < payload.len() {
                let rem = payload.len() - off;
                let chunk_len = if rem > aligned { aligned } else { rem };
                let more = off + chunk_len < payload.len();
                let total_len = ihl + chunk_len;
                let mut f = Vec::with_capacity(total_len);
                f.extend_from_slice(&frame[..ihl]);
                f[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                f[4..6].copy_from_slice(&id_be);
                let frag_off_units = (off / 8) as u16;
                let flags_off = frag_off_units | if more { 0x2000 } else { 0 };
                f[6..8].copy_from_slice(&flags_off.to_be_bytes());
                f[10..12].copy_from_slice(&[0, 0]);
                let csum = inet_checksum(&f[..ihl], 0);
                f[10..12].copy_from_slice(&csum.to_be_bytes());
                f.extend_from_slice(&payload[off..off + chunk_len]);
                frags.push(f);
                off += chunk_len;
            }
            Ok(frags)
        }
        6 => {
            if frame.len() < 40 {
                return Err(DesyncError::Parse("truncated IPv6 header".into()));
            }
            // Note: Any IPv6 extension header present at `frame[6]` (including Hop-by-Hop) is
            // intentionally placed into the fragmentable part after the Fragment Header (44) for
            // DPI desync/fooling packets.
            let orig_next = frame[6];
            let payload = &frame[40..];
            if payload.len() > 65_528 {
                return Err(DesyncError::Parse(
                    "IPv6 payload exceeds 65528-byte fragmentable maximum".into(),
                ));
            }
            let aligned = aligned.clamp(8, 65_520);
            if payload.len() <= aligned {
                return Ok(vec![frame.to_vec()]);
            }
            let mut frags = Vec::new();
            let mut off = 0usize;
            while off < payload.len() {
                let rem = payload.len() - off;
                let chunk_len = if rem > aligned { aligned } else { rem };
                let more = off + chunk_len < payload.len();
                let ipv6_payload_len = 8 + chunk_len;
                let mut f = Vec::with_capacity(40 + ipv6_payload_len);
                f.extend_from_slice(&frame[..40]);
                f[4..6].copy_from_slice(&(ipv6_payload_len as u16).to_be_bytes());
                f[6] = 44; // IPv6 Fragment Header
                f.push(orig_next);
                f.push(0);
                let off_m = ((off as u16) & 0xfff8) | if more { 1 } else { 0 };
                f.extend_from_slice(&off_m.to_be_bytes());
                f.extend_from_slice(&frag_id.to_be_bytes());
                f.extend_from_slice(&payload[off..off + chunk_len]);
                frags.push(f);
                off += chunk_len;
            }
            Ok(frags)
        }
        _ => Err(DesyncError::Parse(format!(
            "unsupported IP version {version} for fragmentation"
        ))),
    }
}

/* -------------------------------------------------------------------------- */
/*  Fake TLS ClientHello builder & SNI replacer                               */
/* -------------------------------------------------------------------------- */

fn fill_random(dst: &mut [u8]) {
    if getrandom::getrandom(dst).is_ok() {
        return;
    }
    // Deterministic fallback only if OS CSPRNG is somehow unavailable.
    let mut st: u64 = 0x243f_6a88_85a3_08d3;
    for b in dst.iter_mut() {
        st ^= st >> 12;
        st ^= st << 25;
        st ^= st >> 27;
        *b = (st.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
    }
}

/// Builds a syntactically valid TLS 1.3 ClientHello handshake message (without the 5-byte TLS
/// record header), suitable for QUIC CRYPTO frames or wrapping in a TLS record.
pub fn build_fake_tls_handshake(sni: &str, pad_size: usize) -> Result<Vec<u8>> {
    let sni_clean = sni.trim();
    if !is_valid_hostname_bytes(sni_clean.as_bytes()) {
        return Err(DesyncError::InvalidProfile(format!(
            "invalid fake SNI '{sni}'"
        )));
    }
    let sni_bytes = sni_clean.as_bytes();
    let clamped_pad = pad_size.min(4096);

    let mut exts = Vec::with_capacity(256 + clamped_pad);

    // 1. server_name (0x0000)
    let list_len = 3 + sni_bytes.len();
    let ext_len = 2 + list_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&(list_len as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    // 2. supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    // 3. supported_groups (0x000a): X25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    // 4. signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    ]);

    // 5. key_share (0x0033): 32-byte random X25519 public key
    let mut x25519_pub = [0u8; 32];
    fill_random(&mut x25519_pub);
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&x25519_pub);

    // 6. ALPN (0x0010): h2, http/1.1
    exts.extend_from_slice(&[
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/',
        b'1', b'.', b'1',
    ]);

    // 7. Optional padding extension (0x0015)
    if clamped_pad > 0 {
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&(clamped_pad as u16).to_be_bytes());
        exts.resize(exts.len() + clamped_pad, 0u8);
    }

    let mut random = [0u8; 32];
    let mut session_id = [0u8; 32];
    fill_random(&mut random);
    fill_random(&mut session_id);

    let ciphers: [u8; 8] = [0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2f];
    let mut body = Vec::with_capacity(80 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(&random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(&session_id);
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(&ciphers);
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let blen = body.len();
    hs.push(((blen >> 16) & 0xff) as u8);
    hs.push(((blen >> 8) & 0xff) as u8);
    hs.push((blen & 0xff) as u8);
    hs.extend_from_slice(&body);
    Ok(hs)
}

/// Builds a complete TLS 1.3 ClientHello record (`0x16 0x03 0x01 ...`) with `sni`.
pub fn build_fake_tls_client_hello(sni: &str, pad_size: usize) -> Result<Vec<u8>> {
    let hs = build_fake_tls_handshake(sni, pad_size)?;
    if hs.len() > 16_384 {
        return Err(DesyncError::InvalidProfile(
            "fake TLS ClientHello exceeds 16384-byte record limit".into(),
        ));
    }
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    Ok(rec)
}

/// Clones a raw TLS ClientHello handshake (no 5-byte record header) with its SNI replaced by
/// `decoy_sni`, updating all nested TLS length fields safely.
pub fn replace_tls_handshake_sni(hs: &[u8], decoy_sni: &str) -> Result<Vec<u8>> {
    let decoy = decoy_sni.trim();
    if !is_valid_hostname_bytes(decoy.as_bytes()) {
        return Err(DesyncError::InvalidProfile(format!(
            "invalid decoy SNI '{decoy_sni}'"
        )));
    }
    let info = parse_tls_handshake_client_hello(hs)?;
    if !info.is_complete {
        return Err(DesyncError::Parse(
            "cannot replace SNI in incomplete TLS ClientHello".into(),
        ));
    }
    let sni = info
        .sni
        .ok_or_else(|| DesyncError::Parse("TLS ClientHello has no SNI extension".into()))?;
    let extlen_off = info
        .extensions_len_offset
        .ok_or_else(|| DesyncError::Parse("TLS ClientHello has no extensions length".into()))?;

    let (hs_start, hs_end) = info.handshake_range;
    let (h_start, h_end) = sni.host_range;
    let ext_off = sni.extension_offset;
    let old_len = h_end - h_start;
    let new_len = decoy.len();

    if h_start < 2 || extlen_off + 2 > hs_end || ext_off + 6 > hs_end || h_end > hs_end {
        return Err(DesyncError::Parse("corrupt SNI span".into()));
    }

    let extlen_val = u16::from_be_bytes([hs[extlen_off], hs[extlen_off + 1]]) as usize;
    let sni_ext_val = u16::from_be_bytes([hs[ext_off + 2], hs[ext_off + 3]]) as usize;
    let sni_list_val = u16::from_be_bytes([hs[ext_off + 4], hs[ext_off + 5]]) as usize;

    let new_extlen = extlen_val
        .checked_sub(old_len)
        .and_then(|v| v.checked_add(new_len))
        .filter(|&v| v <= u16::MAX as usize)
        .ok_or_else(|| DesyncError::Parse("extensions length overflow".into()))?;
    let new_sni_ext = sni_ext_val
        .checked_sub(old_len)
        .and_then(|v| v.checked_add(new_len))
        .filter(|&v| v <= u16::MAX as usize)
        .ok_or_else(|| DesyncError::Parse("SNI extension length overflow".into()))?;
    let new_sni_list = sni_list_val
        .checked_sub(old_len)
        .and_then(|v| v.checked_add(new_len))
        .filter(|&v| v <= u16::MAX as usize)
        .ok_or_else(|| DesyncError::Parse("SNI list length overflow".into()))?;

    let mut out = Vec::with_capacity(hs_end - hs_start - old_len + new_len);
    out.extend_from_slice(&hs[hs_start..h_start]);
    out.extend_from_slice(decoy.as_bytes());
    out.extend_from_slice(&hs[h_end..hs_end]);

    let new_hs_body = out.len() - 4;
    if new_hs_body > 0x00ff_ffff {
        return Err(DesyncError::Parse(
            "TLS ClientHello handshake exceeds 24-bit maximum".into(),
        ));
    }
    out[1] = ((new_hs_body >> 16) & 0xff) as u8;
    out[2] = ((new_hs_body >> 8) & 0xff) as u8;
    out[3] = (new_hs_body & 0xff) as u8;

    out[extlen_off..extlen_off + 2].copy_from_slice(&(new_extlen as u16).to_be_bytes());
    out[ext_off + 2..ext_off + 4].copy_from_slice(&(new_sni_ext as u16).to_be_bytes());
    out[ext_off + 4..ext_off + 6].copy_from_slice(&(new_sni_list as u16).to_be_bytes());
    out[h_start - 2..h_start].copy_from_slice(&(new_len as u16).to_be_bytes());
    Ok(out)
}

/// Clones a complete TLS ClientHello record (`0x16 ...`) with its SNI replaced by `decoy_sni`.
pub fn replace_tls_record_sni(record: &[u8], decoy_sni: &str) -> Result<Vec<u8>> {
    let info = parse_tls_client_hello(record)?;
    if !info.is_complete {
        return Err(DesyncError::Parse("incomplete TLS record".into()));
    }
    let hs = &record[5..info.record_range.1];
    let replaced_hs = replace_tls_handshake_sni(hs, decoy_sni)?;
    if replaced_hs.len() > 16_384 {
        return Err(DesyncError::InvalidProfile(
            "replaced TLS ClientHello exceeds 16384-byte record limit".into(),
        ));
    }
    let mut out = Vec::with_capacity(5 + replaced_hs.len());
    out.extend_from_slice(&record[..3]);
    out.extend_from_slice(&(replaced_hs.len() as u16).to_be_bytes());
    out.extend_from_slice(&replaced_hs);
    Ok(out)
}

/* -------------------------------------------------------------------------- */
/*  STUN (RFC 5389) detection & PADDING + FINGERPRINT CRC32                   */
/* -------------------------------------------------------------------------- */

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Returns `true` if `buf` is a well-formed RFC 5389 STUN message.
pub fn is_stun_packet(buf: &[u8]) -> bool {
    if buf.len() < 20 {
        return false;
    }
    if (buf[0] & 0xc0) != 0 {
        return false;
    }
    if buf[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return false;
    }
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    (msg_len & 3) == 0 && 20 + msg_len == buf.len()
}

/// Appends an RFC 5389 `PADDING` (`0x0026`) attribute of `extra_bytes` (must be a multiple of 4
/// and >= 4) before any trailing `FINGERPRINT` (`0x8028`), recomputing the STUN length and
/// `FINGERPRINT` CRC32 (`crc32 ^ 0x5354554e`).
pub fn pad_stun_packet(buf: &[u8], extra_bytes: usize) -> Result<Vec<u8>> {
    if extra_bytes < 4 || !extra_bytes.is_multiple_of(4) {
        return Err(DesyncError::InvalidProfile(
            "STUN padding must be >= 4 bytes and a multiple of 4".into(),
        ));
    }
    if !is_stun_packet(buf) {
        return Err(DesyncError::Parse(
            "not a valid RFC 5389 STUN packet".into(),
        ));
    }
    if buf
        .len()
        .checked_add(extra_bytes)
        .is_none_or(|n| n > 65_507)
    {
        return Err(DesyncError::InvalidProfile(
            "padded STUN packet exceeds UDP maximum".into(),
        ));
    }

    let mut fingerprint_pos: Option<usize> = None;
    let mut p = 20usize;
    while p < buf.len() {
        if p + 4 > buf.len() {
            return Err(DesyncError::Parse("truncated STUN attribute header".into()));
        }
        let attr_type = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let attr_len = u16::from_be_bytes([buf[p + 2], buf[p + 3]]) as usize;
        let padded = (attr_len + 3) & !3usize;
        let next = p
            .checked_add(4)
            .and_then(|v| v.checked_add(padded))
            .ok_or_else(|| DesyncError::Parse("STUN attribute overflow".into()))?;
        if next > buf.len() {
            return Err(DesyncError::Parse("malformed STUN attribute".into()));
        }
        if attr_type == 0x8028 {
            if attr_len != 4 || next != buf.len() {
                return Err(DesyncError::Parse(
                    "STUN FINGERPRINT must be 4 bytes and last".into(),
                ));
            }
            fingerprint_pos = Some(p);
        }
        p = next;
    }

    let insert_at = fingerprint_pos.unwrap_or(buf.len());
    let val_len = extra_bytes - 4;
    let mut out = Vec::with_capacity(buf.len() + extra_bytes);
    out.extend_from_slice(&buf[..insert_at]);
    // RFC 5780 PADDING attribute (0x0026)
    out.extend_from_slice(&0x0026u16.to_be_bytes());
    out.extend_from_slice(&(val_len as u16).to_be_bytes());
    out.resize(out.len() + val_len, 0u8);
    if fingerprint_pos.is_some() {
        out.extend_from_slice(&buf[insert_at..]);
    }

    let new_msg_len = (out.len() - 20) as u16;
    out[2..4].copy_from_slice(&new_msg_len.to_be_bytes());

    if let Some(fp_old) = fingerprint_pos {
        let fp_new = fp_old + extra_bytes;
        let fp_val = crc32_ieee(&out[..fp_new]) ^ 0x5354_554e;
        out[fp_new + 4..fp_new + 8].copy_from_slice(&fp_val.to_be_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_fake_tls_handshake_clamps_extreme_pad_size_without_overflow() {
        let hs = build_fake_tls_handshake("example.com", usize::MAX).unwrap();
        let hs_max = build_fake_tls_handshake("example.com", 4096).unwrap();
        assert_eq!(hs.len(), hs_max.len());
        assert!(hs.len() < 4500);
    }
}
