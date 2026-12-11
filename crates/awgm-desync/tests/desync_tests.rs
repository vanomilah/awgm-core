use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use portable_atomic::{AtomicU64, Ordering};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use awgm_desync::{
    AdaptiveCacheConfig, AdaptiveStrategyCache, FailureKind, FakePlacement, HostAnchors,
    Ipv6ExtHeader, MarkerAnchor, MonotonicClock, ProfileCatalog, QuicCryptoReassembler,
    QuicDesyncConfig, QuicFakeKind, QuicFrameOrder, QuicVersion, RawPacketSink, RotationOutcome,
    SegmentOrder, SplitMarker, TargetHint, TcpDesyncConfig, TcpDesyncMode, TcpFooling,
    TcpPlanAction, TcpRawContext, TcpSegmentParams, TtlGuard, build_fake_quic_initial,
    build_fake_tls_client_hello, build_fake_tls_handshake, build_lookup_keys, build_tcp_packet,
    compute_mid_sld_offset, corrupt_checksum, decrypt_quic_initial, execute_quic_plan_on_socket,
    execute_tcp_raw_plan, execute_tcp_stream_plan, fragment_ip_packet, fragment_tls_record,
    get_ip_ttl, golden_quic_profile, inet_checksum, infer_auto_ttl, is_replayable_client_hello,
    is_replayable_http_request, is_stun_packet, materialize_tcp_raw_ops, pad_stun_packet,
    parse_http_request, parse_quic_initial_header, parse_quic_initial_sni, parse_split_markers,
    parse_tcp_strategy_spec, parse_tls_client_hello, parse_tls_handshake_client_hello,
    plan_quic_desync, plan_tcp_desync, preset_by_name, read_varint, replace_tls_handshake_sni,
    replace_tls_record_sni, resolve_split_positions, scan_tls_records, seal_quic_initial,
    set_ip_ttl, write_varint,
};

#[derive(Default)]
struct FakeClock {
    now_ms: AtomicU64,
}

impl FakeClock {
    fn new(start_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(start_ms),
        }
    }

    fn advance(&self, delta: Duration) {
        self.now_ms
            .fetch_add(delta.as_millis() as u64, Ordering::SeqCst);
    }
}

impl MonotonicClock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

struct RecordingSink {
    packets: Vec<(Vec<u8>, SocketAddr)>,
}

impl RecordingSink {
    fn new() -> Self {
        Self {
            packets: Vec::new(),
        }
    }
}

impl RawPacketSink for RecordingSink {
    fn send_raw(&mut self, packet: &[u8], dst: SocketAddr) -> awgm_desync::Result<usize> {
        self.packets.push((packet.to_vec(), dst));
        Ok(packet.len())
    }
}

fn make_quic_initial_for_sni(version: QuicVersion, sni: &str, pn: u64) -> Vec<u8> {
    let hs = build_fake_tls_handshake(sni, 0).expect("fake handshake");
    let mut plain = Vec::new();
    plain.push(0x06); // CRYPTO
    write_varint(&mut plain, 0).unwrap();
    write_varint(&mut plain, hs.len() as u64).unwrap();
    plain.extend_from_slice(&hs);
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let scid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    seal_quic_initial(version, &dcid, &scid, &[], pn, &plain, 1200).expect("seal quic")
}

fn make_tls_with_extra_ext(sni: &str, ext_type: u16, ext_body: &[u8]) -> Vec<u8> {
    let mut hs = build_fake_tls_handshake(sni, 0).unwrap();
    let info = parse_tls_handshake_client_hello(&hs).unwrap();
    let extlen_off = info.extensions_len_offset.unwrap();
    let old_extlen = u16::from_be_bytes([hs[extlen_off], hs[extlen_off + 1]]) as usize;
    let added = 4 + ext_body.len();
    hs.extend_from_slice(&ext_type.to_be_bytes());
    hs.extend_from_slice(&(ext_body.len() as u16).to_be_bytes());
    hs.extend_from_slice(ext_body);
    let new_extlen = (old_extlen + added) as u16;
    hs[extlen_off..extlen_off + 2].copy_from_slice(&new_extlen.to_be_bytes());
    let new_body_len = hs.len() - 4;
    hs[1] = ((new_body_len >> 16) & 0xff) as u8;
    hs[2] = ((new_body_len >> 8) & 0xff) as u8;
    hs[3] = (new_body_len & 0xff) as u8;

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/* ========================================================================== */
/*  1. Parser unit & adversarial zero-panic tests                             */
/* ========================================================================== */

#[test]
fn tls_client_hello_parses_sni_extensions_and_offsets() {
    let ch = build_fake_tls_client_hello("WWW.YouTube.COM", 32).unwrap();
    let info = parse_tls_client_hello(&ch).unwrap();
    assert!(info.is_complete);
    assert_eq!(info.record_version, 0x0301);
    assert_eq!(info.client_version, 0x0303);
    assert_eq!(info.record_range, (0, ch.len()));
    assert_eq!(info.handshake_range, (5, ch.len()));
    assert!(info.extensions_len_offset.is_some());
    assert!(info.extensions.len() >= 6);
    assert!(!info.has_early_data);
    assert!(!info.has_ech);

    let sni = info.sni.as_ref().expect("SNI present");
    assert_eq!(sni.host, "www.youtube.com");
    assert_eq!(&ch[sni.host_range.0..sni.host_range.1], b"WWW.YouTube.COM");
    // `www.youtube.com`: SLD is `youtube` (rel 4..11, mid = 4 + 3 = 7 => 't')
    assert_eq!(ch[sni.mid_sld_offset], b'T');
    assert_eq!(
        sni.mid_host_offset,
        sni.host_range.0 + "www.youtube.com".len() / 2
    );
    assert_eq!(&ch[sni.extension_offset..sni.extension_offset + 2], &[0, 0]);
}

#[test]
fn tls_detects_early_data_ech_and_replayability() {
    let normal = build_fake_tls_client_hello("nnmclub.to", 0).unwrap();
    assert!(is_replayable_client_hello(&normal, 4096));
    assert!(!is_replayable_client_hello(&normal, normal.len() - 1));

    // Trailing application data byte breaks replayability
    let mut with_tail = normal.clone();
    with_tail.push(0x17);
    assert!(!is_replayable_client_hello(&with_tail, 4096));

    // TLS 1.3 early_data (0x002a) must NOT be replayable
    let with_early = make_tls_with_extra_ext("nnmclub.to", 0x002a, &[]);
    let parsed_early = parse_tls_client_hello(&with_early).unwrap();
    assert!(parsed_early.has_early_data);
    assert!(!is_replayable_client_hello(&with_early, 4096));

    // TLS 1.3 ECH (0xfe0d) is detected while staying replayable
    let with_ech = make_tls_with_extra_ext("cloudflare-ech.com", 0xfe0d, &[0, 1, 2, 3]);
    let parsed_ech = parse_tls_client_hello(&with_ech).unwrap();
    assert!(parsed_ech.has_ech);
    assert!(is_replayable_client_hello(&with_ech, 4096));

    // Multi-record fragmented ClientHello remains replayable
    let info = parse_tls_client_hello(&normal).unwrap();
    let sni_mid = info.sni.unwrap().mid_sld_offset;
    let fragged = fragment_tls_record(&normal, &[sni_mid]).unwrap();
    assert_eq!(scan_tls_records(&fragged).len(), 2);
    assert!(is_replayable_client_hello(&fragged, 4096));
}

#[test]
fn midsld_handles_two_part_tlds_subdomains_localhost_and_ip() {
    assert_eq!(compute_mid_sld_offset("www.example.co.uk", 10), 10 + 4 + 3);
    assert_eq!(compute_mid_sld_offset("a.b.c.googlevideo.com", 0), 6 + 5);
    assert_eq!(compute_mid_sld_offset("localhost", 5), 5 + 4);
    assert_eq!(compute_mid_sld_offset("1.2.3.4", 0), 3);
    assert_eq!(compute_mid_sld_offset("nnmclub.to.", 0), 3);
}

#[test]
fn http_parser_extracts_host_ports_ipv6_and_replayability() {
    let req = b"GET /forum/index.php HTTP/1.1\r\nhOsT:  NnmClub.TO:80 \r\nUser-Agent: test\r\n\r\n";
    let info = parse_http_request(req).unwrap();
    assert_eq!(info.method, "GET");
    assert_eq!(info.host, "nnmclub.to");
    assert_eq!(
        &req[info.host_name_range.0..info.host_name_range.1],
        b"NnmClub.TO"
    );
    assert_eq!(
        &req[info.raw_host_value_range.0..info.raw_host_value_range.1],
        b"NnmClub.TO:80"
    );
    assert!(info.is_idempotent_bodyless);
    assert!(is_replayable_http_request(req, 4096));

    // IPv6 bracketed host
    let req6 = b"HEAD / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n";
    let info6 = parse_http_request(req6).unwrap();
    assert_eq!(info6.host, "2001:db8::1");
    assert!(info6.is_idempotent_bodyless);

    // Non-idempotent / body / upgrade / pipelined / duplicate Host rejected from replay
    assert!(!is_replayable_http_request(
        b"POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\ntest",
        4096
    ));
    assert!(!is_replayable_http_request(
        b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n",
        4096
    ));
    assert!(!is_replayable_http_request(
        b"GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n",
        4096
    ));
    assert!(!is_replayable_http_request(
        b"GET /a HTTP/1.1\r\nHost: a.com\r\n\r\nGET /b HTTP/1.1\r\nHost: a.com\r\n\r\n",
        4096
    ));
}

#[test]
fn quic_initial_roundtrip_v1_v2_draft29_and_multipacket_reassembly() {
    for ver in [QuicVersion::V1, QuicVersion::V2, QuicVersion::Draft29] {
        let pkt = make_quic_initial_for_sni(ver, "www.youtube.com", 42);
        assert!(pkt.len() >= 1200);
        let hdr = parse_quic_initial_header(&pkt).unwrap();
        assert_eq!(hdr.version, ver);
        let dec = decrypt_quic_initial(&pkt).unwrap();
        assert_eq!(dec.packet_number, 42);
        let ch = parse_quic_initial_sni(&pkt).unwrap();
        assert_eq!(ch.sni.unwrap().host, "www.youtube.com");
    }

    // Multi-packet out-of-order QUIC Initial CRYPTO reassembly + PING & ACK frames
    let hs = build_fake_tls_handshake("rr1---sn-4g5e6nsz.googlevideo.com", 0).unwrap();
    let split = hs.len() / 2;
    let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04];
    let scid = [0x99, 0x88, 0x77, 0x66];

    let mut plain1 = vec![0x01]; // PING
    plain1.push(0x06);
    write_varint(&mut plain1, 0).unwrap();
    write_varint(&mut plain1, split as u64).unwrap();
    plain1.extend_from_slice(&hs[..split]);

    let mut plain2 = vec![0x02, 0x00, 0x00, 0x00, 0x00]; // ACK(largest=0,delay=0,cnt=0,first=0)
    plain2.push(0x06);
    write_varint(&mut plain2, split as u64).unwrap();
    write_varint(&mut plain2, (hs.len() - split) as u64).unwrap();
    plain2.extend_from_slice(&hs[split..]);

    let pkt1 = seal_quic_initial(QuicVersion::V1, &dcid, &scid, &[], 0, &plain1, 1200).unwrap();
    let pkt2 = seal_quic_initial(QuicVersion::V1, &dcid, &scid, &[], 1, &plain2, 1200).unwrap();

    // Feed out of order: pkt2 first, then pkt1
    let mut reasm = QuicCryptoReassembler::new();
    let dec2 = decrypt_quic_initial(&pkt2).unwrap();
    assert!(!reasm.add_decrypted_initial(&dec2).unwrap());
    let dec1 = decrypt_quic_initial(&pkt1).unwrap();
    assert!(reasm.add_decrypted_initial(&dec1).unwrap());
    let ch = reasm.parse_client_hello().unwrap();
    assert_eq!(ch.sni.unwrap().host, "rr1---sn-4g5e6nsz.googlevideo.com");
}

#[test]
fn parsers_are_zero_panic_on_malformed_and_truncated_inputs() {
    let valid_tls = build_fake_tls_client_hello("example.org", 0).unwrap();
    let valid_http = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
    let valid_quic = make_quic_initial_for_sni(QuicVersion::V1, "example.org", 1);

    // Every possible truncation prefix of valid packets
    for n in 0..=valid_tls.len() {
        let _ = parse_tls_client_hello(&valid_tls[..n]);
        let _ = scan_tls_records(&valid_tls[..n]);
        let _ = is_replayable_client_hello(&valid_tls[..n], 8192);
        let _ = fragment_tls_record(&valid_tls[..n], &[6, 20]);
    }
    for n in 0..=valid_http.len() {
        let _ = parse_http_request(&valid_http[..n]);
        let _ = is_replayable_http_request(&valid_http[..n], 8192);
    }
    for n in 0..=valid_quic.len().min(128) {
        let _ = parse_quic_initial_header(&valid_quic[..n]);
        let _ = decrypt_quic_initial(&valid_quic[..n]);
        let _ = parse_quic_initial_sni(&valid_quic[..n]);
    }

    // Adversarial garbage buffers
    let adversarial: &[&[u8]] = &[
        b"",
        b"\x16",
        b"\x16\x03\x01\xff\xff\x01\xff\xff\xff",
        &[0xff; 64],
        &[0x00; 64],
        b"\xc0\x00\x00\x00\x01\x14aaaaaaaaaaaaaaaaaaaa\x14bbbbbbbbbbbbbbbbbbbb\xff\xff\xff\xff\xff\xff\xff\xff",
        b"GET / HTTP/1.1\r\nHost: [\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: \x80\x81\x82\r\n\r\n",
    ];
    for sample in adversarial {
        let _ = parse_tls_client_hello(sample);
        let _ = parse_tls_handshake_client_hello(sample);
        let _ = parse_http_request(sample);
        let _ = parse_quic_initial_header(sample);
        let _ = decrypt_quic_initial(sample);
        let _ = read_varint(sample, 0);
        let _ = is_stun_packet(sample);
    }

    // Corrupted QUIC AEAD tag must fail cleanly
    let mut bad_quic = valid_quic.clone();
    let last = bad_quic.len() - 1;
    bad_quic[last] ^= 0x01;
    assert!(decrypt_quic_initial(&bad_quic).is_err());

    // Oversized QUIC CRYPTO offset rejected without panic
    let mut reasm = QuicCryptoReassembler::new();
    assert!(reasm.add_crypto_frame(usize::MAX - 2, b"abcd").is_err());
    assert!(reasm.add_crypto_frame(10_000, b"abcd").is_err());
}

#[test]
fn split_markers_parse_resolve_and_validate() {
    let markers = parse_split_markers("1, sni+1, midsld, endhost-1, sniext+2, extlen").unwrap();
    assert_eq!(markers.len(), 6);
    assert_eq!(markers[0], SplitMarker::offset(1));
    assert_eq!(markers[1], SplitMarker::semantic(MarkerAnchor::Sni, 1));
    assert_eq!(markers[3], SplitMarker::semantic(MarkerAnchor::EndHost, -1));

    let ch = build_fake_tls_client_hello("media.youtube.com", 0).unwrap();
    let anchors = HostAnchors::detect(&ch);
    let cuts = resolve_split_positions(&markers, &anchors, ch.len());
    assert!(cuts.windows(2).all(|w| w[0] < w[1]));
    assert!(cuts.iter().all(|&c| c > 0 && c < ch.len()));
    assert_eq!(cuts[0], 1);

    // Invalid marker specs rejected
    assert!(parse_split_markers("0").is_err());
    assert!(parse_split_markers("unknown_anchor").is_err());
    assert!(parse_split_markers("1,,2").is_err());
    assert!(parse_split_markers("sni+999999").is_err());
}

/* ========================================================================== */
/*  2. Wire packets, checksums, fragmentation, fake TLS & STUN                */
/* ========================================================================== */

#[test]
fn wire_tcp_ipv4_ipv6_checksum_badsum_options_and_fragmentation() {
    // Check corrupt_checksum invariant on critical edge values
    for v in [0x0000u16, 0x0001, 0x55aa, 0xaa55, 0xfffe, 0xffff] {
        let bad = corrupt_checksum(v);
        assert_ne!(bad, v);
        assert_ne!(bad, !v);
    }

    let src4: SocketAddr = "10.0.0.2:54321".parse().unwrap();
    let dst4: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let payload = b"0123456789abcdef0123456789abcdef0123456789abcdef";

    let sp = TcpSegmentParams {
        src: src4,
        dst: dst4,
        seq: 1000,
        ack: 2000,
        window: 65_535,
        ttl: 3,
        ip_id: 0x1234,
        tcp_flags: 0x18,
        flags_set: 0,
        flags_unset: 0,
        data_no_ack: false,
        urgent: false,
        corrupt_checksum: false,
        timestamp: Some((123_456, 654_321)),
        ts_first: true,
        md5_sig: Some([0xab; 16]),
        ipv6_ext: Ipv6ExtHeader::None,
        payload,
    };
    let pkt4 = build_tcp_packet(&sp).unwrap();
    assert_eq!(pkt4[0], 0x45);
    assert_eq!(pkt4[8], 3); // TTL
    assert_eq!(inet_checksum(&pkt4[..20], 0), 0); // Valid IPv4 header checksum
    let tcp4 = &pkt4[20..];
    let mut pseudo4 = Vec::with_capacity(12);
    pseudo4.extend_from_slice(&[10, 0, 0, 2]);
    pseudo4.extend_from_slice(&[93, 184, 216, 34]);
    pseudo4.extend_from_slice(&[0, 6]);
    pseudo4.extend_from_slice(&(tcp4.len() as u16).to_be_bytes());
    let mut v4_check_buf = pseudo4;
    v4_check_buf.extend_from_slice(tcp4);
    assert_eq!(
        inet_checksum(&v4_check_buf, 0),
        0,
        "valid IPv4 TCP checksum"
    );
    let tcp_hdr_len = ((pkt4[32] >> 4) as usize) * 4;
    assert_eq!(tcp_hdr_len, 20 + 12 + 20); // TS (12B) + MD5 (20B)
    assert_eq!(pkt4[40], 8); // ts_first: Timestamp option kind 8 immediately at TCP opt offset 0
    assert_eq!(pkt4[52], 19); // MD5 option kind 19

    // Badsum produces distinct and invalid TCP checksum
    let mut sp_bad = sp.clone();
    sp_bad.corrupt_checksum = true;
    let pkt4_bad = build_tcp_packet(&sp_bad).unwrap();
    assert_ne!(&pkt4[36..38], &pkt4_bad[36..38]);
    let mut bad_check_buf = Vec::with_capacity(12 + pkt4_bad.len() - 20);
    bad_check_buf.extend_from_slice(&[10, 0, 0, 2, 93, 184, 216, 34, 0, 6]);
    bad_check_buf.extend_from_slice(&((pkt4_bad.len() - 20) as u16).to_be_bytes());
    bad_check_buf.extend_from_slice(&pkt4_bad[20..]);
    assert_ne!(
        inet_checksum(&bad_check_buf, 0),
        0,
        "corrupted IPv4 TCP checksum"
    );

    // IPv4 fragmentation reassembly check
    let frags4 = fragment_ip_packet(&pkt4, 24, 99).unwrap();
    assert!(frags4.len() >= 3);
    let mut reasm4 = Vec::new();
    for (idx, f) in frags4.iter().enumerate() {
        assert_eq!(inet_checksum(&f[..20], 0), 0);
        let more = (u16::from_be_bytes([f[6], f[7]]) & 0x2000) != 0;
        assert_eq!(more, idx + 1 < frags4.len());
        reasm4.extend_from_slice(&f[20..]);
    }
    assert_eq!(reasm4, &pkt4[20..]);

    // IPv6 with Hop-by-Hop extension header + fragmentation
    let src6: SocketAddr = "[2001:db8::1]:54321".parse().unwrap();
    let dst6: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
    let mut sp6 = sp;
    sp6.src = src6;
    sp6.dst = dst6;
    sp6.ipv6_ext = Ipv6ExtHeader::HopByHop;
    sp6.md5_sig = None;
    let pkt6 = build_tcp_packet(&sp6).unwrap();
    assert_eq!(pkt6[0] >> 4, 6);
    assert_eq!(pkt6[6], 0); // Hop-by-Hop
    assert_eq!(pkt6[7], 3); // Hop Limit
    // Verify IPv6 TCP checksum over IPv6 pseudo-header + TCP segment (past 40B IPv6 + 8B HopByHop)
    let tcp6 = &pkt6[48..];
    let mut v6_check_buf = Vec::with_capacity(40 + tcp6.len());
    v6_check_buf.extend_from_slice(&pkt6[8..40]); // src6 + dst6
    v6_check_buf.extend_from_slice(&(tcp6.len() as u32).to_be_bytes());
    v6_check_buf.extend_from_slice(&[0, 0, 0, 6]);
    v6_check_buf.extend_from_slice(tcp6);
    assert_eq!(
        inet_checksum(&v6_check_buf, 0),
        0,
        "valid IPv6 TCP checksum"
    );
    let frags6 = fragment_ip_packet(&pkt6, 32, 0xdead_beef).unwrap();
    assert!(frags6.len() >= 2);
    let mut reasm6 = Vec::new();
    for f in &frags6 {
        assert_eq!(f[6], 44); // Fragment header
        reasm6.extend_from_slice(&f[48..]);
    }
    assert_eq!(reasm6, &pkt6[40..]);
}

#[test]
fn fake_tls_sni_replace_and_stun_padding_work() {
    let orig = build_fake_tls_client_hello("blocked.example.org", 0).unwrap();
    for decoy in [
        "a.ru",
        "very-long-decoy-hostname.google.com",
        "blocked.example.org",
    ] {
        let rep = replace_tls_record_sni(&orig, decoy).unwrap();
        let parsed = parse_tls_client_hello(&rep).unwrap();
        assert!(parsed.is_complete);
        assert_eq!(parsed.sni.unwrap().host, decoy);
    }

    let orig_hs = build_fake_tls_handshake("nnmclub.to", 0).unwrap();
    let rep_hs = replace_tls_handshake_sni(&orig_hs, "www.google.com").unwrap();
    let parsed_hs = parse_tls_handshake_client_hello(&rep_hs).unwrap();
    assert!(parsed_hs.is_complete);
    assert_eq!(parsed_hs.sni.unwrap().host, "www.google.com");

    // RFC 5389 STUN Binding Request with FINGERPRINT attribute
    let mut stun = vec![
        0x00, 0x01, 0x00, 0x08, // Binding Request, msg len = 8
        0x21, 0x12, 0xa4, 0x42, // Magic cookie
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, // Transaction ID
        0x80, 0x28, 0x00, 0x04, // FINGERPRINT attr
        0x00, 0x00, 0x00, 0x00, // placeholder
    ];
    assert!(is_stun_packet(&stun));
    let padded = pad_stun_packet(&stun, 16).unwrap();
    assert_eq!(padded.len(), stun.len() + 16);
    assert!(is_stun_packet(&padded));
    assert_eq!(
        &padded[padded.len() - 4..],
        &expected_stun_fingerprint(&padded[..padded.len() - 8]).to_be_bytes(),
        "RFC 5389 FINGERPRINT CRC32 mismatch"
    );
    // Re-padding already padded STUN keeps FINGERPRINT last with recomputed CRC32
    let padded2 = pad_stun_packet(&padded, 8).unwrap();
    assert_eq!(padded2.len(), padded.len() + 8);
    assert!(is_stun_packet(&padded2));
    assert_eq!(
        &padded2[padded2.len() - 4..],
        &expected_stun_fingerprint(&padded2[..padded2.len() - 8]).to_be_bytes(),
        "re-padded RFC 5389 FINGERPRINT CRC32 mismatch"
    );
    // Non-multiple-of-4 padding & usize overflow rejected cleanly
    assert!(pad_stun_packet(&stun, 6).is_err());
    assert!(pad_stun_packet(&stun, usize::MAX - 3).is_err());
    stun[4] = 0x00;
    assert!(!is_stun_packet(&stun));
}

fn expected_stun_fingerprint(prefix: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in prefix {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    (!crc) ^ 0x5354_554e
}

/* ========================================================================== */
/*  3. TCP desync planner + raw wire injection + profiles                     */
/* ========================================================================== */

#[test]
fn tcp_desync_plans_and_raw_wire_materialization() {
    let ch = build_fake_tls_client_hello("www.youtube.com", 0).unwrap();
    let ctx = TcpRawContext {
        src: "192.168.90.10:50000".parse().unwrap(),
        dst: "142.250.74.14:443".parse().unwrap(),
        snd_nxt: 10_000,
        rcv_nxt: 20_000,
        rcv_win: 65_535,
        pmtu: 1500,
        hop_limit: 64,
        timestamp: Some((5_000_000, 3_000_000)),
    };

    // 1. Split (non-raw)
    let split_cfg = preset_by_name("split").unwrap().tcp.unwrap();
    let split_plan = plan_tcp_desync(&ch, &split_cfg).unwrap();
    assert!(!split_plan.requires_raw);
    assert_eq!(split_plan.actions.len(), 2);
    let mut joined = Vec::new();
    for a in &split_plan.actions {
        if let TcpPlanAction::RealSegment { data, .. } = a {
            joined.extend_from_slice(data);
        }
    }
    assert_eq!(joined, ch);

    // 2. Disorder (raw, reversed sequence numbers)
    let dis_cfg = preset_by_name("disorder").unwrap().tcp.unwrap();
    let dis_plan = plan_tcp_desync(&ch, &dis_cfg).unwrap();
    assert!(dis_plan.requires_raw);
    let dis_ops = materialize_tcp_raw_ops(&dis_plan, &ctx).unwrap();
    assert_eq!(dis_ops.len(), 2);
    let seq0 = match &dis_ops[0] {
        awgm_desync::RawWireOp::Packet { bytes, .. } => {
            u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]])
        }
        _ => panic!("expected packet"),
    };
    let seq1 = match &dis_ops[1] {
        awgm_desync::RawWireOp::Packet { bytes, .. } => {
            u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]])
        }
        _ => panic!("expected packet"),
    };
    assert!(seq0 > seq1, "second TCP segment must be sent before first");
    assert_eq!(seq1, ctx.snd_nxt);

    // 3. FakeSplit (badseq + ttl=3) via RecordingSink
    let fake_cfg = preset_by_name("fake_split").unwrap().tcp.unwrap();
    let fake_plan = plan_tcp_desync(&ch, &fake_cfg).unwrap();
    let mut sink = RecordingSink::new();
    let count = execute_tcp_raw_plan(&fake_plan, &ctx, &mut sink).unwrap();
    assert_eq!(count, sink.packets.len());
    assert!(count >= 4); // 2 fakes + 2..3 real segments
    // First two packets are fakes with TTL=3 and shifted sequence numbers
    assert_eq!(sink.packets[0].0[8], 3);
    let fake_seq = u32::from_be_bytes([
        sink.packets[0].0[24],
        sink.packets[0].0[25],
        sink.packets[0].0[26],
        sink.packets[0].0[27],
    ]);
    assert_ne!(fake_seq, ctx.snd_nxt);
    // Real segments keep normal hop_limit=64
    assert_eq!(sink.packets.last().unwrap().0[8], 64);

    // 4. HostFakeSplit replaces SNI with decoy `google.com` and applies ts=-1000
    let hfs_cfg = preset_by_name("zapret-22").unwrap().tcp.unwrap();
    let hfs_plan = plan_tcp_desync(&ch, &hfs_cfg).unwrap();
    let first_fake = match &hfs_plan.actions[0] {
        TcpPlanAction::FakeSegment { data, fooling, .. } => {
            assert_eq!(fooling.ts_offset, Some(-1000));
            data
        }
        _ => panic!("expected FakeSegment first"),
    };
    let fake_parsed = parse_tls_client_hello(first_fake).unwrap();
    assert_eq!(fake_parsed.sni.unwrap().host, "google.com");

    // 5. Strategy spec parser compatibility
    let parsed_spec = parse_tcp_strategy_spec(
        "preset=GT1 split_pos=1,sni+1,endhost-1 fooling=badseq_badsum ttl=4 repeats=3 delay_ms=5",
    )
    .unwrap();
    assert_eq!(parsed_spec.mode, TcpDesyncMode::FakeSplit);
    assert_eq!(parsed_spec.fake_ttl, Some(4));
    assert_eq!(parsed_spec.repeats, 3);
    assert!(parsed_spec.fooling.badseq && parsed_spec.fooling.badsum);
    assert_eq!(parsed_spec.delay_ms, 5);
    // 6. FakePlacement variants, SegmentOrder::HostLast, and TcpFooling::parse
    let fool = TcpFooling::parse("badseq_badack_badsum_md5_ts_datanoack_hopbyhop_ipfrag").unwrap();
    assert!(fool.badseq && fool.badack && fool.badsum && fool.md5 && fool.bad_timestamp);
    assert!(fool.data_no_ack && fool.ipv6_hopbyhop && fool.ipfrag_size == Some(48));
    assert!(TcpFooling::parse("hopbyhop_destopt").is_err());

    for placement in [
        FakePlacement::Before,
        FakePlacement::Between,
        FakePlacement::BeforeBetween,
        FakePlacement::PerSegment,
    ] {
        let cfg = TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: parse_split_markers("1,midsld").unwrap(),
            fake_placement: placement,
            fake_ttl: Some(3),
            repeats: 1,
            segment_order: SegmentOrder::HostLast,
            ..TcpDesyncConfig::default()
        };
        let plan = plan_tcp_desync(&ch, &cfg).unwrap();
        let fake_cnt = plan
            .actions
            .iter()
            .filter(|a| matches!(a, TcpPlanAction::FakeSegment { .. }))
            .count();
        let expected_fakes = match placement {
            FakePlacement::Before | FakePlacement::Between => 1,
            FakePlacement::BeforeBetween => 2,
            FakePlacement::PerSegment => 3,
        };
        assert_eq!(fake_cnt, expected_fakes, "placement {placement:?}");
    }

    // 7. QuicFakeKind::Generic + QuicFrameOrder::HostLast explicit check
    let q_init = make_quic_initial_for_sni(QuicVersion::V1, "www.youtube.com", 11);
    let q_cfg = QuicDesyncConfig {
        fake_kind: QuicFakeKind::Generic,
        fake_ttl: Some(3),
        repeats: 1,
        split_markers: parse_split_markers("midsld").unwrap(),
        order: QuicFrameOrder::HostLast,
        ..QuicDesyncConfig::default()
    };
    let q_plan = plan_quic_desync(&[q_init.as_slice()], &q_cfg, false).unwrap();
    assert_eq!(q_plan.datagrams.len(), 2);
    assert!(q_plan.datagrams[0].is_fake);
    assert!(!q_plan.datagrams[1].is_fake);
}

#[test]
fn catalogs_and_all_24_golden_quic_profiles_work() {
    let tcp_cat = ProfileCatalog::default_tcp();
    assert!(tcp_cat.len() >= 25);
    assert!(tcp_cat.get("zapret-2").is_some());
    assert!(tcp_cat.get("GT1").is_some());

    let safe_cat = ProfileCatalog::socket_safe_tcp();
    assert!(safe_cat.profiles().iter().all(|p| !p.requires_raw()));

    let quic_cat = ProfileCatalog::default_quic();
    assert_eq!(quic_cat.len(), 25);

    let real_init = make_quic_initial_for_sni(QuicVersion::V1, "www.youtube.com", 7);
    for id in 1u8..=24u8 {
        let prof = golden_quic_profile(id).unwrap();
        let qcfg = prof.quic.as_ref().unwrap();
        let plan = plan_quic_desync(&[real_init.as_slice()], qcfg, false).unwrap();
        assert!(!plan.datagrams.is_empty(), "quic-{id} produced 0 datagrams");

        // Every emitted datagram must decrypt as a valid QUIC Initial!
        let mut real_reasm = QuicCryptoReassembler::new();
        for dg in &plan.datagrams {
            let dec = decrypt_quic_initial(&dg.payload)
                .unwrap_or_else(|e| panic!("quic-{id} emitted unreadable QUIC packet: {e}"));
            if !dg.is_fake {
                let _ = real_reasm.add_decrypted_initial(&dec).unwrap();
            } else {
                // Fake packet carries decoy SNI (`www.google.com`)
                let fake_ch = parse_quic_initial_sni(&dg.payload).unwrap();
                assert_eq!(fake_ch.sni.unwrap().host, "www.google.com");
            }
        }
        assert!(real_reasm.is_complete(), "quic-{id} broke real ClientHello");
        assert_eq!(
            real_reasm.parse_client_hello().unwrap().sni.unwrap().host,
            "www.youtube.com",
            "quic-{id} corrupted real SNI"
        );
    }

    // Verify specific profile effects:
    // quic-12: pad +256B grows datagram beyond 1200B
    let p12 = plan_quic_desync(
        &[real_init.as_slice()],
        golden_quic_profile(12).unwrap().quic.as_ref().unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(p12.datagrams.len(), 1);
    assert!(p12.datagrams[0].payload.len() >= 1456);

    // quic-23: 2 SNI-decoy fakes (ttl=3) + 1 CRYPTO-split real Initial
    let p23 = plan_quic_desync(
        &[real_init.as_slice()],
        golden_quic_profile(23).unwrap().quic.as_ref().unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(p23.datagrams.len(), 3);
    assert!(p23.datagrams[0].is_fake && p23.datagrams[0].ttl_override == Some(3));
    assert!(p23.datagrams[1].is_fake && p23.datagrams[1].ttl_override == Some(3));
    assert!(!p23.datagrams[2].is_fake && p23.datagrams[2].ttl_override.is_none());
    let dec_real = decrypt_quic_initial(&p23.datagrams[2].payload).unwrap();
    assert!(
        dec_real.crypto_frames.len() >= 2,
        "quic-23 must split CRYPTO frame across sni+1"
    );
}

#[test]
fn quic_coalesced_tail_and_stun_length_offset_preserved() {
    let init = make_quic_initial_for_sni(QuicVersion::V2, "nnmclub.to", 3);
    let tail = b"\xe0COALESCED_HANDSHAKE_TAIL";
    let mut coalesced = init.clone();
    coalesced.extend_from_slice(tail);

    let cfg = QuicDesyncConfig {
        split_markers: parse_split_markers("midsld").unwrap(),
        length_offset: 64,
        ..QuicDesyncConfig::default()
    };
    let plan = plan_quic_desync(&[coalesced.as_slice()], &cfg, false).unwrap();
    assert_eq!(plan.datagrams.len(), 1);
    assert!(plan.datagrams[0].payload.ends_with(tail));
    assert!(plan.datagrams[0].payload.len() > coalesced.len());
    let ch = parse_quic_initial_sni(&plan.datagrams[0].payload).unwrap();
    assert_eq!(ch.sni.unwrap().host, "nnmclub.to");

    // STUN length offset via QuicDesyncConfig
    let stun = vec![
        0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];
    let stun_cfg = QuicDesyncConfig {
        length_offset: 12,
        stun_pad: true,
        ..QuicDesyncConfig::default()
    };
    let stun_plan = plan_quic_desync(&[stun.as_slice()], &stun_cfg, false).unwrap();
    assert_eq!(stun_plan.datagrams[0].payload.len(), 32);
    assert!(is_stun_packet(&stun_plan.datagrams[0].payload));
}

/* ========================================================================== */
/*  4. AdaptiveStrategyCache (LRU, rotation, anti-flapping, backoff, persist) */
/* ========================================================================== */

#[test]
fn adaptive_cache_rotation_hysteresis_anti_flapping_and_backoff() {
    let clock = Arc::new(FakeClock::new(1_000_000));
    let catalog = ProfileCatalog::from_profiles(vec![
        preset_by_name("split").unwrap(),
        preset_by_name("tlsrec").unwrap(),
        preset_by_name("oob").unwrap(),
    ])
    .unwrap();
    let cfg = AdaptiveCacheConfig {
        max_entries: 64,
        entry_ttl: Duration::from_secs(3600),
        max_attempts: 3,
        max_concurrent_probes: 2,
        switch_fail_threshold: 2,
        min_switch_interval: Duration::from_secs(20),
        exhausted_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(120),
        require_non_raw: true,
    };
    let cache = AdaptiveStrategyCache::with_clock(catalog, cfg, clock.clone()).unwrap();
    let target = TargetHint::host_and_ip(
        "www.youtube.com",
        IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14)),
        443,
    );

    // Cold target starts with catalog order: split -> tlsrec -> oob
    let plan0 = cache.select_candidates(&target);
    assert_eq!(plan0.confidence, 0);
    assert_eq!(plan0.candidates, vec!["split", "tlsrec", "oob"]);

    // Cold strategy rotates immediately on first RST
    let rot1 = cache.record_failure(&target, "split", FailureKind::Reset);
    assert_eq!(
        rot1,
        RotationOutcome::RotateTo {
            next_profile_id: "tlsrec".into()
        }
    );

    // `tlsrec` succeeds -> becomes confirmed winner (confidence 2)
    cache.record_success(&target, "tlsrec", Duration::from_millis(45));
    let plan1 = cache.select_candidates(&target);
    assert_eq!(plan1.confidence, 2);
    assert_eq!(plan1.candidates[0], "tlsrec");

    // Sibling subdomain inherits parent-domain prior (`youtube.com`, confidence 1)
    let sibling = TargetHint::host("m.youtube.com", 443);
    let sib_plan = cache.select_candidates(&sibling);
    assert_eq!(sib_plan.confidence, 1);
    assert_eq!(sib_plan.candidates[0], "tlsrec");

    // Anti-flapping hysteresis: 1 transient timeout on proven winner keeps `tlsrec`
    let keep = cache.record_failure(&target, "tlsrec", FailureKind::Timeout);
    assert_eq!(
        keep,
        RotationOutcome::KeepCurrent {
            profile_id: "tlsrec".into(),
            suppressed_flap: true,
        }
    );
    assert_eq!(cache.metrics().snapshot().flaps_suppressed, 1);
    // select_candidates immediately after KeepCurrent MUST still return the retained winner
    let after_keep = cache.select_candidates(&target);
    assert_eq!(after_keep.confidence, 2);
    assert_eq!(after_keep.candidates[0], "tlsrec");

    // Even a 2nd failure INSIDE min_switch_interval (20s) is suppressed if last_switch was recent
    clock.advance(Duration::from_secs(5));
    let keep2 = cache.record_failure(&target, "tlsrec", FailureKind::Timeout);
    assert_eq!(
        keep2,
        RotationOutcome::KeepCurrent {
            profile_id: "tlsrec".into(),
            suppressed_flap: true,
        }
    );
    assert_eq!(cache.metrics().snapshot().flaps_suppressed, 2);
    assert_eq!(cache.select_candidates(&target).candidates[0], "tlsrec");

    // Advance past min_switch_interval (20s) -> next failure rotates to `oob`
    clock.advance(Duration::from_secs(20));
    let rot2 = cache.record_failure(&target, "tlsrec", FailureKind::Reset);
    assert_eq!(
        rot2,
        RotationOutcome::RotateTo {
            next_profile_id: "oob".into()
        }
    );
    // Secondary parent domain prior must no longer promote the broken `tlsrec`
    let sib_after_rot = cache.select_candidates(&sibling);
    assert_ne!(sib_after_rot.candidates[0], "tlsrec");

    // Exhaust remaining candidate `oob` -> enters backoff (30s)
    let exh = cache.record_failure(&target, "oob", FailureKind::Stall);
    assert_eq!(
        exh,
        RotationOutcome::Exhausted {
            retry_after: Duration::from_secs(30)
        }
    );
    let backoff_plan = cache.select_candidates(&target);
    assert!(backoff_plan.in_backoff);
    assert!(backoff_plan.fallback_recommended);
    assert!(backoff_plan.candidates.is_empty());
    assert_eq!(backoff_plan.retry_after_ms, 30_000);

    // Advance clock past backoff -> probing resumes cleanly
    clock.advance(Duration::from_secs(31));
    let resumed = cache.select_candidates(&target);
    assert!(!resumed.in_backoff);
    assert!(!resumed.candidates.is_empty());
}

#[test]
fn adaptive_cache_lru_eviction_route_scoping_permits_and_persistence() {
    let clock = Arc::new(FakeClock::new(10_000));
    let catalog = ProfileCatalog::socket_safe_tcp();
    let cfg = AdaptiveCacheConfig {
        max_entries: 4,
        entry_ttl: Duration::from_secs(60),
        max_attempts: 4,
        max_concurrent_probes: 2,
        ..AdaptiveCacheConfig::default()
    };
    let cache =
        AdaptiveStrategyCache::with_clock(catalog.clone(), cfg.clone(), clock.clone()).unwrap();

    // WAN route token scoping
    assert!(cache.set_route_token("eth3-wan1"));
    assert!(!cache.set_route_token("eth3-wan1"));
    let t1 = TargetHint::host("site1.test", 443);
    cache.record_success(&t1, "tlsrec", Duration::from_millis(30));
    assert_eq!(cache.select_candidates(&t1).candidates[0], "tlsrec");

    // Switching WAN route token isolates learned state
    assert!(cache.set_route_token("eth4-wan2"));
    assert_eq!(cache.select_candidates(&t1).confidence, 0);

    // LRU eviction under tight max_entries across distinct /24 subnets
    for i in 0..10 {
        let t = TargetHint::ip(IpAddr::V4(Ipv4Addr::new(198, 51, i + 1, 1)), 443);
        cache.record_success(&t, "split", Duration::from_millis(20));
    }
    assert!(cache.metrics().snapshot().evictions > 0);
    assert!(cache.snapshot().entry_count <= 4);

    // RAII ProbePermit deduplication & global concurrency cap
    let p_a = cache.try_acquire_probe(&TargetHint::host("a.test", 443));
    assert!(p_a.is_some());
    assert!(
        cache
            .try_acquire_probe(&TargetHint::host("a.test", 443))
            .is_none()
    );
    let p_b = cache.try_acquire_probe(&TargetHint::host("b.test", 443));
    assert!(p_b.is_some());
    assert!(
        cache
            .try_acquire_probe(&TargetHint::host("c.test", 443))
            .is_none()
    );
    drop(p_a);
    assert!(
        cache
            .try_acquire_probe(&TargetHint::host("c.test", 443))
            .is_some()
    );
    drop(p_b);

    // Export / Import JSON round-trip
    let target = TargetHint::host("persisted.example", 443);
    cache.record_success(&target, "oob", Duration::from_millis(18));
    let json = cache.export_json().unwrap();

    let cache2 = AdaptiveStrategyCache::with_clock(catalog, cfg, clock.clone()).unwrap();
    cache2.set_route_token("eth4-wan2");
    let imported = cache2.import_json(&json).unwrap();
    assert!(imported >= 1);
    let plan = cache2.select_candidates(&target);
    assert_eq!(plan.confidence, 2);
    assert_eq!(plan.candidates[0], "oob");

    // TTL expiration clears stale entry
    clock.advance(Duration::from_secs(65));
    assert_eq!(cache2.select_candidates(&target).confidence, 0);

    // Key builder format check for IPv6
    let keys6 = build_lookup_keys(
        &TargetHint::host_and_ip(
            "cdn.example.co.uk",
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1234, 0, 0, 0, 0, 1)),
            443,
        ),
        "eth3",
    );
    assert_eq!(keys6[0], "host:cdn.example.co.uk:443|r:eth3");
    assert_eq!(keys6[1], "subnet:2001:db8:1234::/48:443|r:eth3");
    assert_eq!(keys6[2], "domain:example.co.uk:443|r:eth3");
    assert_eq!(keys6[3], "global:443|r:eth3");
}

/* ========================================================================== */
/*  5. Socket API & Real Loopback Integration Tests (TCP + UDP/QUIC)          */
/* ========================================================================== */

#[test]
fn ttl_guard_sets_and_restores_ipv4_and_ipv6_ttl() {
    let s4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    set_ip_ttl(&s4, false, 64).unwrap();
    assert_eq!(get_ip_ttl(&s4, false).unwrap(), 64);
    {
        let g = TtlGuard::enter(&s4, false, 3).unwrap();
        assert_eq!(g.original_ttl(), 64);
        assert_eq!(get_ip_ttl(&s4, false).unwrap(), 3);
    }
    assert_eq!(get_ip_ttl(&s4, false).unwrap(), 64);
    assert!(set_ip_ttl(&s4, false, 0).is_err());

    if let Ok(s6) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
        set_ip_ttl(&s6, true, 64).unwrap();
        assert_eq!(get_ip_ttl(&s6, true).unwrap(), 64);
        {
            let _g = TtlGuard::enter(&s6, true, 4).unwrap();
            assert_eq!(get_ip_ttl(&s6, true).unwrap(), 4);
        }
        assert_eq!(get_ip_ttl(&s6, true).unwrap(), 64);
    }

    assert_eq!(infer_auto_ttl(53, -1, 3, 20), 10); // 64 - 53 = 11 hops -> 10
    assert_eq!(infer_auto_ttl(63, -1, 3, 20), 3); // clamped to min 3
}

#[test]
fn tcp_loopback_split_tlsrec_and_oob_deliver_exact_payload() {
    use std::io::Read;
    use std::net::TcpListener;

    let ch = build_fake_tls_client_hello("nnmclub.to", 16).unwrap();

    // 1. Multi-split over real IPv4 TCP loopback
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            conn.read_to_end(&mut got).unwrap();
            got
        });

        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        sock.connect(&SockAddr::from(addr)).unwrap();
        let cfg = preset_by_name("multi_split").unwrap().tcp.unwrap();
        let plan = plan_tcp_desync(&ch, &cfg).unwrap();
        let written = execute_tcp_stream_plan(&sock, false, &plan).unwrap();
        assert_eq!(written, ch.len());
        assert!(sock.nodelay().unwrap());
        drop(sock);

        let received = server.join().unwrap();
        assert_eq!(received, ch);
    }

    // 2. TLS record fragmentation over real IPv4 TCP loopback
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            conn.read_to_end(&mut got).unwrap();
            got
        });

        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        sock.connect(&SockAddr::from(addr)).unwrap();
        let cfg = preset_by_name("tlsrec").unwrap().tcp.unwrap();
        let plan = plan_tcp_desync(&ch, &cfg).unwrap();
        execute_tcp_stream_plan(&sock, false, &plan).unwrap();
        drop(sock);

        let received = server.join().unwrap();
        let recs = scan_tls_records(&received);
        assert!(recs.len() >= 2, "expected fragmented TLS records on wire");
        let mut reassembled_hs = Vec::new();
        for r in recs {
            reassembled_hs.extend_from_slice(&received[r.payload_range.0..r.payload_range.1]);
        }
        assert_eq!(reassembled_hs, &ch[5..]);
    }

    // 3. OOB (`MSG_OOB`) over real Linux TCP loopback (normal read skips the single OOB byte!)
    #[cfg(target_os = "linux")]
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            conn.read_to_end(&mut got).unwrap();
            got
        });

        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        set_ip_ttl(&sock, false, 64).unwrap();
        sock.connect(&SockAddr::from(addr)).unwrap();
        let mut cfg = preset_by_name("oob").unwrap().tcp.unwrap();
        cfg.fake_ttl = Some(5);
        let plan = plan_tcp_desync(&ch, &cfg).unwrap();
        execute_tcp_stream_plan(&sock, false, &plan).unwrap();
        // Verify TTL was restored by TtlGuard after OOB send
        assert_eq!(get_ip_ttl(&sock, false).unwrap(), 64);
        drop(sock);

        let received = server.join().unwrap();
        assert_eq!(received, ch);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn tokio_tcp_and_quic_loopback_end_to_end() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    let ch = build_fake_tls_client_hello("www.youtube.com", 0).unwrap();
    let expected_plain_len = ch.len();
    let expected_fragged_len = ch.len() + 5;

    // 1. Async Tokio TCP desync + AdaptiveStrategyCache auto-rotation on simulated DPI reset
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // First connection: simulate DPI RST when receiving unfragmented single TLS record
        let (mut c1, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 2048];
        c1.read_exact(&mut buf[..expected_plain_len]).await.unwrap();
        assert_eq!(scan_tls_records(&buf[..expected_plain_len]).len(), 1);
        drop(c1); // closes without response (simulated block)

        // Second connection: accept fragmented TLS record and reply with mock ServerHello marker
        let (mut c2, _) = listener.accept().await.unwrap();
        let mut acc = Vec::new();
        while acc.len() < expected_fragged_len {
            let k = c2.read(&mut buf).await.unwrap();
            if k == 0 {
                break;
            }
            acc.extend_from_slice(&buf[..k]);
        }
        assert!(scan_tls_records(&acc).len() >= 2);
        c2.write_all(b"OK_DESYNC").await.unwrap();
    });

    let catalog = ProfileCatalog::from_profiles(vec![
        preset_by_name("none").unwrap(),
        preset_by_name("tlsrec").unwrap(),
    ])
    .unwrap();
    let cache = AdaptiveStrategyCache::new(catalog, AdaptiveCacheConfig::default()).unwrap();
    let target = TargetHint::host("www.youtube.com", addr.port());

    let first_id = cache.select_candidates(&target).candidates[0].clone();
    assert_eq!(first_id, "none");

    // Attempt 1 (`none`) fails -> server closes without reply
    let mut s1 = TcpStream::connect(addr).await.unwrap();
    let p1 = plan_tcp_desync(
        &ch,
        cache
            .catalog()
            .get(&first_id)
            .unwrap()
            .tcp
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    awgm_desync::execute_tcp_stream_plan_tokio(&mut s1, &p1)
        .await
        .unwrap();
    let mut resp = [0u8; 16];
    let n1 = s1.read(&mut resp).await.unwrap();
    assert_eq!(n1, 0);

    // Cache rotates to `tlsrec`
    let next = cache.record_failure(&target, &first_id, FailureKind::Reset);
    let next_id = match next {
        RotationOutcome::RotateTo { next_profile_id } => next_profile_id,
        other => panic!("expected RotateTo, got {other:?}"),
    };
    assert_eq!(next_id, "tlsrec");

    // Attempt 2 (`tlsrec`) succeeds!
    let mut s2 = TcpStream::connect(addr).await.unwrap();
    let p2 = plan_tcp_desync(
        &ch,
        cache.catalog().get(&next_id).unwrap().tcp.as_ref().unwrap(),
    )
    .unwrap();
    awgm_desync::execute_tcp_stream_plan_tokio(&mut s2, &p2)
        .await
        .unwrap();
    let n2 = s2.read(&mut resp).await.unwrap();
    assert_eq!(&resp[..n2], b"OK_DESYNC");
    cache.record_success(&target, &next_id, Duration::from_millis(12));
    server.await.unwrap();

    // Subsequent lookup picks cached winner `tlsrec` with confidence 2
    let final_plan = cache.select_candidates(&target);
    assert_eq!(final_plan.confidence, 2);
    assert_eq!(final_plan.candidates[0], "tlsrec");

    // 2. Async Tokio UDP / QUIC loopback (`quic-23`: 2 SNI-decoys ttl=3 + split real Initial)
    let udp_rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_rx.local_addr().unwrap();
    let mut udp_tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_tx.set_ttl(64).unwrap();

    let real_init = make_quic_initial_for_sni(QuicVersion::V1, "www.youtube.com", 9);
    let q23_cfg = golden_quic_profile(23).unwrap().quic.unwrap();
    let qplan = plan_quic_desync(&[real_init.as_slice()], &q23_cfg, false).unwrap();
    assert_eq!(qplan.datagrams.len(), 3);

    let sent_bytes = awgm_desync::execute_quic_plan_tokio(&mut udp_tx, udp_addr, &qplan)
        .await
        .unwrap();
    assert!(sent_bytes >= 3600);
    assert_eq!(
        udp_tx.ttl().unwrap(),
        64,
        "UDP TTL must be restored after fake sends"
    );

    let mut received_dgrams = Vec::new();
    let mut rbuf = vec![0u8; 2048];
    for _ in 0..3 {
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), udp_rx.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        received_dgrams.push(rbuf[..len].to_vec());
    }
    // First 2 datagrams are SNI decoys (`www.google.com`), 3rd is real split Initial (`www.youtube.com`)
    assert_eq!(
        parse_quic_initial_sni(&received_dgrams[0])
            .unwrap()
            .sni
            .unwrap()
            .host,
        "www.google.com"
    );
    assert_eq!(
        parse_quic_initial_sni(&received_dgrams[1])
            .unwrap()
            .sni
            .unwrap()
            .host,
        "www.google.com"
    );
    let dec_last = decrypt_quic_initial(&received_dgrams[2]).unwrap();
    assert!(dec_last.crypto_frames.len() >= 2);
    assert_eq!(
        parse_quic_initial_sni(&received_dgrams[2])
            .unwrap()
            .sni
            .unwrap()
            .host,
        "www.youtube.com"
    );
}

#[test]
fn sync_udp_loopback_restores_ttl_after_fake_quic() {
    let rx = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    rx.bind(&SockAddr::from(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
    ))
    .unwrap();
    let dst = rx.local_addr().unwrap().as_socket().unwrap();

    let tx = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    set_ip_ttl(&tx, false, 64).unwrap();

    let real_init = build_fake_quic_initial(QuicVersion::V1, "rutracker.org", 1200).unwrap();
    let q21 = golden_quic_profile(21).unwrap().quic.unwrap(); // fake ttl=3 x2 + pad +256B
    let plan = plan_quic_desync(&[real_init.as_slice()], &q21, false).unwrap();
    assert_eq!(plan.datagrams.len(), 3);

    execute_quic_plan_on_socket(&tx, dst, &plan).unwrap();
    assert_eq!(get_ip_ttl(&tx, false).unwrap(), 64);
}

/* ========================================================================== */
/*  6. R1 Review Regression Tests (H1..H4, M1..M8, L1..L7)                    */
/* ========================================================================== */

#[test]
fn tcp_r1_regressions_disoob_seqovl_pmtu_tlsrec_and_fooling() {
    let ch = build_fake_tls_client_hello("www.youtube.com", 0).unwrap();
    let ctx = TcpRawContext {
        src: "192.168.90.10:50000".parse().unwrap(),
        dst: "142.250.74.14:443".parse().unwrap(),
        snd_nxt: 50_000,
        rcv_nxt: 90_000,
        rcv_win: 65_535,
        pmtu: 1500,
        hop_limit: 64,
        timestamp: Some((5_000_000, 3_000_000)),
    };

    // H1: DisOob preset & unconfigured DisOob never collide with RealSegment { seq_offset: 0 }
    for cfg in [
        preset_by_name("disoob").unwrap().tcp.unwrap(),
        TcpDesyncConfig {
            mode: TcpDesyncMode::DisOob,
            split_markers: parse_split_markers("midsld").unwrap(),
            fake_ttl: None,
            fooling: TcpFooling::default(),
            ..TcpDesyncConfig::default()
        },
    ] {
        let plan = plan_tcp_desync(&ch, &cfg).unwrap();
        let ops = materialize_tcp_raw_ops(&plan, &ctx).unwrap();
        let mut oob_seen = false;
        for op in &ops {
            if let awgm_desync::RawWireOp::Packet { bytes, .. } = op {
                let flags = bytes[33];
                let seq = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
                if (flags & 0x20) != 0 {
                    oob_seen = true;
                    assert_ne!(
                        seq, ctx.snd_nxt,
                        "raw OobByte must not collide with snd_nxt"
                    );
                }
            }
        }
        assert!(oob_seen);
    }

    // H2a: `zapret-21` (FakeDisorder + Reverse + seqovl=1) attaches seqovl ONLY to seq_offset==0
    let z21_cfg = preset_by_name("zapret-21").unwrap().tcp.unwrap();
    let z21_plan = plan_tcp_desync(&ch, &z21_cfg).unwrap();
    let real_segs: Vec<(usize, usize)> = z21_plan
        .actions
        .iter()
        .filter_map(|a| match a {
            TcpPlanAction::RealSegment {
                seq_offset,
                seqovl_prefix_len,
                ..
            } => Some((*seq_offset, *seqovl_prefix_len)),
            _ => None,
        })
        .collect();
    assert!(real_segs.len() >= 2);
    assert!(real_segs[0].0 > 0, "zapret-21 must emit tail segment first");
    for (off, ovl) in &real_segs {
        if *off == 0 {
            assert_eq!(*ovl, 1);
        } else {
            assert_eq!(*ovl, 0, "seqovl must NEVER attach to seq_offset > 0");
        }
    }

    // H2b: `zapret-481` (seqovl=2048) respects ctx.pmtu == 1500
    let z481_cfg = preset_by_name("zapret-481").unwrap().tcp.unwrap();
    let z481_plan = plan_tcp_desync(&ch, &z481_cfg).unwrap();
    let z481_ops = materialize_tcp_raw_ops(&z481_plan, &ctx).unwrap();
    for op in &z481_ops {
        if let awgm_desync::RawWireOp::Packet { bytes, .. } = op {
            assert!(
                bytes.len() <= usize::from(ctx.pmtu),
                "packet {}B exceeded PMTU {}B",
                bytes.len(),
                ctx.pmtu
            );
        }
    }

    // H2c: Oversized 2400B real payload gets chunked <= PMTU with contiguous sequences
    let big_payload = vec![0x42u8; 2400];
    let big_plan = plan_tcp_desync(
        &big_payload,
        &TcpDesyncConfig {
            mode: TcpDesyncMode::Fake,
            fake_ttl: Some(3),
            ..TcpDesyncConfig::default()
        },
    )
    .unwrap();
    let big_ops = materialize_tcp_raw_ops(&big_plan, &ctx).unwrap();
    let mut reasm = Vec::new();
    for op in &big_ops {
        if let awgm_desync::RawWireOp::Packet { bytes, .. } = op {
            assert!(bytes.len() <= usize::from(ctx.pmtu));
            if bytes[8] == ctx.hop_limit {
                let tcp_hdr_len = ((bytes[32] >> 4) as usize) * 4;
                reasm.extend_from_slice(&bytes[20 + tcp_hdr_len..]);
            }
        }
    }
    assert_eq!(reasm, big_payload);

    // M3: `tlsrec_first` translates semantic anchors (`tlsrec_split`, `GT3`, `HostFakeSplit`)
    let tr_split = preset_by_name("tlsrec_split").unwrap().tcp.unwrap();
    let tr_plan = plan_tcp_desync(&ch, &tr_split).unwrap();
    let tr_real: Vec<&[u8]> = tr_plan
        .actions
        .iter()
        .filter_map(|a| match a {
            TcpPlanAction::RealSegment { data, .. } => Some(data.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(
        tr_real.len(),
        3,
        "tlsrec_split must cut at 1 and translated midsld"
    );
    assert_eq!(tr_real[0].len(), 1);
    assert_eq!(
        tr_real[2][0], b't',
        "translated midsld must land on 't' in www.youtube.com"
    );

    let gt3_plan = plan_tcp_desync(&ch, &preset_by_name("GT3").unwrap().tcp.unwrap()).unwrap();
    let gt3_real_cnt = gt3_plan
        .actions
        .iter()
        .filter(|a| matches!(a, TcpPlanAction::RealSegment { .. }))
        .count();
    assert_eq!(gt3_real_cnt, 2, "GT3 must split at translated sni+1");

    let hfs_tlsrec_cfg = TcpDesyncConfig {
        mode: TcpDesyncMode::HostFakeSplit,
        tlsrec_first: true,
        tlsrec_markers: parse_split_markers("sni+1").unwrap(),
        split_markers: parse_split_markers("midsld").unwrap(),
        fake_sni: "google.com".into(),
        fooling: TcpFooling {
            md5: true,
            ..TcpFooling::default()
        },
        ..TcpDesyncConfig::default()
    };
    let hfs_tlsrec_plan = plan_tcp_desync(&ch, &hfs_tlsrec_cfg).unwrap();
    assert!(scan_tls_records(&hfs_tlsrec_plan.transformed_payload).len() >= 2);
    if let TcpPlanAction::FakeSegment { data, .. } = &hfs_tlsrec_plan.actions[0] {
        assert_eq!(
            parse_tls_client_hello(data).unwrap().sni.unwrap().host,
            "google.com"
        );
    } else {
        panic!("expected FakeSegment first");
    }

    // M7 + L5: `has_drop_fooling`, `ts_up` token, and case-insensitive `PRESET=`
    let ipfrag_only = TcpFooling::parse("ipfrag_ts_up").unwrap();
    assert!(ipfrag_only.ts_first && ipfrag_only.ipfrag_size == Some(48));
    assert!(!ipfrag_only.has_drop_fooling());
    assert!(TcpFooling::parse("md5_ts_up").unwrap().has_drop_fooling());

    let zero_seq_fake = TcpDesyncConfig {
        mode: TcpDesyncMode::Fake,
        fake_ttl: None,
        fooling: TcpFooling {
            seq_offset: Some(0),
            ipfrag_size: Some(48),
            ..TcpFooling::default()
        },
        ..TcpDesyncConfig::default()
    };
    let zsf_plan = plan_tcp_desync(&ch, &zero_seq_fake).unwrap();
    if let TcpPlanAction::FakeSegment { fooling, .. } = &zsf_plan.actions[0] {
        assert!(fooling.badseq && fooling.seq_offset.is_none());
    } else {
        panic!("expected FakeSegment");
    }

    let upper_preset = parse_tcp_strategy_spec("PRESET=GT1 ttl=7").unwrap();
    assert_eq!(upper_preset.mode, TcpDesyncMode::FakeSplit);
    assert_eq!(upper_preset.fake_ttl, Some(7));
}

#[test]
fn quic_and_parser_r1_regressions() {
    // M2: Varint length boundary (`63 -> 64`) never produces packet shorter than `pad_to`,
    // and packet_number > u32::MAX is rejected.
    let dcid = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let scid = [9u8, 8, 7, 6];
    let hs = build_fake_tls_handshake("example.com", 0).unwrap();
    let mut small_plain = vec![0x01]; // 1-byte PING
    for pad_to in 40..=160 {
        let sealed =
            seal_quic_initial(QuicVersion::V1, &dcid, &scid, &[], 0, &small_plain, pad_to).unwrap();
        assert!(
            sealed.len() >= pad_to,
            "sealed len {} < pad_to {}",
            sealed.len(),
            pad_to
        );
        let dec = decrypt_quic_initial(&sealed).unwrap();
        assert_eq!(dec.packet_number, 0);
    }
    assert!(
        seal_quic_initial(
            QuicVersion::V1,
            &dcid,
            &scid,
            &[],
            u64::from(u32::MAX) + 1,
            &small_plain,
            1200,
        )
        .is_err()
    );

    // M5: SniDecoy without fake_ttl is rejected; multi-packet PQ QUIC stays <= mtu_cap
    assert!(
        QuicDesyncConfig {
            fake_kind: QuicFakeKind::SniDecoy,
            repeats: 1,
            fake_ttl: None,
            ..QuicDesyncConfig::default()
        }
        .validate()
        .is_err()
    );
    let pq_hs = build_fake_tls_handshake("www.youtube.com", 1800).unwrap();
    assert!(pq_hs.len() > 1800);
    let mid = pq_hs.len() / 2;
    let mut p1_plain = vec![0x06];
    write_varint(&mut p1_plain, 0).unwrap();
    write_varint(&mut p1_plain, mid as u64).unwrap();
    p1_plain.extend_from_slice(&pq_hs[..mid]);
    let mut p2_plain = vec![0x06];
    write_varint(&mut p2_plain, mid as u64).unwrap();
    write_varint(&mut p2_plain, (pq_hs.len() - mid) as u64).unwrap();
    p2_plain.extend_from_slice(&pq_hs[mid..]);
    let pq_pkt1 =
        seal_quic_initial(QuicVersion::V1, &dcid, &scid, &[], 0, &p1_plain, 1200).unwrap();
    let pq_pkt2 =
        seal_quic_initial(QuicVersion::V1, &dcid, &scid, &[], 1, &p2_plain, 1200).unwrap();
    let q23 = golden_quic_profile(23).unwrap().quic.unwrap();
    let pq_plan = plan_quic_desync(&[pq_pkt1.as_slice(), pq_pkt2.as_slice()], &q23, false).unwrap();
    let ipv4_mtu_cap = q23.mtu - 28;
    for dg in &pq_plan.datagrams {
        assert!(
            dg.payload.len() <= ipv4_mtu_cap,
            "PQ QUIC datagram {}B exceeded mtu_cap {}B",
            dg.payload.len(),
            ipv4_mtu_cap
        );
    }

    // M6: CONNECTION_CLOSE (0x1c) preserved; unknown frame (0x1e) skips rewrite cleanly
    let mut cc_plain = vec![0x1c, 0x00, 0x06, 0x02, b'o', b'k'];
    cc_plain.push(0x06);
    write_varint(&mut cc_plain, 0).unwrap();
    write_varint(&mut cc_plain, hs.len() as u64).unwrap();
    cc_plain.extend_from_slice(&hs);
    let cc_pkt = seal_quic_initial(QuicVersion::V1, &dcid, &scid, &[], 5, &cc_plain, 1200).unwrap();
    let cc_dec = decrypt_quic_initial(&cc_pkt).unwrap();
    assert!(!cc_dec.has_unknown_frames);
    assert_eq!(cc_dec.other_frames, &[0x1c, 0x00, 0x06, 0x02, b'o', b'k']);

    let mut unk_plain = vec![0x06];
    write_varint(&mut unk_plain, 0).unwrap();
    write_varint(&mut unk_plain, hs.len() as u64).unwrap();
    unk_plain.extend_from_slice(&hs);
    unk_plain.push(0x1e); // HANDSHAKE_DONE (unknown in Initial)
    let unk_pkt =
        seal_quic_initial(QuicVersion::V1, &dcid, &scid, &[], 6, &unk_plain, 1200).unwrap();
    let unk_dec = decrypt_quic_initial(&unk_pkt).unwrap();
    assert!(unk_dec.has_unknown_frames);
    let split_cfg = QuicDesyncConfig {
        split_markers: parse_split_markers("midsld").unwrap(),
        ..QuicDesyncConfig::default()
    };
    let unk_plan = plan_quic_desync(&[unk_pkt.as_slice()], &split_cfg, false).unwrap();
    assert_eq!(unk_plan.datagrams[0].payload, unk_pkt);

    // L3 + L4 + L6 + L7: extreme SplitMarker delta, >128 TLS extensions + early_data,
    // duplicate empty first Host, invalid hostname rejection in replace_tls_record_sni
    let _ = small_plain.pop();
    let anchors = HostAnchors::detect(&build_fake_tls_client_hello("example.com", 0).unwrap());
    let _ = resolve_split_positions(
        &[
            SplitMarker::semantic(MarkerAnchor::Sni, i32::MIN),
            SplitMarker::semantic(MarkerAnchor::Sni, i32::MAX),
        ],
        &anchors,
        256,
    );

    // Build TLS ClientHello with 135 dummy extensions before `early_data` (0x002a)
    let mut big_ext_ch = build_fake_tls_handshake("example.com", 0).unwrap();
    let info0 = parse_tls_handshake_client_hello(&big_ext_ch).unwrap();
    let extlen_off = info0.extensions_len_offset.unwrap();
    let old_extlen =
        u16::from_be_bytes([big_ext_ch[extlen_off], big_ext_ch[extlen_off + 1]]) as usize;
    let mut added = 0usize;
    for i in 0u16..135u16 {
        big_ext_ch.extend_from_slice(&(0xf000u16 + i).to_be_bytes());
        big_ext_ch.extend_from_slice(&0u16.to_be_bytes());
        added += 4;
    }
    big_ext_ch.extend_from_slice(&0x002au16.to_be_bytes());
    big_ext_ch.extend_from_slice(&0u16.to_be_bytes());
    added += 4;
    let new_extlen = (old_extlen + added) as u16;
    big_ext_ch[extlen_off..extlen_off + 2].copy_from_slice(&new_extlen.to_be_bytes());
    let new_body = big_ext_ch.len() - 4;
    big_ext_ch[1] = ((new_body >> 16) & 0xff) as u8;
    big_ext_ch[2] = ((new_body >> 8) & 0xff) as u8;
    big_ext_ch[3] = (new_body & 0xff) as u8;
    let mut big_ext_rec = vec![0x16, 0x03, 0x01];
    big_ext_rec.extend_from_slice(&(big_ext_ch.len() as u16).to_be_bytes());
    big_ext_rec.extend_from_slice(&big_ext_ch);
    let parsed_big = parse_tls_client_hello(&big_ext_rec).unwrap();
    assert!(parsed_big.has_early_data);
    assert!(!is_replayable_client_hello(&big_ext_rec, 8192));

    // Duplicate empty first Host header must reject replayability
    assert!(!is_replayable_http_request(
        b"GET / HTTP/1.1\r\nHost: \r\nHost: evil.com\r\n\r\n",
        4096
    ));

    // Invalid hostname bytes rejected by replace_tls_record_sni
    let valid_ch = build_fake_tls_client_hello("example.com", 0).unwrap();
    assert!(replace_tls_record_sni(&valid_ch, "bad\r\nhost").is_err());
    assert!(replace_tls_record_sni(&valid_ch, "-leading-dash.com").is_err());

    // L2: oversized IPv4 packet (>65535B) rejected cleanly by fragment_ip_packet
    let oversized_v4 = vec![0x45u8; 70_000];
    assert!(fragment_ip_packet(&oversized_v4, 48, 1).is_err());
}

#[test]
fn cache_r1_regressions_sanitized_import_expiry_ineligible_and_suffixes() {
    let clock = Arc::new(FakeClock::new(100_000));
    let catalog = ProfileCatalog::default_tcp();
    let cfg = AdaptiveCacheConfig {
        entry_ttl: Duration::from_secs(30),
        require_non_raw: true,
        ..AdaptiveCacheConfig::default()
    };
    let cache = AdaptiveStrategyCache::with_clock(catalog, cfg, clock.clone()).unwrap();
    let target = TargetHint::host("sub.example.net.ru", 443);

    // Nit 1: shared TWO_PART_SUFFIXES handles `net.ru`
    let keys = build_lookup_keys(&target, "wan1");
    assert_eq!(keys[1], "domain:example.net.ru:443|r:wan1");

    // M8a: ineligible raw profile failure does NOT mutate cache or metrics
    let res = cache.record_failure(&target, "zapret-2", FailureKind::Reset);
    assert!(matches!(res, RotationOutcome::RotateTo { .. }));
    assert_eq!(cache.metrics().snapshot().failures, 0);
    assert_eq!(cache.snapshot().entry_count, 0);

    // M8b: record_success resets expired stale failure entry
    let _ = cache.record_failure(&target, "split", FailureKind::Timeout);
    let _ = cache.record_failure(&target, "split", FailureKind::Timeout);
    clock.advance(Duration::from_secs(60)); // past 30s TTL
    cache.record_success(&target, "split", Duration::from_millis(25));
    let snap = cache.snapshot();
    let host_snap = snap
        .entries
        .iter()
        .find(|e| e.key.starts_with("host:sub.example.net.ru:"))
        .unwrap();
    assert_eq!(host_snap.successes, 1);
    assert_eq!(
        host_snap.failures, 0,
        "expired failures must be cleared on record_success"
    );

    // M8c: import_json rejects invalid keys, strips zero-success winners, sanitizes negative RTT
    let crafted = r#"{
        "version": 1,
        "route_token": "default",
        "entries": [
            {
                "key": "invalid_key_without_prefix",
                "active_winner": "split",
                "scores": {"split": {"successes": 5, "failures": 0, "consec_failures": 0, "ewma_rtt_ms": 10.0, "last_failure": null}}
            },
            {
                "key": "host:crafted.test:443|r:default",
                "active_winner": "split",
                "scores": {"split": {"successes": 0, "failures": 3, "consec_failures": 3, "ewma_rtt_ms": -999.0, "last_failure": "reset"}}
            }
        ]
    }"#;
    let imported = cache.import_json(crafted).unwrap();
    assert_eq!(imported, 1, "invalid key must be skipped");
    let snap2 = cache.snapshot();
    let crafted_entry = snap2
        .entries
        .iter()
        .find(|e| e.key == "host:crafted.test:443|r:default")
        .unwrap();
    assert!(
        crafted_entry.active_winner.is_none(),
        "zero-success active_winner must be cleared on import"
    );
    assert_eq!(crafted_entry.ewma_rtt_ms, 0.0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tokio_tcp_oob_loopback_nonblocking_and_ttl_restored() {
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    let ch = build_fake_tls_client_hello("nnmclub.to", 0).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        conn.read_to_end(&mut got).await.unwrap();
        got
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    client.set_ttl(64).unwrap();
    let mut cfg = preset_by_name("oob").unwrap().tcp.unwrap();
    cfg.fake_ttl = Some(5);
    let plan = plan_tcp_desync(&ch, &cfg).unwrap();
    let written = awgm_desync::execute_tcp_stream_plan_tokio(&mut client, &plan)
        .await
        .unwrap();
    assert_eq!(written, ch.len());
    assert_eq!(
        client.ttl().unwrap(),
        64,
        "TCP TTL must be restored after async OOB"
    );
    drop(client);

    let received = server.await.unwrap();
    assert_eq!(received, ch);
}

/* ========================================================================== */
/*  7. R2 Review Regression Tests (H1, M1..M3, L1..L4, Nits)                  */
/* ========================================================================== */

#[test]
fn cache_r2_regressions_global_override_threshold1_backoff_mapped_ipv6_and_lru_order() {
    // H1a: 50 successes on www.youtube.com, then 2 failures -> sibling m.youtube.com MUST NOT
    // pick the demoted strategy even though untouched `global:` still has 50 successes.
    let clock = Arc::new(FakeClock::new(10_000));
    let catalog = ProfileCatalog::from_profiles(vec![
        preset_by_name("split").unwrap(),
        preset_by_name("tlsrec").unwrap(),
        preset_by_name("oob").unwrap(),
    ])
    .unwrap();
    let cfg = AdaptiveCacheConfig {
        max_entries: 32,
        entry_ttl: Duration::from_secs(3600),
        max_attempts: 3,
        max_concurrent_probes: 2,
        switch_fail_threshold: 2,
        min_switch_interval: Duration::from_secs(5),
        exhausted_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(120),
        require_non_raw: true,
    };
    let cache = AdaptiveStrategyCache::with_clock(catalog.clone(), cfg, clock.clone()).unwrap();
    let yt = TargetHint::host("www.youtube.com", 443);
    let sibling = TargetHint::host("m.youtube.com", 443);
    let unrelated = TargetHint::host("other-site.org", 443);

    for _ in 0..50 {
        cache.record_success(&yt, "tlsrec", Duration::from_millis(20));
    }
    assert_eq!(cache.select_candidates(&sibling).candidates[0], "tlsrec");
    clock.advance(Duration::from_secs(10)); // past min_switch_interval
    assert!(matches!(
        cache.record_failure(&yt, "tlsrec", FailureKind::Reset),
        RotationOutcome::KeepCurrent { .. }
    ));
    assert!(matches!(
        cache.record_failure(&yt, "tlsrec", FailureKind::Reset),
        RotationOutcome::RotateTo { .. }
    ));
    // Demoted on `domain:youtube.com`: sibling must rotate away from `tlsrec`!
    assert_ne!(
        cache.select_candidates(&sibling).candidates[0],
        "tlsrec",
        "untouched global prior must not overpower demoted domain strategy"
    );
    // Unrelated domain still benefits from global prior.
    assert_eq!(cache.select_candidates(&unrelated).candidates[0], "tlsrec");

    // H1b: switch_fail_threshold == 1 with 10 prior successes rotates in BOTH record_failure
    // and immediate select_candidates.
    let cfg_t1 = AdaptiveCacheConfig {
        switch_fail_threshold: 1,
        min_switch_interval: Duration::from_secs(0),
        exhausted_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(120),
        require_non_raw: true,
        ..AdaptiveCacheConfig::default()
    };
    let cache_t1 =
        AdaptiveStrategyCache::with_clock(catalog.clone(), cfg_t1, clock.clone()).unwrap();
    let t = TargetHint::host("fast-rotate.test", 443);
    for _ in 0..10 {
        cache_t1.record_success(&t, "tlsrec", Duration::from_millis(15));
    }
    let rot = cache_t1.record_failure(&t, "tlsrec", FailureKind::Reset);
    assert!(matches!(rot, RotationOutcome::RotateTo { .. }));
    assert_ne!(
        cache_t1.select_candidates(&t).candidates[0],
        "tlsrec",
        "single demoted failure under threshold=1 must rank below untried candidates"
    );

    // M1: Failures arriving during active backoff return Exhausted without escalating exhaust_rounds
    // or poisoning post-backoff scores.
    let cfg_bo = AdaptiveCacheConfig {
        switch_fail_threshold: 1,
        min_switch_interval: Duration::from_secs(0),
        exhausted_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(240),
        require_non_raw: true,
        ..AdaptiveCacheConfig::default()
    };
    let cache_bo =
        AdaptiveStrategyCache::with_clock(catalog.clone(), cfg_bo, clock.clone()).unwrap();
    let bo_target = TargetHint::host("outage.test", 443);
    assert!(matches!(
        cache_bo.record_failure(&bo_target, "split", FailureKind::Timeout),
        RotationOutcome::RotateTo { .. }
    ));
    assert!(matches!(
        cache_bo.record_failure(&bo_target, "tlsrec", FailureKind::Timeout),
        RotationOutcome::RotateTo { .. }
    ));
    let exh1 = cache_bo.record_failure(&bo_target, "oob", FailureKind::Timeout);
    assert_eq!(
        exh1,
        RotationOutcome::Exhausted {
            retry_after: Duration::from_secs(30)
        }
    );
    // Simulate 5 concurrent in-flight failures arriving 5 seconds into the 30s backoff window
    clock.advance(Duration::from_secs(5));
    for id in ["split", "tlsrec", "oob", "split", "tlsrec"] {
        let during = cache_bo.record_failure(&bo_target, id, FailureKind::Timeout);
        assert_eq!(
            during,
            RotationOutcome::Exhausted {
                retry_after: Duration::from_secs(25)
            }
        );
    }
    assert_eq!(
        cache_bo.metrics().snapshot().backoffs_entered,
        1,
        "in-flight failures during active backoff must not escalate exhaust_rounds"
    );
    // Once backoff expires, the first probe failure rotates cleanly (proving consec_failures stayed 0)
    clock.advance(Duration::from_secs(26));
    assert!(matches!(
        cache_bo.record_failure(&bo_target, "split", FailureKind::Timeout),
        RotationOutcome::RotateTo { .. }
    ));

    // L2: IPv4-mapped IPv6 address maps to IPv4 /24 subnet bucket, not `0:0:0::/48`
    let mapped_v6: IpAddr = "::ffff:142.250.74.14".parse().unwrap();
    let plain_v4: IpAddr = "142.250.74.14".parse().unwrap();
    assert_eq!(
        build_lookup_keys(&TargetHint::ip(mapped_v6, 443), "wan1"),
        build_lookup_keys(&TargetHint::ip(plain_v4, 443), "wan1")
    );

    // Nit 5: export_json -> import_json preserves MRU recency order under tight capacity
    let lru_cfg = AdaptiveCacheConfig {
        max_entries: 3,
        require_non_raw: true,
        ..AdaptiveCacheConfig::default()
    };
    let c_exp =
        AdaptiveStrategyCache::with_clock(catalog.clone(), lru_cfg.clone(), clock.clone()).unwrap();
    // Use IP-only targets on distinct /24s (each inserts subnet + global; keep 2 subnets + 1 global = 3)
    let ip1 = TargetHint::ip(IpAddr::V4(Ipv4Addr::new(198, 51, 10, 1)), 443);
    let ip2 = TargetHint::ip(IpAddr::V4(Ipv4Addr::new(198, 51, 20, 1)), 443);
    c_exp.record_success(&ip1, "split", Duration::from_millis(10));
    c_exp.record_success(&ip2, "tlsrec", Duration::from_millis(10));
    // Touch ip1 again so ip1 is MRU and ip2 is older
    let _ = c_exp.select_candidates(&ip1);
    let exported = c_exp.export_json().unwrap();
    let c_imp = AdaptiveStrategyCache::with_clock(catalog, lru_cfg, clock).unwrap();
    c_imp.import_json(&exported).unwrap();
    // Adding a new distinct subnet evicts LRU (`ip2`), preserving MRU (`ip1`)
    let ip3 = TargetHint::ip(IpAddr::V4(Ipv4Addr::new(198, 51, 30, 1)), 443);
    c_imp.record_success(&ip3, "oob", Duration::from_millis(10));
    assert_eq!(c_imp.select_candidates(&ip1).confidence, 2);
}

#[test]
fn tcp_quic_parser_r2_regressions_ipfrag_max_payload_stun_mtu_and_pad_overflow() {
    let ch = build_fake_tls_client_hello("www.youtube.com", 0).unwrap();

    // M2a: ipfrag_size == Some(0) or < 8 is rejected by validation
    assert!(
        TcpFooling {
            ipfrag_size: Some(0),
            ..TcpFooling::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        TcpFooling {
            ipfrag_size: Some(4),
            ..TcpFooling::default()
        }
        .validate()
        .is_err()
    );

    // M2b: Split + ipfrag fragments RealSegment at IP layer
    let frag_cfg = parse_tcp_strategy_spec("mode=split split_pos=midsld fooling=ipfrag").unwrap();
    let frag_plan = plan_tcp_desync(&ch, &frag_cfg).unwrap();
    assert!(frag_plan.requires_raw);
    let ctx = TcpRawContext {
        src: "192.168.90.10:50000".parse().unwrap(),
        dst: "142.250.74.14:443".parse().unwrap(),
        snd_nxt: 1000,
        rcv_nxt: 2000,
        rcv_win: 65_535,
        pmtu: 1500,
        hop_limit: 64,
        timestamp: None,
    };
    let frag_ops = materialize_tcp_raw_ops(&frag_plan, &ctx).unwrap();
    assert!(
        frag_ops.len() > 2,
        "Split + ipfrag must IP-fragment real segments into >2 wire packets"
    );
    let has_mf = frag_ops.iter().any(|op| match op {
        awgm_desync::RawWireOp::Packet { bytes, .. } => {
            (u16::from_be_bytes([bytes[6], bytes[7]]) & 0x2000) != 0
        }
        _ => false,
    });
    assert!(
        has_mf,
        "expected at least one IPv4 fragment with MF flag set"
    );

    // L3: pmtu == 0 and pmtu == 65535 chunk >60_000B real payloads cleanly
    let huge = vec![0x5au8; 65_000];
    let huge_plan = plan_tcp_desync(
        &huge,
        &TcpDesyncConfig {
            mode: TcpDesyncMode::Fake,
            fake_ttl: Some(3),
            ..TcpDesyncConfig::default()
        },
    )
    .unwrap();
    for pmtu in [0u16, 65_535u16] {
        let mut big_ctx = ctx;
        big_ctx.pmtu = pmtu;
        let ops = materialize_tcp_raw_ops(&huge_plan, &big_ctx).unwrap();
        let mut reasm = Vec::new();
        for op in &ops {
            if let awgm_desync::RawWireOp::Packet { bytes, .. } = op
                && bytes[8] == big_ctx.hop_limit
            {
                let tcp_hdr_len = ((bytes[32] >> 4) as usize) * 4;
                reasm.extend_from_slice(&bytes[20 + tcp_hdr_len..]);
            }
        }
        assert_eq!(
            reasm.len(),
            huge.len(),
            "pmtu={pmtu} must reassemble full 65KB payload"
        );
    }

    // M3: STUN padding clamps to cfg.mtu - hdr_ovh on both IPv4 and IPv6
    let mut stun = vec![
        0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];
    let stun_cfg = QuicDesyncConfig {
        pad_extra_bytes: 60_000,
        length_offset: 60_000,
        mtu: 1492,
        stun_pad: true,
        ..QuicDesyncConfig::default()
    };
    let stun_v4 = plan_quic_desync(&[stun.as_slice()], &stun_cfg, false).unwrap();
    assert_eq!(stun_v4.datagrams[0].payload.len(), 1492 - 28);
    assert!(is_stun_packet(&stun_v4.datagrams[0].payload));
    let stun_v6 = plan_quic_desync(&[stun.as_slice()], &stun_cfg, true).unwrap();
    assert_eq!(stun_v6.datagrams[0].payload.len(), 1492 - 48);
    assert!(is_stun_packet(&stun_v6.datagrams[0].payload));

    // Near-MTU STUN does not exceed MTU when no 4-byte padding fits
    stun = pad_stun_packet(&stun, 1444).unwrap(); // 1464B == IPv4 mtu_cap
    let stun_full = plan_quic_desync(&[stun.as_slice()], &stun_cfg, false).unwrap();
    assert_eq!(stun_full.datagrams[0].payload, stun);

    // L1: seal_quic_initial rejects pad_to near usize::MAX without panic
    assert!(
        seal_quic_initial(
            QuicVersion::V1,
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[9, 8, 7, 6],
            &[],
            0,
            &[0x01],
            usize::MAX - 5,
        )
        .is_err()
    );

    // Nit 2 + Nit 3: >64-label DNS midsld + HTTP Host trailing dot normalization
    let deep_host = format!("{}sldlabel.com", "a.".repeat(70));
    let off = compute_mid_sld_offset(&deep_host, 0);
    assert_eq!(off, 140 + 4);
    let http_dot = parse_http_request(b"GET / HTTP/1.1\r\nHost: Example.COM.:80\r\n\r\n").unwrap();
    assert_eq!(http_dot.host, "example.com");
}

/* ========================================================================== */
/*  8. R3 Review Regression Tests (M1..M4, L1..L5)                            */
/* ========================================================================== */

#[test]
fn cache_r3_regressions_post_exhaustion_host_dominance_snapshot_sat_and_import_mru() {
    let clock = Arc::new(FakeClock::new(50_000));
    let catalog = ProfileCatalog::from_profiles(vec![
        preset_by_name("split").unwrap(),
        preset_by_name("tlsrec").unwrap(),
        preset_by_name("oob").unwrap(),
    ])
    .unwrap();

    // M1: Post-exhaustion historical non-winner must NOT get confidence=2 or cache_hit
    let cfg = AdaptiveCacheConfig {
        switch_fail_threshold: 1,
        min_switch_interval: Duration::from_secs(0),
        exhausted_backoff: Duration::from_secs(10),
        max_backoff: Duration::from_secs(60),
        require_non_raw: true,
        ..AdaptiveCacheConfig::default()
    };
    let cache = AdaptiveStrategyCache::with_clock(catalog.clone(), cfg, clock.clone()).unwrap();
    let target = TargetHint::host("exhausted.example", 443);
    cache.record_success(&target, "split", Duration::from_millis(20));
    assert!(matches!(
        cache.record_failure(&target, "split", FailureKind::Reset),
        RotationOutcome::RotateTo { .. }
    ));
    assert!(matches!(
        cache.record_failure(&target, "tlsrec", FailureKind::Reset),
        RotationOutcome::RotateTo { .. }
    ));
    assert!(matches!(
        cache.record_failure(&target, "oob", FailureKind::Reset),
        RotationOutcome::Exhausted { .. }
    ));
    clock.advance(Duration::from_secs(15)); // past backoff
    let hits_before = cache.metrics().snapshot().cache_hits;
    let post = cache.select_candidates(&target);
    assert!(!post.in_backoff);
    assert_ne!(
        post.confidence, 2,
        "post-exhaustion target must not report host confidence=2"
    );
    assert_eq!(cache.metrics().snapshot().cache_hits, hits_before);

    // M2: Exact host winner on `b.youtube.com` strictly dominates sibling `a.youtube.com`
    // winning on the same /24 subnet + domain + global
    let cache2 = AdaptiveStrategyCache::with_clock(
        catalog.clone(),
        AdaptiveCacheConfig {
            require_non_raw: true,
            ..AdaptiveCacheConfig::default()
        },
        clock.clone(),
    )
    .unwrap();
    let host_b = TargetHint::host_and_ip(
        "b.youtube.com",
        IpAddr::V4(Ipv4Addr::new(142, 250, 74, 11)),
        443,
    );
    let host_a = TargetHint::host_and_ip(
        "a.youtube.com",
        IpAddr::V4(Ipv4Addr::new(142, 250, 74, 10)),
        443,
    );
    cache2.record_success(&host_b, "tlsrec", Duration::from_millis(25));
    let _ = cache2.record_failure(&host_a, "tlsrec", FailureKind::Reset);
    for _ in 0..10 {
        cache2.record_success(&host_a, "split", Duration::from_millis(15));
    }
    let plan_b = cache2.select_candidates(&host_b);
    assert_eq!(plan_b.confidence, 2);
    assert_eq!(
        plan_b.candidates[0], "tlsrec",
        "exact host active winner must not be overridden by subnet/domain/global sibling winner"
    );

    // L3: snapshot() saturates u64 totals instead of overflowing on crafted import_json
    let max_json = format!(
        r#"{{
            "version": 1,
            "route_token": "default",
            "entries": [{{
                "key": "host:sat.test:443|r:default",
                "active_winner": null,
                "scores": {{
                    "split": {{"successes": {}, "failures": {}, "consec_failures": 0, "ewma_rtt_ms": 10.0, "last_failure": null}},
                    "tlsrec": {{"successes": {}, "failures": {}, "consec_failures": 0, "ewma_rtt_ms": 10.0, "last_failure": null}}
                }}
            }}]
        }}"#,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX
    );
    assert_eq!(cache2.import_json(&max_json).unwrap(), 1);
    let sat_snap = cache2.snapshot();
    let sat_entry = sat_snap
        .entries
        .iter()
        .find(|e| e.key == "host:sat.test:443|r:default")
        .unwrap();
    assert_eq!(sat_entry.successes, u64::MAX);
    assert_eq!(sat_entry.failures, u64::MAX);

    // L4: importing larger snapshot into smaller `max_entries` keeps hottest (MRU) entries
    let big_cache = AdaptiveStrategyCache::with_clock(
        catalog.clone(),
        AdaptiveCacheConfig {
            max_entries: 16,
            require_non_raw: true,
            ..AdaptiveCacheConfig::default()
        },
        clock.clone(),
    )
    .unwrap();
    let ip_old = TargetHint::ip(IpAddr::V4(Ipv4Addr::new(198, 51, 1, 1)), 443);
    let ip_mid = TargetHint::ip(IpAddr::V4(Ipv4Addr::new(198, 51, 2, 1)), 443);
    let ip_hot = TargetHint::ip(IpAddr::V4(Ipv4Addr::new(198, 51, 3, 1)), 443);
    big_cache.record_success(&ip_old, "split", Duration::from_millis(10));
    big_cache.record_success(&ip_mid, "tlsrec", Duration::from_millis(10));
    big_cache.record_success(&ip_hot, "oob", Duration::from_millis(10));
    let exported = big_cache.export_json().unwrap();

    let small_cache = AdaptiveStrategyCache::with_clock(
        catalog,
        AdaptiveCacheConfig {
            max_entries: 2,
            require_non_raw: true,
            ..AdaptiveCacheConfig::default()
        },
        clock,
    )
    .unwrap();
    assert_eq!(small_cache.import_json(&exported).unwrap(), 2);
    // Hottest entries (`global:443` and `subnet:198.51.3.0/24`) must be retained over oldest `198.51.1.0/24`
    assert_eq!(small_cache.select_candidates(&ip_hot).confidence, 2);
    assert_eq!(small_cache.select_candidates(&ip_hot).candidates[0], "oob");
    assert_ne!(small_cache.select_candidates(&ip_old).confidence, 2);
}

#[test]
fn tcp_http_quic_r3_regressions_mixed_crlf_frag_id_tlsrec_spec_order_and_reasm() {
    // M3a: mixed `\n\r\n` pipelined HTTP request must NOT be considered replayable
    let mixed_pipe =
        b"GET / HTTP/1.1\r\nHost: a.com\n\r\nPOST /transfer HTTP/1.1\r\nHost: a.com\r\n\r\n";
    assert!(!is_replayable_http_request(mixed_pipe, 4096));
    // M3b: dots-only Host header rejected
    assert!(parse_http_request(b"GET / HTTP/1.1\r\nHost: ...\r\n\r\n").is_err());

    // M4: concurrent/repeated `materialize_tcp_raw_ops` with `ipfrag` allocates distinct non-zero IDs
    let ch = build_fake_tls_client_hello("www.youtube.com", 0).unwrap();
    let frag_cfg = parse_tcp_strategy_spec("mode=split split_pos=midsld fooling=ipfrag").unwrap();
    let frag_plan = plan_tcp_desync(&ch, &frag_cfg).unwrap();
    let ctx4 = TcpRawContext {
        src: "192.168.90.10:50000".parse().unwrap(),
        dst: "142.250.74.14:443".parse().unwrap(),
        snd_nxt: 1000,
        rcv_nxt: 2000,
        rcv_win: 65_535,
        pmtu: 1500,
        hop_limit: 64,
        timestamp: None,
    };
    let ops_a = materialize_tcp_raw_ops(&frag_plan, &ctx4).unwrap();
    let ops_b = materialize_tcp_raw_ops(&frag_plan, &ctx4).unwrap();
    let id_a = match &ops_a[0] {
        awgm_desync::RawWireOp::Packet { bytes, .. } => u16::from_be_bytes([bytes[4], bytes[5]]),
        _ => panic!("expected packet"),
    };
    let id_b = match &ops_b[0] {
        awgm_desync::RawWireOp::Packet { bytes, .. } => u16::from_be_bytes([bytes[4], bytes[5]]),
        _ => panic!("expected packet"),
    };
    assert_ne!(id_a, 0);
    assert_ne!(id_b, 0);
    assert_ne!(
        id_a, id_b,
        "IPv4 fragment IDs must differ across invocations"
    );

    // L1: TlsRec with split_pos <= 5 falls back to byte 6 instead of silently skipping fragmentation
    let tlsrec_pos1 = parse_tcp_strategy_spec("mode=tlsrec split_pos=1").unwrap();
    let tlsrec_plan = plan_tcp_desync(&ch, &tlsrec_pos1).unwrap();
    assert!(
        scan_tls_records(&tlsrec_plan.transformed_payload).len() >= 2,
        "TlsRec with split_pos=1 must still fragment the TLS record"
    );

    // L2: parse_tcp_strategy_spec preserves tcp_seq/tcp_ack/tcp_ts regardless of fooling= position
    let spec_before = parse_tcp_strategy_spec(
        "mode=fake_split tcp_seq=-500 tcp_ack=-66000 tcp_ts=-1000 fooling=ts_up",
    )
    .unwrap();
    let spec_after = parse_tcp_strategy_spec(
        "mode=fake_split fooling=ts_up tcp_seq=-500 tcp_ack=-66000 tcp_ts=-1000",
    )
    .unwrap();
    assert_eq!(spec_before, spec_after);
    assert_eq!(spec_before.fooling.seq_offset, Some(-500));
    assert_eq!(spec_before.fooling.ack_offset, Some(-66_000));
    assert_eq!(spec_before.fooling.ts_offset, Some(-1000));
    assert!(spec_before.fooling.ts_first);

    // L5: overlapping QUIC CRYPTO frames overwriting length to larger value return `Ok(false)`
    let small_hs = build_fake_tls_handshake("a.ru", 0).unwrap();
    let inflated_hdr = [0x01u8, 0x00, 0x08, 0x00]; // ClientHello claiming 2048B body
    let mut plain = Vec::new();
    plain.push(0x06);
    write_varint(&mut plain, 0).unwrap();
    write_varint(&mut plain, small_hs.len() as u64).unwrap();
    plain.extend_from_slice(&small_hs);
    plain.push(0x06);
    write_varint(&mut plain, 0).unwrap();
    write_varint(&mut plain, inflated_hdr.len() as u64).unwrap();
    plain.extend_from_slice(&inflated_hdr);
    let pkt = seal_quic_initial(
        QuicVersion::V1,
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &[9, 8, 7, 6],
        &[],
        1,
        &plain,
        1200,
    )
    .unwrap();
    let dec = decrypt_quic_initial(&pkt).unwrap();
    let mut reasm = QuicCryptoReassembler::new();
    let ready = reasm.add_decrypted_initial(&dec).unwrap();
    assert_eq!(ready, reasm.is_complete());
    assert!(!ready);
}

/* ========================================================================== */
/*  9. R4 Review Regression Tests (M1..M3, L1..L3)                            */
/* ========================================================================== */

#[test]
fn cache_r4_regressions_winner_tier_and_tiny_max_entries() {
    let clock = Arc::new(FakeClock::new(80_000));
    let catalog = ProfileCatalog::from_profiles(vec![
        preset_by_name("split").unwrap(),
        preset_by_name("tlsrec").unwrap(),
        preset_by_name("oob").unwrap(),
    ])
    .unwrap();

    // M1: Exact `host:` active winner (low rate / slow RTT) must strictly beat a historical
    // non-winner on `host:` that is active winner on `subnet:` + `domain:` + `global:`
    let cache = AdaptiveStrategyCache::with_clock(
        catalog.clone(),
        AdaptiveCacheConfig {
            require_non_raw: true,
            ..AdaptiveCacheConfig::default()
        },
        clock.clone(),
    )
    .unwrap();
    let crafted = r#"{
        "version": 1,
        "route_token": "default",
        "entries": [
            {
                "key": "global:443|r:default",
                "active_winner": "split",
                "scores": {"split": {"successes": 50, "failures": 0, "consec_failures": 0, "ewma_rtt_ms": 5.0, "last_failure": null}}
            },
            {
                "key": "domain:youtube.com:443|r:default",
                "active_winner": "split",
                "scores": {"split": {"successes": 50, "failures": 0, "consec_failures": 0, "ewma_rtt_ms": 5.0, "last_failure": null}}
            },
            {
                "key": "subnet:142.250.74.0/24:443|r:default",
                "active_winner": "split",
                "scores": {"split": {"successes": 50, "failures": 0, "consec_failures": 0, "ewma_rtt_ms": 5.0, "last_failure": null}}
            },
            {
                "key": "host:b.youtube.com:443|r:default",
                "active_winner": "tlsrec",
                "scores": {
                    "split": {"successes": 50, "failures": 2, "consec_failures": 0, "ewma_rtt_ms": 5.0, "last_failure": null},
                    "tlsrec": {"successes": 1, "failures": 3, "consec_failures": 0, "ewma_rtt_ms": 1000.0, "last_failure": null}
                }
            }
        ]
    }"#;
    assert_eq!(cache.import_json(crafted).unwrap(), 4);
    let host_b = TargetHint::host_and_ip(
        "b.youtube.com",
        IpAddr::V4(Ipv4Addr::new(142, 250, 74, 11)),
        443,
    );
    let plan_b = cache.select_candidates(&host_b);
    assert_eq!(plan_b.confidence, 2);
    assert_eq!(
        plan_b.candidates[0], "tlsrec",
        "exact host active winner (tier 4) must outrank subnet+domain+global winner (tier 3)"
    );

    // M2: max_entries == 1 and max_entries == 2 on a 4-key target never evict `host:` mid-call
    let four_key_target = TargetHint::host_and_ip(
        "video.sub.youtube.com",
        IpAddr::V4(Ipv4Addr::new(142, 250, 74, 22)),
        443,
    );
    for max_entries in [1usize, 2usize] {
        let tiny_cfg = AdaptiveCacheConfig {
            max_entries,
            switch_fail_threshold: 1,
            min_switch_interval: Duration::from_secs(0),
            exhausted_backoff: Duration::from_secs(30),
            max_backoff: Duration::from_secs(120),
            require_non_raw: true,
            ..AdaptiveCacheConfig::default()
        };
        let tiny =
            AdaptiveStrategyCache::with_clock(catalog.clone(), tiny_cfg, clock.clone()).unwrap();
        tiny.record_success(&four_key_target, "tlsrec", Duration::from_millis(20));
        let sel = tiny.select_candidates(&four_key_target);
        assert_eq!(
            sel.confidence, 2,
            "max_entries={max_entries} must keep host:"
        );
        assert_eq!(sel.candidates[0], "tlsrec");

        // Exhaust all 3 strategies and verify primary key reaches Exhausted backoff
        assert!(matches!(
            tiny.record_failure(&four_key_target, "tlsrec", FailureKind::Reset),
            RotationOutcome::RotateTo { .. }
        ));
        assert!(matches!(
            tiny.record_failure(&four_key_target, "split", FailureKind::Reset),
            RotationOutcome::RotateTo { .. }
        ));
        assert_eq!(
            tiny.record_failure(&four_key_target, "oob", FailureKind::Reset),
            RotationOutcome::Exhausted {
                retry_after: Duration::from_secs(30)
            },
            "max_entries={max_entries} must reach Exhausted without evicting primary_key"
        );
    }
}

#[test]
fn wire_tcp_quic_r4_regressions_v4mapped_raw_tlsrec_validate_and_zero_frag_id() {
    let ch = build_fake_tls_client_hello("www.youtube.com", 0).unwrap();

    // M3: Dual-stack IPv4-mapped IPv6 and mixed V4/V4-mapped raw TCP synthesis emits valid IPv4
    let mapped_src: SocketAddr = "[::ffff:192.168.90.10]:50000".parse().unwrap();
    let mapped_dst: SocketAddr = "[::ffff:142.250.74.14]:443".parse().unwrap();
    let plain_dst: SocketAddr = "142.250.74.14:443".parse().unwrap();
    let fake_cfg = preset_by_name("fake_split").unwrap().tcp.unwrap();
    let fake_plan = plan_tcp_desync(&ch, &fake_cfg).unwrap();
    for (src, dst) in [(mapped_src, mapped_dst), (mapped_src, plain_dst)] {
        let ctx = TcpRawContext {
            src,
            dst,
            snd_nxt: 10_000,
            rcv_nxt: 20_000,
            rcv_win: 65_535,
            pmtu: 1500,
            hop_limit: 64,
            timestamp: None,
        };
        let ops = materialize_tcp_raw_ops(&fake_plan, &ctx).unwrap();
        assert!(!ops.is_empty());
        for op in &ops {
            if let awgm_desync::RawWireOp::Packet { bytes, dst: op_dst } = op {
                assert_eq!(bytes[0], 0x45, "v4-mapped address must produce IPv4 header");
                assert_eq!(*op_dst, plain_dst);
                assert_eq!(inet_checksum(&bytes[..20], 0), 0);
            }
        }
    }

    // L1: TlsRec honors segment_order + seqovl and matches DesyncProfile::requires_raw();
    // TcpDesyncMode::None always reports requires_raw() == false.
    let tlsrec_rev = parse_tcp_strategy_spec("mode=tlsrec order=reverse seqovl=16").unwrap();
    let tlsrec_prof = awgm_desync::DesyncProfile::tcp("tlsrec_rev", "test", tlsrec_rev.clone());
    assert!(tlsrec_prof.requires_raw());
    let tlsrec_plan = plan_tcp_desync(&ch, &tlsrec_rev).unwrap();
    assert!(tlsrec_plan.requires_raw);
    let segs: Vec<(usize, usize)> = tlsrec_plan
        .actions
        .iter()
        .filter_map(|a| match a {
            TcpPlanAction::RealSegment {
                seq_offset,
                seqovl_prefix_len,
                ..
            } => Some((*seq_offset, *seqovl_prefix_len)),
            _ => None,
        })
        .collect();
    assert!(segs.len() >= 2);
    assert!(
        segs[0].0 > segs[1].0,
        "TlsRec order=reverse must reverse segments"
    );
    assert_eq!(segs.last().unwrap(), &(0, 16));

    let none_with_extras = parse_tcp_strategy_spec("mode=none order=reverse seqovl=16").unwrap();
    let none_prof = awgm_desync::DesyncProfile::tcp("none_x", "test", none_with_extras.clone());
    assert!(!none_prof.requires_raw());
    assert!(
        !plan_tcp_desync(&ch, &none_with_extras)
            .unwrap()
            .requires_raw
    );

    // L2: validate() rejects invalid fake_sni / decoy_sni and QUIC MTU > 65535
    assert!(parse_tcp_strategy_spec("mode=fake fake_sni=-bad..host").is_err());
    assert!(
        QuicDesyncConfig {
            decoy_sni: "bad\r\nhost".into(),
            ..QuicDesyncConfig::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        QuicDesyncConfig {
            mtu: 70_000,
            ..QuicDesyncConfig::default()
        }
        .validate()
        .is_err()
    );

    // L3: fragment_ip_packet coerces zero low-16-bit IPv4 frag_id to non-zero 1
    let sp = TcpSegmentParams {
        src: "10.0.0.2:54321".parse().unwrap(),
        dst: "93.184.216.34:443".parse().unwrap(),
        seq: 1,
        ack: 1,
        window: 65_535,
        ttl: 64,
        ip_id: 0,
        tcp_flags: 0x18,
        flags_set: 0,
        flags_unset: 0,
        data_no_ack: false,
        urgent: false,
        corrupt_checksum: false,
        timestamp: None,
        ts_first: false,
        md5_sig: None,
        ipv6_ext: Ipv6ExtHeader::None,
        payload: &[0x41u8; 64],
    };
    let pkt = build_tcp_packet(&sp).unwrap();
    for bad_id in [0u32, 65_536u32] {
        let frags = fragment_ip_packet(&pkt, 24, bad_id).unwrap();
        assert!(frags.len() >= 3);
        for f in &frags {
            assert_eq!(
                u16::from_be_bytes([f[4], f[5]]),
                1,
                "zero low-16-bit IPv4 frag_id must coerce to 1"
            );
        }
    }
}

#[test]
fn tcp_r5_regressions_fake_mode_unsplit_between_and_oob_single_segment_order() {
    let ch = build_fake_tls_client_hello("www.youtube.com", 0).unwrap();

    // M1: `preset_by_name("fake")` and `mode=fake` keep the real TLS ClientHello as a single
    // unsplit RealSegment following the fake segment(s).
    for cfg in [
        preset_by_name("fake").unwrap().tcp.unwrap(),
        parse_tcp_strategy_spec("mode=fake ttl=3").unwrap(),
    ] {
        let plan = plan_tcp_desync(&ch, &cfg).unwrap();
        let real_segs: Vec<&[u8]> = plan
            .actions
            .iter()
            .filter_map(|a| match a {
                TcpPlanAction::RealSegment { data, .. } => Some(data.as_slice()),
                _ => None,
            })
            .collect();
        assert_eq!(real_segs.len(), 1, "Fake mode must not split real payload");
        assert_eq!(real_segs[0], ch.as_slice());
        assert!(matches!(plan.actions[0], TcpPlanAction::FakeSegment { .. }));
    }

    // L1a: 1-segment FakePlacement::Between emits fake + fake_delay BEFORE the sole RealSegment.
    let between_1seg = TcpDesyncConfig {
        mode: TcpDesyncMode::Fake,
        fake_placement: FakePlacement::Between,
        fake_ttl: Some(3),
        fake_delay_ms: 5,
        repeats: 1,
        ..TcpDesyncConfig::default()
    };
    let bplan = plan_tcp_desync(&ch, &between_1seg).unwrap();
    assert_eq!(bplan.actions.len(), 3);
    assert!(matches!(
        bplan.actions[0],
        TcpPlanAction::FakeSegment { .. }
    ));
    assert_eq!(
        bplan.actions[1],
        TcpPlanAction::Delay(Duration::from_millis(5))
    );
    assert!(matches!(
        bplan.actions[2],
        TcpPlanAction::RealSegment { .. }
    ));

    // L1b: 1-segment Oob emits OobByte + Delay(fake_delay_ms) BEFORE the sole RealSegment.
    let oob_1seg = TcpDesyncConfig {
        mode: TcpDesyncMode::Oob,
        fake_delay_ms: 7,
        ..TcpDesyncConfig::default()
    };
    let oplan = plan_tcp_desync(&[0x41], &oob_1seg).unwrap();
    assert_eq!(oplan.actions.len(), 3);
    assert!(matches!(oplan.actions[0], TcpPlanAction::OobByte { .. }));
    assert_eq!(
        oplan.actions[1],
        TcpPlanAction::Delay(Duration::from_millis(7))
    );
    assert!(matches!(
        oplan.actions[2],
        TcpPlanAction::RealSegment { .. }
    ));

    // Nit: PerSegment places delay_ms before the next fake rather than back-to-back with fake_delay_ms.
    let per_seg = TcpDesyncConfig {
        mode: TcpDesyncMode::FakeSplit,
        split_markers: parse_split_markers("midsld").unwrap(),
        fake_placement: FakePlacement::PerSegment,
        fake_ttl: Some(3),
        delay_ms: 4,
        fake_delay_ms: 6,
        repeats: 1,
        ..TcpDesyncConfig::default()
    };
    let pplan = plan_tcp_desync(&ch, &per_seg).unwrap();
    // Expected: Fake0, Delay(6), Real0, Delay(4), Fake1, Delay(6), Real1
    assert_eq!(pplan.actions.len(), 7);
    assert!(matches!(
        pplan.actions[0],
        TcpPlanAction::FakeSegment { .. }
    ));
    assert_eq!(
        pplan.actions[1],
        TcpPlanAction::Delay(Duration::from_millis(6))
    );
    assert!(matches!(
        pplan.actions[2],
        TcpPlanAction::RealSegment { .. }
    ));
    assert_eq!(
        pplan.actions[3],
        TcpPlanAction::Delay(Duration::from_millis(4))
    );
    assert!(matches!(
        pplan.actions[4],
        TcpPlanAction::FakeSegment { .. }
    ));
    assert_eq!(
        pplan.actions[5],
        TcpPlanAction::Delay(Duration::from_millis(6))
    );
    assert!(matches!(
        pplan.actions[6],
        TcpPlanAction::RealSegment { .. }
    ));

    // Final-verifier L1: delay_ms honored at segment boundary i == 1 for Oob, Between, BeforeBetween
    let oob_delay = parse_tcp_strategy_spec("preset=oob delay_ms=10").unwrap();
    let od_plan = plan_tcp_desync(&ch, &oob_delay).unwrap();
    assert!(
        od_plan
            .actions
            .contains(&TcpPlanAction::Delay(Duration::from_millis(10)))
    );
    let between_delay = parse_tcp_strategy_spec(
        "mode=fake_split split_pos=midsld fake_placement=between delay_ms=9",
    )
    .unwrap();
    let bd_plan = plan_tcp_desync(&ch, &between_delay).unwrap();
    assert_eq!(
        bd_plan.actions[1],
        TcpPlanAction::Delay(Duration::from_millis(9))
    );
    let bb_delay = parse_tcp_strategy_spec(
        "mode=fake_split split_pos=midsld fake_placement=before_between delay_ms=8",
    )
    .unwrap();
    let bbd_plan = plan_tcp_desync(&ch, &bb_delay).unwrap();
    assert_eq!(
        bbd_plan.actions[2],
        TcpPlanAction::Delay(Duration::from_millis(8))
    );

    // Final-verifier L2: Oob with fooling marks requires_raw and enforces plan-level badseq guard
    let oob_tsup = parse_tcp_strategy_spec("mode=oob fooling=ts_up").unwrap();
    let oob_prof = awgm_desync::DesyncProfile::tcp("oob_tsup", "test", oob_tsup.clone());
    assert!(oob_prof.requires_raw());
    let ot_plan = plan_tcp_desync(&ch, &oob_tsup).unwrap();
    assert!(ot_plan.requires_raw);
    let oob_action = ot_plan
        .actions
        .iter()
        .find_map(|a| match a {
            TcpPlanAction::OobByte { fooling, .. } => Some(fooling),
            _ => None,
        })
        .expect("OobByte present");
    assert!(oob_action.badseq && oob_action.ts_first);
}

/* ========================================================================== */
/*  10. Background Learner, desyncFallback, DesyncTcpDialer & DesyncUdpSession*/
/* ========================================================================== */

#[test]
fn token_bucket_and_learner_queue_dedup_fallback_and_card_snapshot() {
    use awgm_desync::{
        BackgroundLearner, FlowVia, LearnerConfig, ProfileProtocol, SubmitStatus, TokenBucket,
    };

    // 1. Deterministic TokenBucket burst + refill + remainder math
    let mut bucket = TokenBucket::new(2, Duration::from_millis(1000), 10_000);
    assert_eq!(bucket.take(10_000), 0); // burst 1
    assert_eq!(bucket.take(10_000), 0); // burst 2
    assert_eq!(bucket.take(10_000), 1000); // empty, must wait 1000ms
    assert_eq!(bucket.take(10_400), 600); // 400ms elapsed -> 600ms left
    assert_eq!(bucket.take(11_000), 0); // 1000ms elapsed -> 1 token refilled
    assert_eq!(bucket.take(11_000), 1000);
    bucket.reset(12_000);
    assert_eq!(bucket.take(12_000), 0);

    // 2. Learner queue deduplication, capacity cap, fallback_while_learning & fallback_down
    let clock = Arc::new(FakeClock::new(50_000));
    let tcp_cat = ProfileCatalog::socket_safe_tcp();
    let tcp_cache = Arc::new(
        AdaptiveStrategyCache::with_clock(
            tcp_cat,
            AdaptiveCacheConfig {
                require_non_raw: true,
                ..AdaptiveCacheConfig::default()
            },
            clock.clone(),
        )
        .unwrap(),
    );
    let lcfg = LearnerConfig {
        workers: 2,
        queue_cap: 2,
        fallback_target: Some("vless-main".into()),
        fallback_while_learning: true,
        ..LearnerConfig::default()
    };
    let learner = BackgroundLearner::with_clock(tcp_cache.clone(), None, lcfg, clock).unwrap();
    assert!(learner.fallback_status().up);
    assert_eq!(
        learner.fallback_status().target.as_deref(),
        Some("vless-main")
    );

    let dst: SocketAddr = "142.250.74.14:443".parse().unwrap();
    let t1 = TargetHint::host("cold1.example", 443);
    let t2 = TargetHint::host("cold2.example", 443);
    let t3 = TargetHint::host("cold3.example", 443);

    // Cold target routes immediately via Fallback and auto-enqueues background learn job
    let dec1 = learner.route_decision(ProfileProtocol::Tcp, &t1, Some(dst), None);
    assert_eq!(dec1.via, FlowVia::Fallback);
    assert!(dec1.learning);

    // Duplicate submit is deduplicated; 2nd unique target fits; 3rd hits QueueFull (cap=2)
    assert_eq!(
        learner.submit(ProfileProtocol::Tcp, t1.clone(), dst, None),
        SubmitStatus::AlreadyQueuedOrRunning
    );
    assert_eq!(
        learner.submit(ProfileProtocol::Tcp, t2, dst, None),
        SubmitStatus::Enqueued
    );
    assert_eq!(
        learner.submit(ProfileProtocol::Tcp, t3, dst, None),
        SubmitStatus::QueueFull
    );
    assert_eq!(
        learner.submit(ProfileProtocol::Quic, t1.clone(), dst, None),
        SubmitStatus::UnsupportedProtocol
    );

    // Card snapshot shows queued learning targets and fallback status
    let card = learner.card_snapshot(32);
    assert_eq!(card.queued_jobs, 2);
    assert!(card.fallback.up);
    assert!(
        card.rows
            .iter()
            .any(|r| r.key == "cold1.example:443" && r.learning && r.via == FlowVia::Fallback)
    );

    // When fallback goes down, route_decision switches back to Desync so traffic isn't blackholed
    learner.mark_fallback_down();
    assert!(!learner.fallback_status().up);
    let dec_down = learner.route_decision(ProfileProtocol::Tcp, &t1, Some(dst), None);
    assert_eq!(dec_down.via, FlowVia::Desync);

    // Route token switch advances epoch and clears queue cleanly
    let old_epoch = learner.epoch();
    assert!(learner.set_route_token("eth4-wan2"));
    assert_eq!(learner.epoch(), old_epoch + 1);
    assert_eq!(learner.card_snapshot(16).queued_jobs, 0);
}

#[tokio::test]
async fn background_learner_workers_promote_backoff_and_drop_stale_epoch() {
    use awgm_desync::{
        BackgroundLearner, DesyncProfile, FlowVia, LearnerConfig, ProbeFuture, ProfileProtocol,
        StrategyProber, SubmitStatus,
    };

    struct MockProber {
        entered: Arc<tokio::sync::Notify>,
        gate: Arc<tokio::sync::Notify>,
        pause_host: String,
    }

    impl StrategyProber for MockProber {
        fn probe<'a>(
            &'a self,
            _protocol: ProfileProtocol,
            _dst: SocketAddr,
            target: &'a TargetHint,
            profile: &'a DesyncProfile,
            _probe_payload: Option<&'a [u8]>,
            _timeout: Duration,
        ) -> ProbeFuture<'a> {
            Box::pin(async move {
                let host = target.host.as_deref().unwrap_or("");
                if host == self.pause_host {
                    let wait = self.gate.notified();
                    tokio::pin!(wait);
                    wait.as_mut().enable();
                    self.entered.notify_one();
                    wait.await;
                    return Ok(Duration::from_millis(15));
                }
                if host == "good.example" && profile.id == "tlsrec" {
                    return Ok(Duration::from_millis(18));
                }
                Err(FailureKind::Reset)
            })
        }
    }

    let clock = Arc::new(FakeClock::new(100_000));
    let catalog = ProfileCatalog::from_profiles(vec![
        preset_by_name("none").unwrap(),
        preset_by_name("tlsrec").unwrap(),
    ])
    .unwrap();
    let tcp_cache = Arc::new(
        AdaptiveStrategyCache::with_clock(
            catalog,
            AdaptiveCacheConfig {
                require_non_raw: true,
                ..AdaptiveCacheConfig::default()
            },
            clock.clone(),
        )
        .unwrap(),
    );
    let lcfg = LearnerConfig {
        workers: 2,
        queue_cap: 16,
        token_burst: 16,
        token_refill_interval: Duration::from_millis(10),
        base_backoff: Duration::from_secs(60),
        max_backoff: Duration::from_secs(600),
        fallback_target: Some("vless-backup".into()),
        fallback_while_learning: true,
        probe_timeout: Duration::from_secs(1),
        ..LearnerConfig::default()
    };
    let learner = BackgroundLearner::with_clock(tcp_cache.clone(), None, lcfg, clock).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(tokio::sync::Notify::new());
    let prober = Arc::new(MockProber {
        entered: Arc::clone(&entered),
        gate: Arc::clone(&gate),
        pause_host: "stale.example".into(),
    });
    learner.start(prober);

    let dst: SocketAddr = "198.51.100.10:443".parse().unwrap();
    let good = TargetHint::host("good.example", 443);
    let blocked = TargetHint::host("blocked.example", 443);

    // Cold targets initially route via Fallback while workers learn in background
    assert_eq!(
        learner
            .route_decision(ProfileProtocol::Tcp, &good, Some(dst), None)
            .via,
        FlowVia::Fallback
    );
    assert_eq!(
        learner
            .route_decision(ProfileProtocol::Tcp, &blocked, Some(dst), None)
            .via,
        FlowVia::Fallback
    );

    // Wait briefly for workers to complete both jobs
    for _ in 0..50 {
        let m = learner.metrics().snapshot();
        if m.jobs_completed_ok >= 1 && m.jobs_completed_failed >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // `good.example` promoted to Desync with confirmed winner `tlsrec`!
    let good_dec = learner.route_decision(ProfileProtocol::Tcp, &good, Some(dst), None);
    assert_eq!(good_dec.via, FlowVia::Desync);
    assert_eq!(good_dec.confidence, 2);
    assert_eq!(good_dec.candidates[0], "tlsrec");

    // `blocked.example` failed all candidates -> in learner backoff, stays on Fallback
    let blocked_dec = learner.route_decision(ProfileProtocol::Tcp, &blocked, Some(dst), None);
    assert_eq!(blocked_dec.via, FlowVia::Fallback);
    assert!(!blocked_dec.learning);
    assert!(blocked_dec.retry_after_ms > 0);
    assert!(matches!(
        learner.submit(ProfileProtocol::Tcp, blocked, dst, None),
        SubmitStatus::InBackoff { .. }
    ));

    // Change log recorded the transitions
    let (changes, overflow) = learner.take_changes(32);
    assert!(!overflow);
    assert!(changes.iter().any(|c| c.host == "good.example"
        && c.via == FlowVia::Desync
        && c.active_winner.as_deref() == Some("tlsrec")));

    // Stale-epoch race (deterministic via `entered` barrier): start probing `stale.example`,
    // wait until worker is parked inside `probe`, switch WAN route token -> in-flight probe is
    // cancelled immediately even without releasing `gate`, and never pollutes the new WAN route!
    let stale = TargetHint::host("stale.example", 443);
    let wait_entered = entered.notified();
    tokio::pin!(wait_entered);
    wait_entered.as_mut().enable();
    assert_eq!(
        learner.submit(ProfileProtocol::Tcp, stale.clone(), dst, None),
        SubmitStatus::Enqueued
    );
    tokio::time::timeout(Duration::from_secs(2), wait_entered)
        .await
        .expect("worker entered stale probe");
    assert!(learner.set_route_token("wan-new"));
    for _ in 0..50 {
        if learner.metrics().snapshot().jobs_stale_epoch_dropped >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(learner.metrics().snapshot().jobs_stale_epoch_dropped >= 1);
    assert_eq!(
        tcp_cache.select_candidates(&stale).confidence,
        0,
        "stale-epoch worker result must never pollute the new WAN route cache"
    );
    // M3: `card_snapshot` must NOT show stale `good.example` entries from previous WAN route!
    let new_wan_card = learner.card_snapshot(32);
    assert_eq!(new_wan_card.route_token, "wan-new");
    assert!(
        !new_wan_card
            .rows
            .iter()
            .any(|r| r.key.starts_with("good.example:")),
        "old WAN route entries must be filtered out of card_snapshot"
    );

    // M2: stop -> start -> stop generation isolation must never deadlock
    learner.stop().await;
    learner.start(Arc::new(MockProber {
        entered: Arc::new(tokio::sync::Notify::new()),
        gate: Arc::new(tokio::sync::Notify::new()),
        pause_host: "never.example".into(),
    }));
    learner.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn desync_tcp_dialer_redial_dpi_redirect_fallback_early_data_and_clean_fin() {
    use awgm_desync::{
        BackgroundLearner, CloseReason, DesyncDialerConfig, DesyncTcpDialer, FallbackConnectFuture,
        FallbackStream, FallbackTcpConnector, FlowVia, LearnerConfig, relay_tcp_bidirectional,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct LoopbackFallback {
        fallback_addr: SocketAddr,
    }

    impl FallbackTcpConnector for LoopbackFallback {
        fn connect_fallback<'a>(
            &'a self,
            _dst: SocketAddr,
            _target: &'a TargetHint,
            initial_payload: &'a [u8],
            timeout: Duration,
        ) -> FallbackConnectFuture<'a> {
            Box::pin(async move {
                let mut stream =
                    tokio::time::timeout(timeout, TcpStream::connect(self.fallback_addr))
                        .await
                        .map_err(|_| {
                            awgm_desync::DesyncError::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "fallback connect timeout",
                            ))
                        })??;
                stream.write_all(initial_payload).await?;
                Ok(FallbackStream {
                    stream,
                    initial_server_bytes: Vec::new(),
                })
            })
        }
    }

    let ch = build_fake_tls_client_hello("video.youtube.com", 0).unwrap();
    let plain_len = ch.len();
    let frag_len = ch.len() + 5;

    // 1. Live `redial`: Attempt 1 (`none`) receives ISP HTTP 302 redirect on TLS port -> rejected!
    //    Attempt 2 (`tlsrec`) receives valid TLS ServerHello (0x16 0x03 0x03 ...) + clean EOF!
    let dpi_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dpi_addr = dpi_listener.local_addr().unwrap();
    let dpi_srv = tokio::spawn(async move {
        // Connection 1: single unfragmented TLS record -> inject ISP HTTP 302 block page
        let (mut c1, _) = dpi_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 2048];
        c1.read_exact(&mut buf[..plain_len]).await.unwrap();
        assert_eq!(scan_tls_records(&buf[..plain_len]).len(), 1);
        c1.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://block.isp/\r\n\r\n")
            .await
            .unwrap();
        drop(c1);

        // Connection 2: fragmented TLS records -> reply valid TLS ServerHello + app data + clean FIN
        let (mut c2, _) = dpi_listener.accept().await.unwrap();
        c2.read_exact(&mut buf[..frag_len]).await.unwrap();
        assert!(scan_tls_records(&buf[..frag_len]).len() >= 2);
        c2.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, b'S', b'H', b'O', b'K'])
            .await
            .unwrap();
        let mut tail = [0u8; 4];
        c2.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"PING");
        c2.write_all(b"PONG").await.unwrap();
        c2.shutdown().await.unwrap();
    });

    let catalog = ProfileCatalog::from_profiles(vec![
        preset_by_name("none").unwrap(),
        preset_by_name("tlsrec").unwrap(),
    ])
    .unwrap();
    let cache = Arc::new(
        AdaptiveStrategyCache::new(
            catalog.clone(),
            AdaptiveCacheConfig {
                require_non_raw: true,
                ..AdaptiveCacheConfig::default()
            },
        )
        .unwrap(),
    );
    let dialer_cfg = DesyncDialerConfig {
        connect_timeout: Duration::from_secs(2),
        send_timeout: Duration::from_secs(1),
        first_response_timeout: Duration::from_secs(1),
        client_hello_timeout: Duration::from_secs(2),
        max_redials: 4,
        verify_tls_reply: true,
        ..DesyncDialerConfig::default()
    };
    let dialer = DesyncTcpDialer::new(cache.clone(), None, None, dialer_cfg.clone()).unwrap();

    // Accept through a real local client TCP pair (`accept_and_dial_client_stream` + `relay_tcp_bidirectional`)
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let ch_client = ch.clone();
    let client_task = tokio::spawn(async move {
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&ch_client).await.unwrap();
        let mut sh = [0u8; 9];
        s.read_exact(&mut sh).await.unwrap();
        assert_eq!(&sh, &[0x16, 0x03, 0x03, 0x00, 0x04, b'S', b'H', b'O', b'K']);
        s.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        s.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG");
        s.shutdown().await.unwrap();
    });

    let (mut client_side, _) = proxy_listener.accept().await.unwrap();
    let (conn, captured) = dialer
        .accept_and_dial_client_stream(
            &mut client_side,
            dpi_addr,
            TargetHint::ip(dpi_addr.ip(), dpi_addr.port()),
        )
        .await
        .unwrap();
    assert_eq!(captured, ch.len());
    assert_eq!(conn.via, FlowVia::Desync);
    assert_eq!(conn.profile_id.as_deref(), Some("tlsrec"));
    assert_eq!(conn.attempts, 2);
    assert_eq!(conn.initial_server_bytes_flushed, 9);

    let stats = relay_tcp_bidirectional(
        client_side,
        conn.stream,
        conn.initial_server_bytes_flushed,
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(stats.close_reason, CloseReason::CleanEof);
    assert_eq!(stats.client_to_upstream, 4);
    assert_eq!(stats.upstream_to_client, 4);
    client_task.await.unwrap();
    dpi_srv.await.unwrap();

    // Confirmed winner `tlsrec` cached under auto-extracted SNI `video.youtube.com` (host-only key)!
    let cached_plan =
        cache.select_candidates(&TargetHint::host("video.youtube.com", dpi_addr.port()));
    assert_eq!(cached_plan.confidence, 2);
    assert_eq!(cached_plan.candidates[0], "tlsrec");

    // 2. Same-turn `desyncFallback` rescue when all direct desync attempts get dropped by DPI
    let blackhole_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole_listener.local_addr().unwrap();
    let bh_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (conn, _) = blackhole_listener.accept().await.unwrap();
            drop(conn); // immediate EOF / DPI cut on every direct strategy
        }
    });
    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let fb_srv = tokio::spawn(async move {
        let (mut c, _) = fb_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 2048];
        c.read_exact(&mut buf[..plain_len]).await.unwrap();
        c.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, b'F', b'B'])
            .await
            .unwrap();
    });

    let cache_fb = Arc::new(
        AdaptiveStrategyCache::new(
            catalog,
            AdaptiveCacheConfig {
                require_non_raw: true,
                ..AdaptiveCacheConfig::default()
            },
        )
        .unwrap(),
    );
    let learner_fb = Arc::new(
        BackgroundLearner::new(
            cache_fb.clone(),
            None,
            LearnerConfig {
                fallback_target: Some("vless-1".into()),
                fallback_while_learning: false,
                ..LearnerConfig::default()
            },
        )
        .unwrap(),
    );
    let fb_conn: Arc<dyn FallbackTcpConnector> = Arc::new(LoopbackFallback {
        fallback_addr: fb_addr,
    });
    let dialer_fb =
        DesyncTcpDialer::new(cache_fb, Some(learner_fb), Some(fb_conn), dialer_cfg).unwrap();

    let mut rescued = dialer_fb
        .dial_with_payload(
            blackhole_addr,
            TargetHint::host("hard-blocked.example", blackhole_addr.port()),
            &ch,
        )
        .await
        .unwrap();
    assert_eq!(rescued.via, FlowVia::Fallback);
    assert_eq!(rescued.attempts, 2);
    let mut fb_reply = [0u8; 7];
    rescued.stream.read_exact(&mut fb_reply).await.unwrap();
    assert_eq!(&fb_reply, &[0x16, 0x03, 0x03, 0x00, 0x02, b'F', b'B']);
    bh_srv.await.unwrap();
    fb_srv.await.unwrap();

    // 3. Non-replayable TLS `early_data` (0x002a) executes strictly single-shot (never replayed!)
    let early_ch = make_tls_with_extra_ext("early.example", 0x002a, &[]);
    let ed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ed_addr = ed_listener.local_addr().unwrap();
    let ed_srv = tokio::spawn(async move {
        let (mut c, _) = ed_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).await.unwrap();
        assert!(!buf.is_empty());
    });
    let ed_conn = dialer
        .dial_with_payload(
            ed_addr,
            TargetHint::host("early.example", ed_addr.port()),
            &early_ch,
        )
        .await
        .unwrap();
    assert_eq!(ed_conn.attempts, 1);
    assert_eq!(ed_conn.via, FlowVia::Desync);
    drop(ed_conn);
    ed_srv.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn desync_udp_session_pq_quic_and_tokio_strategy_prober_loopback() {
    use awgm_desync::{
        BackgroundLearner, DesyncUdpSession, FlowVia, LearnerConfig, ProfileProtocol,
        TokioStrategyProber, UdpIngressAction,
    };
    use tokio::net::UdpSocket;

    // Spin up a loopback UDP responder simulating a real QUIC server: ONLY replies when it
    // receives a complete, valid QUIC Initial carrying SNI `pq.youtube.com` with split CRYPTO frames!
    let udp_srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = udp_srv_sock.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        for _ in 0..8 {
            if let Ok(Ok((n, peer))) =
                tokio::time::timeout(Duration::from_secs(2), udp_srv_sock.recv_from(&mut buf)).await
                && n > 0
                && let Ok(dec) = decrypt_quic_initial(&buf[..n])
                && let Ok(ch) = parse_quic_initial_sni(&buf[..n])
                && ch.sni.as_ref().is_some_and(|s| s.host == "pq.youtube.com")
                && dec.crypto_frames.len() >= 2
            {
                let _ = udp_srv_sock
                    .send_to(b"\xc0QUIC_SERVER_INITIAL_OK", peer)
                    .await;
            }
        }
    });

    let tcp_cache = Arc::new(
        AdaptiveStrategyCache::new(
            ProfileCatalog::socket_safe_tcp(),
            AdaptiveCacheConfig {
                require_non_raw: true,
                ..AdaptiveCacheConfig::default()
            },
        )
        .unwrap(),
    );
    let quic_cache = Arc::new(
        AdaptiveStrategyCache::new(
            ProfileCatalog::from_profiles(vec![
                golden_quic_profile(13).unwrap(), // split sni+1
                golden_quic_profile(11).unwrap(), // pad +64B
            ])
            .unwrap(),
            AdaptiveCacheConfig::default(),
        )
        .unwrap(),
    );
    let learner = Arc::new(
        BackgroundLearner::new(
            tcp_cache,
            Some(quic_cache.clone()),
            LearnerConfig {
                workers: 1,
                token_burst: 8,
                token_refill_interval: Duration::from_millis(10),
                fallback_target: Some("hy2-fallback".into()),
                fallback_while_learning: true,
                probe_timeout: Duration::from_secs(1),
                ..LearnerConfig::default()
            },
        )
        .unwrap(),
    );
    learner.start(Arc::new(TokioStrategyProber::default()));

    // Build a 2-packet PQ QUIC Initial flight for `pq.youtube.com`
    let pq_hs = build_fake_tls_handshake("pq.youtube.com", 1600).unwrap();
    let mid = pq_hs.len() / 2;
    let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let scid = [0xaa, 0xbb, 0xcc, 0xdd];
    let mut p1_plain = vec![0x06];
    write_varint(&mut p1_plain, 0).unwrap();
    write_varint(&mut p1_plain, mid as u64).unwrap();
    p1_plain.extend_from_slice(&pq_hs[..mid]);
    let mut p2_plain = vec![0x06];
    write_varint(&mut p2_plain, mid as u64).unwrap();
    write_varint(&mut p2_plain, (pq_hs.len() - mid) as u64).unwrap();
    p2_plain.extend_from_slice(&pq_hs[mid..]);
    let pkt1 = seal_quic_initial(QuicVersion::V1, &dcid, &scid, &[], 0, &p1_plain, 1200).unwrap();
    let pkt2 = seal_quic_initial(QuicVersion::V1, &dcid, &scid, &[], 1, &p2_plain, 1200).unwrap();

    // First session on cold domain: pkt1 Held, pkt2 extracts SNI `pq.youtube.com`, routes via
    // Fallback while background TokioStrategyProber probes loopback UDP server!
    let mut sess1 = DesyncUdpSession::new(
        srv_addr,
        TargetHint::ip(srv_addr.ip(), srv_addr.port()),
        quic_cache.clone(),
        Some(learner.clone()),
    );
    assert_eq!(
        sess1.feed_client_datagram(&pkt1).unwrap(),
        UdpIngressAction::Hold
    );
    match sess1.feed_client_datagram(&pkt2).unwrap() {
        UdpIngressAction::SendFallback {
            datagrams,
            learning,
            ..
        } => {
            assert_eq!(datagrams.len(), 2);
            assert!(learning);
        }
        other => panic!("expected SendFallback while cold learning, got {other:?}"),
    }
    assert_eq!(sess1.target().host.as_deref(), Some("pq.youtube.com"));

    // Wait for TokioStrategyProber background worker to confirm a working QUIC profile
    for _ in 0..100 {
        if learner.metrics().snapshot().jobs_completed_ok >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(learner.metrics().snapshot().jobs_completed_ok >= 1);

    // Second session now routes directly via Desync with confirmed QUIC profile!
    let mut sess2 = DesyncUdpSession::new(
        srv_addr,
        TargetHint::ip(srv_addr.ip(), srv_addr.port()),
        quic_cache.clone(),
        Some(learner.clone()),
    );
    assert_eq!(
        sess2.feed_client_datagram(&pkt1).unwrap(),
        UdpIngressAction::Hold
    );
    match sess2.feed_client_datagram(&pkt2).unwrap() {
        UdpIngressAction::SendDesync { plan, profile_id } => {
            assert_eq!(profile_id, "quic-13");
            assert_eq!(plan.datagrams.len(), 2);
        }
        other => panic!("expected SendDesync after learning, got {other:?}"),
    }
    assert_eq!(sess2.selected_via(), FlowVia::Desync);
    sess2.record_server_reply();

    let card = learner.card_snapshot(16);
    assert!(card.rows.iter().any(|r| r.protocol == ProfileProtocol::Quic
        && r.via == FlowVia::Desync
        && r.active_winner.as_deref() == Some("quic-13")));

    learner.stop().await;
    srv_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn learner_dialer_r1_regressions_relay_workers_raw_filter_multirec_and_idempotency() {
    use awgm_desync::{
        BackgroundLearner, CloseReason, DesyncDialerConfig, DesyncProfile, DesyncTcpDialer,
        DesyncUdpSession, FlowVia, LearnerConfig, ProbeFuture, ProfileProtocol, StrategyProber,
        SubmitStatus, TokenBucket, UdpIngressAction, relay_tcp_bidirectional,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // L3: TokenBucket::take never moves `last_ms` backwards to mint extra tokens
    let mut tb = TokenBucket::new(1, Duration::from_millis(1000), 10_000);
    assert_eq!(tb.take(10_000), 0);
    assert_eq!(tb.take(5_000), 1000); // out-of-order past timestamp must not rewind last_ms
    assert_eq!(tb.take(10_500), 500); // only 500ms elapsed since 10_000, not 5500ms!

    // H1a: Unidirectional download exceeding `idle_timeout` does NOT falsely time out
    {
        let client_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c_addr = client_l.local_addr().unwrap();
        let u_addr = up_l.local_addr().unwrap();

        let peer_client = tokio::spawn(async move {
            let mut c = TcpStream::connect(c_addr).await.unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).await.unwrap();
            got
        });
        let peer_up = tokio::spawn(async move {
            let (mut u, _) = up_l.accept().await.unwrap();
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(55)).await;
                u.write_all(b"CHUNK!").await.unwrap();
            }
            u.shutdown().await.unwrap();
        });

        let (c_side, _) = client_l.accept().await.unwrap();
        let u_side = TcpStream::connect(u_addr).await.unwrap();
        // Total stream ~275ms > idle_timeout (160ms), client sends 0 bytes
        let stats = relay_tcp_bidirectional(c_side, u_side, 0, Duration::from_millis(160)).await;
        assert_eq!(stats.close_reason, CloseReason::CleanEof);
        assert_eq!(stats.upstream_to_client, 30);
        assert_eq!(peer_client.await.unwrap().len(), 30);
        peer_up.await.unwrap();
    }

    // H1b: Client abrupt disconnect after server data returns CleanEof promptly (not DPI Reset,
    // and does NOT hang waiting for idle_timeout!)
    {
        let client_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c_addr = client_l.local_addr().unwrap();
        let u_addr = up_l.local_addr().unwrap();

        let peer_client = tokio::spawn(async move {
            let mut c = TcpStream::connect(c_addr).await.unwrap();
            let mut b = [0u8; 4];
            c.read_exact(&mut b).await.unwrap();
            drop(c); // client closes abruptly while server stays open
        });
        let peer_up = tokio::spawn(async move {
            let (mut u, _) = up_l.accept().await.unwrap();
            u.write_all(b"DATA").await.unwrap();
            let mut sink = [0u8; 16];
            let _ = u.read(&mut sink).await;
            let _ = u.shutdown().await;
        });

        let (c_side, _) = client_l.accept().await.unwrap();
        let u_side = TcpStream::connect(u_addr).await.unwrap();
        let started = std::time::Instant::now();
        let stats = relay_tcp_bidirectional(c_side, u_side, 0, Duration::from_secs(5)).await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "relay must not hang for 5s idle_timeout on client close"
        );
        assert_eq!(stats.close_reason, CloseReason::CleanEof);
        peer_client.await.unwrap();
        peer_up.await.unwrap();
    }

    // H2: Two concurrent background workers both make progress in parallel without waiter stealing
    {
        struct BarrierProber {
            barrier: Arc<tokio::sync::Barrier>,
        }
        impl StrategyProber for BarrierProber {
            fn probe<'a>(
                &'a self,
                _protocol: ProfileProtocol,
                _dst: SocketAddr,
                _target: &'a TargetHint,
                _profile: &'a DesyncProfile,
                _probe_payload: Option<&'a [u8]>,
                _timeout: Duration,
            ) -> ProbeFuture<'a> {
                Box::pin(async move {
                    // Both workers MUST arrive simultaneously; if one steals wakeups, this times out!
                    self.barrier.wait().await;
                    Ok(Duration::from_millis(10))
                })
            }
        }
        let cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![preset_by_name("split").unwrap()]).unwrap(),
                AdaptiveCacheConfig {
                    require_non_raw: true,
                    ..AdaptiveCacheConfig::default()
                },
            )
            .unwrap(),
        );
        let learner = BackgroundLearner::new(
            cache,
            None,
            LearnerConfig {
                workers: 2,
                token_burst: 8,
                token_refill_interval: Duration::from_millis(10),
                ..LearnerConfig::default()
            },
        )
        .unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        learner.start(Arc::new(BarrierProber { barrier }));
        let dst: SocketAddr = "198.51.100.1:443".parse().unwrap();
        assert_eq!(
            learner.submit(
                ProfileProtocol::Tcp,
                TargetHint::host("w1.test", 443),
                dst,
                None
            ),
            SubmitStatus::Enqueued
        );
        assert_eq!(
            learner.submit(
                ProfileProtocol::Tcp,
                TargetHint::host("w2.test", 443),
                dst,
                None
            ),
            SubmitStatus::Enqueued
        );
        for _ in 0..100 {
            if learner.metrics().snapshot().jobs_completed_ok == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            learner.metrics().snapshot().jobs_completed_ok,
            2,
            "both workers must run in parallel without waiter stealing"
        );
        learner.stop().await;
    }

    // H4 + M5 (R1/R2): Raw-inclusive `ProfileCatalog::default_tcp()` with DEFAULT
    // `AdaptiveCacheConfig` (`require_non_raw: false`, `max_attempts: 6`) tops up non-raw
    // candidates past raw `zapret-*` entries to honor `max_redials`, AND multi-record TLS
    // ClientHello extracts host-only SNI & rejects ISP HTTP 302 block redirect!
    {
        let single_ch = build_fake_tls_client_hello("multirec.example", 0).unwrap();
        let mid_sni = parse_tls_client_hello(&single_ch)
            .unwrap()
            .sni
            .unwrap()
            .mid_sld_offset;
        let multi_ch = fragment_tls_record(&single_ch, &[mid_sni]).unwrap();
        assert_eq!(scan_tls_records(&multi_ch).len(), 2);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let multi_len = multi_ch.len();
        let srv = tokio::spawn(async move {
            // Attempt 1 (`split`): inject ISP HTTP 302 redirect on port 443 -> must be rejected
            // even though client sent a multi-record TLS ClientHello!
            let (mut c1, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            c1.read_exact(&mut buf[..multi_len]).await.unwrap();
            c1.write_all(b"HTTP/1.1 302 Found\r\n\r\n").await.unwrap();
            drop(c1);

            // Attempt 2 (`tlsrec` topped up past 17 raw `zapret-*` entries despite `max_attempts: 6`):
            // `tlsrec` splits Record 1 adding a 5-byte TLS record header (`multi_len + 5` bytes).
            let (mut c2, _) = listener.accept().await.unwrap();
            c2.read_exact(&mut buf[..multi_len + 5]).await.unwrap();
            c2.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, b'O', b'K'])
                .await
                .unwrap();
            c2.shutdown().await.unwrap();
        });

        let cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::default_tcp(),
                AdaptiveCacheConfig::default(), // `require_non_raw: false`, `max_attempts: 6`
            )
            .unwrap(),
        );

        // Wrap direct connector with `supports_raw() == false` so raw-skipping assertion stays
        // deterministic regardless of whether tests run as root or unprivileged user.
        struct NonRawDirect(awgm_desync::TokioDirectTcpConnector);
        impl awgm_desync::DirectTcpConnector for NonRawDirect {
            fn connect<'a>(
                &'a self,
                dst: SocketAddr,
                timeout: Duration,
            ) -> awgm_desync::DirectConnectFuture<'a> {
                self.0.connect(dst, timeout)
            }
            fn supports_raw(&self) -> bool {
                false
            }
        }

        let dialer = DesyncTcpDialer::with_direct_connector(
            cache.clone(),
            None,
            Arc::new(NonRawDirect(awgm_desync::TokioDirectTcpConnector::default())),
            None,
            DesyncDialerConfig {
                max_redials: 3,
                first_response_timeout: Duration::from_secs(1),
                verify_tls_reply: true,
                ..DesyncDialerConfig::default()
            },
        )
        .unwrap();
        let conn = dialer
            .dial_with_payload(addr, TargetHint::ip(addr.ip(), addr.port()), &multi_ch)
            .await
            .unwrap();
        assert_eq!(conn.via, FlowVia::Desync);
        assert_eq!(conn.attempts, 2);
        assert_eq!(conn.profile_id.as_deref(), Some("tlsrec"));
        // Verify host-only cache entry (no IP) to prove multi-record SNI extraction truly ran!
        let host_only = TargetHint::host("multirec.example", addr.port());
        let host_plan = cache.select_candidates(&host_only);
        assert_eq!(host_plan.confidence, 2);
        assert_eq!(host_plan.candidates[0], "tlsrec");
        srv.await.unwrap();
    }

    // L2: DesyncUdpSession::record_failure is idempotent (calling twice records only 1 failure)
    {
        let q_cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![
                    golden_quic_profile(13).unwrap(),
                    golden_quic_profile(11).unwrap(),
                ])
                .unwrap(),
                AdaptiveCacheConfig::default(),
            )
            .unwrap(),
        );
        let init = make_quic_initial_for_sni(QuicVersion::V1, "idemp.example", 0);
        let dst: SocketAddr = "198.51.100.5:443".parse().unwrap();
        let mut sess =
            DesyncUdpSession::new(dst, TargetHint::ip(dst.ip(), 443), q_cache.clone(), None);
        assert!(matches!(
            sess.feed_client_datagram(&init).unwrap(),
            UdpIngressAction::SendDesync { .. }
        ));
        sess.record_failure(FailureKind::Timeout);
        sess.record_failure(FailureKind::Timeout);
        sess.record_failure(FailureKind::Timeout);
        assert_eq!(
            q_cache.metrics().snapshot().failures,
            1,
            "duplicate record_failure calls on one UDP session must be ignored"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn learner_dialer_r2_regressions_multirec_sni_raw_prober_backoff_changes_wan_and_udp() {
    use awgm_desync::{
        BackgroundLearner, CloseReason, DesyncDialerConfig, DesyncTcpDialer, DesyncUdpSession,
        FlowVia, LearnerConfig, ProfileProtocol, SubmitStatus, TokioStrategyProber,
        UdpIngressAction, parse_tls_client_hello_any, relay_tcp_bidirectional,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // H1: `parse_tls_client_hello_any` reassembles fragmented multi-record ClientHello even when
    // Record 1 is >= 39 bytes (`parse_tls_client_hello` returns `Ok(is_complete: false)`) and
    // even when followed by a pipelined ChangeCipherSpec (0x14) record.
    {
        let single_ch = build_fake_tls_client_hello("pipelined.example", 0).unwrap();
        let mid_sni = parse_tls_client_hello(&single_ch)
            .unwrap()
            .sni
            .unwrap()
            .mid_sld_offset;
        let mut multi_ch = fragment_tls_record(&single_ch, &[mid_sni]).unwrap();
        // Append a valid TLS 1.2 ChangeCipherSpec record (0x14, 0x03, 0x03, len=1, 0x01)
        multi_ch.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        let truncated_first = parse_tls_client_hello(&multi_ch).unwrap();
        assert!(!truncated_first.is_complete);
        let parsed = parse_tls_client_hello_any(&multi_ch).expect("multi-record parse");
        assert!(parsed.is_complete);
        assert_eq!(
            parsed.sni.as_ref().map(|s| s.host.as_str()),
            Some("pipelined.example")
        );
    }

    // H2: `BackgroundLearner` + `TokioStrategyProber` (`supports_raw() == false`) on raw-inclusive
    // `ProfileCatalog::default_tcp()` skips all 17 raw `zapret-*` profiles and promotes `tlsrec`!
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            // Probe 1 (`split`): immediate DPI drop
            let (c1, _) = listener.accept().await.unwrap();
            drop(c1);
            // Probe 2 (`tlsrec`): accept, reply valid TLS ServerHello, and drain until peer closes
            // so Linux `tcp_close()` never emits a RST on unread second `TCP_NODELAY` segment.
            let (mut c2, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = c2.read(&mut buf).await;
            let _ = c2
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, b'O', b'K'])
                .await;
            while c2.read(&mut buf).await.unwrap_or(0) > 0 {}
        });

        let tcp_cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::default_tcp(),
                AdaptiveCacheConfig::default(), // `require_non_raw: false`!
            )
            .unwrap(),
        );
        let learner = BackgroundLearner::new(
            tcp_cache.clone(),
            None,
            LearnerConfig {
                workers: 1,
                max_candidates_per_job: 4,
                token_burst: 8,
                probe_timeout: Duration::from_secs(1),
                ..LearnerConfig::default()
            },
        )
        .unwrap();
        struct NonRawProber(TokioStrategyProber);
        impl awgm_desync::StrategyProber for NonRawProber {
            fn supports_raw(&self) -> bool {
                false
            }
            fn probe<'a>(
                &'a self,
                protocol: ProfileProtocol,
                dst: SocketAddr,
                target: &'a TargetHint,
                profile: &'a awgm_desync::DesyncProfile,
                probe_payload: Option<&'a [u8]>,
                timeout: Duration,
            ) -> awgm_desync::ProbeFuture<'a> {
                self.0
                    .probe(protocol, dst, target, profile, probe_payload, timeout)
            }
        }
        learner.start(Arc::new(NonRawProber(TokioStrategyProber::default())));

        let target = TargetHint::host("rawfilter.example", addr.port());
        assert_eq!(
            learner.submit(ProfileProtocol::Tcp, target.clone(), addr, None),
            SubmitStatus::Enqueued
        );
        for _ in 0..80 {
            if learner.metrics().snapshot().jobs_completed_ok >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let m = learner.metrics().snapshot();
        assert_eq!(m.jobs_completed_ok, 1);
        assert_eq!(
            m.probes_executed, 2,
            "raw zapret-* profiles must be skipped before probing"
        );
        let plan = tcp_cache.select_candidates(&target);
        assert_eq!(plan.confidence, 2);
        assert_eq!(plan.candidates[0], "tlsrec");
        learner.stop().await;
        srv.await.unwrap();
    }

    // M5 (backoff non-blackhole): When cache is in backoff and no fallback is configured,
    // `DesyncTcpDialer` still makes 1 direct attempt instead of blackholing with 0 attempts.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ch = build_fake_tls_client_hello("recover.example", 0).unwrap();
        let ch_len = ch.len();
        let srv = tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            c.read_exact(&mut buf[..ch_len]).await.unwrap();
            c.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, b'O', b'K'])
                .await
                .unwrap();
        });

        let cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![preset_by_name("split").unwrap()]).unwrap(),
                AdaptiveCacheConfig {
                    require_non_raw: true,
                    ..AdaptiveCacheConfig::default()
                },
            )
            .unwrap(),
        );
        let t = TargetHint::host_and_ip("recover.example", addr.ip(), addr.port());
        let _ = cache.record_failure(&t, "split", FailureKind::Reset);
        assert!(cache.select_candidates(&t).in_backoff);

        let dialer = DesyncTcpDialer::new(
            cache.clone(),
            None,
            None,
            DesyncDialerConfig {
                max_redials: 3,
                first_response_timeout: Duration::from_secs(1),
                ..DesyncDialerConfig::default()
            },
        )
        .unwrap();
        let conn = dialer.dial_with_payload(addr, t, &ch).await.unwrap();
        assert_eq!(conn.attempts, 1);
        assert_eq!(conn.via, FlowVia::Desync);
        srv.await.unwrap();
    }

    // M6: `notify_live_success` deduplicates steady-state traffic (no `changes` overflow) and
    // cancels redundant queued jobs; emits only on real transitions.
    {
        let cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![
                    preset_by_name("split").unwrap(),
                    preset_by_name("tlsrec").unwrap(),
                ])
                .unwrap(),
                AdaptiveCacheConfig::default(),
            )
            .unwrap(),
        );
        let learner = BackgroundLearner::new(
            cache,
            None,
            LearnerConfig {
                changes_cap: 8,
                ..LearnerConfig::default()
            },
        )
        .unwrap();
        let t = TargetHint::host("steady.example", 443);
        let dst: SocketAddr = "198.51.100.20:443".parse().unwrap();
        assert_eq!(
            learner.submit(ProfileProtocol::Tcp, t.clone(), dst, None),
            SubmitStatus::Enqueued
        );
        assert_eq!(learner.card_snapshot(16).queued_jobs, 1);
        for _ in 0..50 {
            learner.notify_live_success(ProfileProtocol::Tcp, &t, "tlsrec");
        }
        assert_eq!(
            learner.card_snapshot(16).queued_jobs,
            0,
            "live success must cancel redundant queued learning job"
        );
        let (changes, overflow) = learner.take_changes(32);
        assert!(!overflow, "steady-state traffic must not overflow changes");
        assert_eq!(
            changes.len(),
            2,
            "expected 1 enqueue change + 1 deduplicated live-success change across 50 steady-state calls"
        );
        assert!(changes[0].learning);
        assert_eq!(changes[1].active_winner.as_deref(), Some("tlsrec"));
        assert!(!changes[1].learning);

        // Winner change emits one new change
        learner.notify_live_success(ProfileProtocol::Tcp, &t, "split");
        let (changes2, overflow2) = learner.take_changes(32);
        assert!(!overflow2);
        assert_eq!(changes2.len(), 1);
        assert_eq!(changes2[0].active_winner.as_deref(), Some("split"));
    }

    // M7: WAN failover (`set_route_token`) isolates in-flight TCP dials & UDP sessions so old-WAN
    // failures/replies never poison the new WAN route's cache.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let accepted_s = Arc::clone(&accepted);
        let release_s = Arc::clone(&release);
        let srv = tokio::spawn(async move {
            let (c, _) = listener.accept().await.unwrap();
            accepted_s.notify_one();
            release_s.notified().await;
            drop(c); // fail old-WAN dial after WAN switched
        });

        let tcp_cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![
                    preset_by_name("split").unwrap(),
                    preset_by_name("tlsrec").unwrap(),
                ])
                .unwrap(),
                AdaptiveCacheConfig {
                    require_non_raw: true,
                    ..AdaptiveCacheConfig::default()
                },
            )
            .unwrap(),
        );
        let quic_cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![golden_quic_profile(13).unwrap()]).unwrap(),
                AdaptiveCacheConfig::default(),
            )
            .unwrap(),
        );
        let learner = Arc::new(
            BackgroundLearner::new(
                tcp_cache.clone(),
                Some(quic_cache.clone()),
                LearnerConfig::default(),
            )
            .unwrap(),
        );
        let dialer = Arc::new(
            DesyncTcpDialer::new(
                tcp_cache.clone(),
                Some(learner.clone()),
                None,
                DesyncDialerConfig {
                    max_redials: 2,
                    first_response_timeout: Duration::from_secs(2),
                    ..DesyncDialerConfig::default()
                },
            )
            .unwrap(),
        );

        let udp_dst: SocketAddr = "198.51.100.30:443".parse().unwrap();
        let mut udp_sess = DesyncUdpSession::new(
            udp_dst,
            TargetHint::host_and_ip("wanflip.example", udp_dst.ip(), 443),
            quic_cache.clone(),
            Some(learner.clone()),
        );
        let qinit = make_quic_initial_for_sni(QuicVersion::V1, "wanflip.example", 0);
        assert!(matches!(
            udp_sess.feed_client_datagram(&qinit).unwrap(),
            UdpIngressAction::SendDesync { .. }
        ));

        let ch = build_fake_tls_client_hello("wanflip.example", 0).unwrap();
        let wait_acc = accepted.notified();
        tokio::pin!(wait_acc);
        wait_acc.as_mut().enable();
        let dial_handle = tokio::spawn({
            let dialer = Arc::clone(&dialer);
            async move {
                dialer
                    .dial_with_payload(
                        addr,
                        TargetHint::host_and_ip("wanflip.example", addr.ip(), addr.port()),
                        &ch,
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), wait_acc)
            .await
            .expect("server accepted old-WAN dial");

        // Switch WAN route while both TCP dial and UDP session are in flight!
        assert!(learner.set_route_token("wan2"));
        release.notify_one();
        assert!(dial_handle.await.unwrap().is_err());
        srv.await.unwrap();
        udp_sess.record_failure(FailureKind::Timeout);
        udp_sess.record_server_reply();

        assert_eq!(
            tcp_cache.metrics().snapshot().failures,
            0,
            "old-WAN TCP dial failure must not poison new WAN route"
        );
        assert_eq!(
            quic_cache.metrics().snapshot().failures,
            0,
            "old-WAN UDP failure must not poison new WAN route"
        );
        assert_eq!(
            quic_cache.metrics().snapshot().successes,
            0,
            "old-WAN UDP reply must not poison new WAN route"
        );
    }

    // L9: `DesyncUdpSession` paired with a TCP-only `BackgroundLearner` (`quic_cache: None`)
    // still applies `self.quic_cache` desync instead of silently degrading to Passthrough.
    {
        let tcp_cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![preset_by_name("split").unwrap()]).unwrap(),
                AdaptiveCacheConfig::default(),
            )
            .unwrap(),
        );
        let quic_cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![golden_quic_profile(13).unwrap()]).unwrap(),
                AdaptiveCacheConfig::default(),
            )
            .unwrap(),
        );
        let tcp_only_learner =
            Arc::new(BackgroundLearner::new(tcp_cache, None, LearnerConfig::default()).unwrap());
        let dst: SocketAddr = "198.51.100.40:443".parse().unwrap();
        let mut sess = DesyncUdpSession::new(
            dst,
            TargetHint::ip(dst.ip(), 443),
            quic_cache,
            Some(tcp_only_learner),
        );
        let qinit = make_quic_initial_for_sni(QuicVersion::V1, "tcponly.example", 0);
        assert!(matches!(
            sess.feed_client_datagram(&qinit).unwrap(),
            UdpIngressAction::SendDesync { .. }
        ));
    }

    // L11: `relay_tcp_bidirectional` returns `CloseReason::CleanEof` when upstream finishes cleanly
    // (FIN after sending data) and a half-open client lingers until `idle_timeout`.
    {
        let c_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c_addr = c_listener.local_addr().unwrap();
        let u_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u_addr = u_listener.local_addr().unwrap();

        let (cli_end, cli_proxy) = tokio::join!(TcpStream::connect(c_addr), c_listener.accept());
        let (up_proxy, up_end) = tokio::join!(TcpStream::connect(u_addr), u_listener.accept());
        let (cli_end, (cli_proxy, _)) = (cli_end.unwrap(), cli_proxy.unwrap());
        let (up_proxy, (mut up_end, _)) = (up_proxy.unwrap(), up_end.unwrap());

        let up_task = tokio::spawn(async move {
            up_end.write_all(b"HELLO").await.unwrap();
            up_end.shutdown().await.unwrap(); // clean upstream FIN
        });
        let cli_task = tokio::spawn(async move {
            let mut cli_end = cli_end;
            let mut buf = [0u8; 5];
            cli_end.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"HELLO");
            // Intentionally keep `cli_end` open past idle_timeout to trigger `(Eof, IdleTimeout)`.
            tokio::time::sleep(Duration::from_millis(250)).await;
        });

        let stats =
            relay_tcp_bidirectional(cli_proxy, up_proxy, 0, Duration::from_millis(80)).await;
        assert_eq!(stats.upstream_to_client, 5);
        assert_eq!(
            stats.close_reason,
            CloseReason::CleanEof,
            "clean upstream FIN + lingering client must be CleanEof, not Timeout"
        );
        up_task.await.unwrap();
        cli_task.await.unwrap();
    }

    // L12 + Nit 1: IPv4-mapped IPv6 JobKey dedup + sub-ms / cap config validation.
    {
        let cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![preset_by_name("split").unwrap()]).unwrap(),
                AdaptiveCacheConfig::default(),
            )
            .unwrap(),
        );
        let learner = BackgroundLearner::new(cache, None, LearnerConfig::default()).unwrap();
        let dst: SocketAddr = "198.51.100.7:443".parse().unwrap();
        let t_v4 = TargetHint::ip("198.51.100.7".parse().unwrap(), 443);
        let t_v4m = TargetHint::ip("::ffff:198.51.100.7".parse().unwrap(), 443);
        assert_eq!(
            learner.submit(ProfileProtocol::Tcp, t_v4, dst, None),
            SubmitStatus::Enqueued
        );
        assert_eq!(
            learner.submit(ProfileProtocol::Tcp, t_v4m, dst, None),
            SubmitStatus::AlreadyQueuedOrRunning
        );

        assert!(
            LearnerConfig {
                token_refill_interval: Duration::from_micros(500),
                ..LearnerConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            LearnerConfig {
                base_backoff: Duration::from_micros(500),
                ..LearnerConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            LearnerConfig {
                changes_cap: 2048,
                ..LearnerConfig::default()
            }
            .validate()
            .is_err()
        );
    }

    // R3-1 (Medium): TCP `connect()` failure breaks out of the desync retry loop after strictly
    // 1 SYN attempt (no `max_redials * connect_timeout` stall and no penalty to untested profiles)
    // and immediately triggers same-turn `desyncFallback` rescue.
    {
        use awgm_desync::{
            DirectConnectFuture, DirectTcpConnector, FallbackConnectFuture, FallbackStream,
            FallbackTcpConnector,
        };
        use portable_atomic::{AtomicUsize, Ordering};

        struct CountingFailingDirect {
            calls: Arc<AtomicUsize>,
        }
        impl DirectTcpConnector for CountingFailingDirect {
            fn connect<'a>(
                &'a self,
                _dst: SocketAddr,
                _timeout: Duration,
            ) -> DirectConnectFuture<'a> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    Err(awgm_desync::DesyncError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "simulated IP-layer SYN blackhole",
                    )))
                })
            }
        }
        struct LoopbackRescue {
            fb_addr: SocketAddr,
        }
        impl FallbackTcpConnector for LoopbackRescue {
            fn connect_fallback<'a>(
                &'a self,
                _dst: SocketAddr,
                _target: &'a TargetHint,
                initial_payload: &'a [u8],
                timeout: Duration,
            ) -> FallbackConnectFuture<'a> {
                Box::pin(async move {
                    let mut s = tokio::time::timeout(timeout, TcpStream::connect(self.fb_addr))
                        .await
                        .unwrap()
                        .unwrap();
                    s.write_all(initial_payload).await.unwrap();
                    Ok(FallbackStream {
                        stream: s,
                        initial_server_bytes: Vec::new(),
                    })
                })
            }
        }

        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let ch = build_fake_tls_client_hello("synblackhole.example", 0).unwrap();
        let ch_len = ch.len();
        let early_ch = make_tls_with_extra_ext("synblackhole-early.example", 0x002a, &[]);
        let early_len = early_ch.len();
        let fb_srv = tokio::spawn(async move {
            let (mut c1, _) = fb_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            c1.read_exact(&mut buf[..ch_len]).await.unwrap();
            // Second rescued flow: non-replayable TLS 1.3 early_data (0 bytes sent on failed SYN)
            let (mut c2, _) = fb_listener.accept().await.unwrap();
            c2.read_exact(&mut buf[..early_len]).await.unwrap();
        });

        let cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![
                    preset_by_name("split").unwrap(),
                    preset_by_name("tlsrec").unwrap(),
                    preset_by_name("multi_split").unwrap(),
                    preset_by_name("oob").unwrap(),
                ])
                .unwrap(),
                AdaptiveCacheConfig {
                    require_non_raw: true,
                    ..AdaptiveCacheConfig::default()
                },
            )
            .unwrap(),
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let dialer = DesyncTcpDialer::with_direct_connector(
            cache.clone(),
            None,
            Arc::new(CountingFailingDirect {
                calls: Arc::clone(&calls),
            }),
            Some(Arc::new(LoopbackRescue { fb_addr })),
            DesyncDialerConfig {
                max_redials: 4,
                ..DesyncDialerConfig::default()
            },
        )
        .unwrap();

        let conn = dialer
            .dial_with_payload(
                "198.51.100.99:443".parse().unwrap(),
                TargetHint::host("synblackhole.example", 443),
                &ch,
            )
            .await
            .unwrap();
        assert_eq!(conn.via, FlowVia::Fallback);
        assert_eq!(conn.attempts, 1);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "SYN/connect failure must break after 1 connect attempt"
        );
        assert_eq!(
            cache.metrics().snapshot().failures,
            1,
            "untested profiles must not be penalized on SYN/connect failure"
        );
        drop(conn);

        // R4 (Low): Non-replayable flow (`early_data`) also rescues via `desyncFallback` when
        // `direct.connect()` failed before transmitting any payload bytes!
        let conn_early = dialer
            .dial_with_payload(
                "198.51.100.98:443".parse().unwrap(),
                TargetHint::host("synblackhole-early.example", 443),
                &early_ch,
            )
            .await
            .unwrap();
        assert_eq!(conn_early.via, FlowVia::Fallback);
        assert_eq!(conn_early.attempts, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        drop(conn_early);
        fb_srv.await.unwrap();
    }

    // R3-2 (Low): If `quic_cache.set_route_token` changes directly (same learner epoch, mismatched
    // route token), `record_server_reply` skips BOTH `quic_cache.record_success` AND learner
    // `apply_live_success_locked` (no phantom `LearnChange` emitted for an unrecorded winner).
    {
        let tcp_cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![preset_by_name("split").unwrap()]).unwrap(),
                AdaptiveCacheConfig::default(),
            )
            .unwrap(),
        );
        let quic_cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![golden_quic_profile(13).unwrap()]).unwrap(),
                AdaptiveCacheConfig::default(),
            )
            .unwrap(),
        );
        let learner = Arc::new(
            BackgroundLearner::new(
                tcp_cache,
                Some(quic_cache.clone()),
                LearnerConfig::default(),
            )
            .unwrap(),
        );
        let dst: SocketAddr = "198.51.100.55:443".parse().unwrap();
        let mut sess = DesyncUdpSession::new(
            dst,
            TargetHint::host_and_ip("directroute.example", dst.ip(), 443),
            quic_cache.clone(),
            Some(learner.clone()),
        );
        let qinit = make_quic_initial_for_sni(QuicVersion::V1, "directroute.example", 0);
        assert!(matches!(
            sess.feed_client_datagram(&qinit).unwrap(),
            UdpIngressAction::SendDesync { .. }
        ));
        let _ = learner.take_changes(32); // clear any initial enqueue change
        // Mutate cache route directly (epoch unchanged, route mismatched)
        assert!(quic_cache.set_route_token("direct-wan2"));
        sess.record_server_reply();
        assert_eq!(quic_cache.metrics().snapshot().successes, 0);
        let (changes, _) = learner.take_changes(32);
        assert!(
            changes.is_empty(),
            "learner must not emit LearnChange when cache write was skipped on route mismatch"
        );
    }

    // R5-1 (Medium): Concurrent `notify_live_success` while a worker is probing prevents the
    // worker's subsequent probe failure from calling `record_failure` or clobbering the live
    // winner with 60s learner backoff, and still clears `learning` to `false`.
    {
        use awgm_desync::{DesyncProfile, ProbeFuture, StrategyProber};

        struct PausingFailProber {
            entered: Arc<tokio::sync::Notify>,
            gate: Arc<tokio::sync::Notify>,
        }
        impl StrategyProber for PausingFailProber {
            fn probe<'a>(
                &'a self,
                _protocol: ProfileProtocol,
                _dst: SocketAddr,
                _target: &'a TargetHint,
                _profile: &'a DesyncProfile,
                _probe_payload: Option<&'a [u8]>,
                _timeout: Duration,
            ) -> ProbeFuture<'a> {
                Box::pin(async move {
                    let wait = self.gate.notified();
                    tokio::pin!(wait);
                    wait.as_mut().enable();
                    self.entered.notify_one();
                    wait.await;
                    Err(FailureKind::Reset)
                })
            }
        }

        let tcp_cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![
                    preset_by_name("split").unwrap(),
                    preset_by_name("tlsrec").unwrap(),
                ])
                .unwrap(),
                AdaptiveCacheConfig {
                    require_non_raw: true,
                    ..AdaptiveCacheConfig::default()
                },
            )
            .unwrap(),
        );
        let learner = BackgroundLearner::new(
            tcp_cache.clone(),
            None,
            LearnerConfig {
                workers: 1,
                fallback_target: Some("vless-fb".into()),
                fallback_while_learning: true,
                base_backoff: Duration::from_secs(60),
                ..LearnerConfig::default()
            },
        )
        .unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(tokio::sync::Notify::new());
        learner.start(Arc::new(PausingFailProber {
            entered: Arc::clone(&entered),
            gate: Arc::clone(&gate),
        }));

        let dst: SocketAddr = "198.51.100.70:443".parse().unwrap();
        let t = TargetHint::host("liverace.example", 443);
        let wait_in = entered.notified();
        tokio::pin!(wait_in);
        wait_in.as_mut().enable();
        assert_eq!(
            learner.submit(ProfileProtocol::Tcp, t.clone(), dst, None),
            SubmitStatus::Enqueued
        );
        tokio::time::timeout(Duration::from_secs(2), wait_in)
            .await
            .expect("worker entered probe");

        // Concurrent live flow succeeds while worker is mid-probe!
        tcp_cache.record_success(&t, "tlsrec", Duration::from_millis(12));
        learner.notify_live_success(ProfileProtocol::Tcp, &t, "tlsrec");
        gate.notify_waiters();

        for _ in 0..80 {
            if learner.metrics().snapshot().jobs_completed_ok >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let m = learner.metrics().snapshot();
        assert_eq!(m.jobs_completed_ok, 1);
        assert_eq!(m.jobs_completed_failed, 0);
        assert_eq!(
            tcp_cache.metrics().snapshot().failures,
            0,
            "worker must not record failure after concurrent live success"
        );
        let dec = learner.route_decision(ProfileProtocol::Tcp, &t, Some(dst), None);
        assert_eq!(dec.via, FlowVia::Desync);
        assert!(!dec.learning);
        assert_eq!(dec.retry_after_ms, 0);
        let (changes, _) = learner.take_changes(32);
        let last = changes.last().expect("final learning=false change");
        assert!(!last.learning);
        assert_eq!(last.active_winner.as_deref(), Some("tlsrec"));
        assert_eq!(last.via, FlowVia::Desync);

        // Re-submit previously proven target (`announced_winners == "tlsrec"`), wait until worker
        // is mid-probe, then verify `notify_live_success` with the same winner `"tlsrec"` still
        // emits the `LearnChange` (because `submit()` cleared `announced_winners` on enqueue).
        let wait_in2 = entered.notified();
        tokio::pin!(wait_in2);
        wait_in2.as_mut().enable();
        assert_eq!(
            learner.submit(ProfileProtocol::Tcp, t.clone(), dst, None),
            SubmitStatus::Enqueued
        );
        tokio::time::timeout(Duration::from_secs(2), wait_in2)
            .await
            .expect("worker entered second probe");
        let _ = learner.take_changes(32); // drain enqueue change
        learner.notify_live_success(ProfileProtocol::Tcp, &t, "tlsrec");
        let (mid_changes, _) = learner.take_changes(32);
        assert_eq!(
            mid_changes.len(),
            1,
            "live success after re-submit must emit LearnChange even when same winner repeats"
        );
        assert!(mid_changes[0].learning);
        assert_eq!(mid_changes[0].active_winner.as_deref(), Some("tlsrec"));
        gate.notify_waiters();
        learner.stop().await;
    }

    // R5-2 (Low): `make_job_key` enforces the same 253-byte hostname cap as `build_lookup_keys`.
    {
        let cache = Arc::new(
            AdaptiveStrategyCache::new(
                ProfileCatalog::from_profiles(vec![preset_by_name("split").unwrap()]).unwrap(),
                AdaptiveCacheConfig::default(),
            )
            .unwrap(),
        );
        let learner = BackgroundLearner::new(cache, None, LearnerConfig::default()).unwrap();
        let oversized = "a".repeat(300);
        let dst: SocketAddr = "198.51.100.77:443".parse().unwrap();
        let t = TargetHint::host_and_ip(oversized, dst.ip(), 443);
        assert_eq!(
            learner.submit(ProfileProtocol::Tcp, t, dst, None),
            SubmitStatus::Enqueued
        );
        let card = learner.card_snapshot(16);
        assert!(
            card.rows.iter().any(|r| r.key == "198.51.100.77:443"),
            "oversized >253-byte hostname must fall back to normalized IP key"
        );
    }

    // R5-3 (Low): `relay_tcp_bidirectional` returns `CloseReason::Reset` on 0-byte upstream DPI
    // FIN followed by an immediate client RST (`(Eof, ClientRead)` with `total_server == 0`).
    {
        let c_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c_addr = c_listener.local_addr().unwrap();
        let u_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let u_addr = u_listener.local_addr().unwrap();

        let (cli_end, cli_proxy) = tokio::join!(TcpStream::connect(c_addr), c_listener.accept());
        let (up_proxy, up_end) = tokio::join!(TcpStream::connect(u_addr), u_listener.accept());
        let (cli_end, (cli_proxy, _)) = (cli_end.unwrap(), cli_proxy.unwrap());
        let (up_proxy, (mut up_end, _)) = (up_proxy.unwrap(), up_end.unwrap());

        let up_task = tokio::spawn(async move {
            // Immediate 0-byte upstream FIN (DPI cut)
            up_end.shutdown().await.unwrap();
        });
        let cli_task = tokio::spawn(async move {
            let mut cli_end = cli_end;
            let mut b = [0u8; 8];
            // Wait for the upstream 0-byte FIN, then abort with TCP RST (`SO_LINGER(0)`).
            let n = cli_end.read(&mut b).await.unwrap();
            assert_eq!(n, 0);
            let _ = socket2::SockRef::from(&cli_end).set_linger(Some(Duration::ZERO));
            drop(cli_end);
        });

        let stats =
            relay_tcp_bidirectional(cli_proxy, up_proxy, 0, Duration::from_millis(500)).await;
        assert_eq!(stats.upstream_to_client, 0);
        assert_eq!(
            stats.close_reason,
            CloseReason::Reset,
            "0-byte upstream EOF + client abort must classify as Reset, not IoError"
        );
        up_task.await.unwrap();
        cli_task.await.unwrap();
    }
}

#[test]
fn r4_h1_fallback_down_recovers_after_cooldown_route_change_and_clear() {
    use awgm_desync::{BackgroundLearner, LearnerConfig};
    use portable_atomic::{AtomicU64, Ordering};

    struct TestClock(AtomicU64);
    impl MonotonicClock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Acquire)
        }
    }

    let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
    let cat = ProfileCatalog::socket_safe_tcp();
    let cache = Arc::new(
        AdaptiveStrategyCache::with_clock(cat, AdaptiveCacheConfig::default(), clock.clone())
            .unwrap(),
    );
    let lcfg = LearnerConfig {
        fallback_target: Some("iface:wg0".to_string()),
        ..LearnerConfig::default()
    };
    let learner = BackgroundLearner::with_clock(cache, None, lcfg, clock.clone()).unwrap();
    assert!(learner.fallback_status().up);

    // 1. Transient failure enters bounded cooldown (15s), then auto-recovers without restart
    learner.mark_fallback_down();
    assert!(!learner.fallback_status().up);
    clock.0.store(15_999, Ordering::Release);
    assert!(!learner.fallback_status().up);
    clock.0.store(16_000, Ordering::Release);
    assert!(
        learner.fallback_status().up,
        "fallback_status.up must half-open automatically after DEFAULT_FALLBACK_DOWN_COOLDOWN_MS"
    );

    // 2. WAN route switch resets fallback health immediately before cooldown expires
    learner.mark_fallback_down();
    assert!(!learner.fallback_status().up);
    assert!(learner.set_route_token("g1-wan2"));
    assert!(
        learner.fallback_status().up,
        "set_route_token must immediately restore fallback health on new WAN"
    );

    // 3. Explicit cache clear resets fallback health immediately
    learner.mark_fallback_down();
    assert!(!learner.fallback_status().up);
    learner.clear();
    assert!(
        learner.fallback_status().up,
        "clear() must immediately restore fallback health"
    );
}

/* -------------------------------------------------------------------------- */
/* 11. Raw TCP_REPAIR Parity: SYN-ACK Observer, Golden Zapret2 (1..45), TTL   */
/* -------------------------------------------------------------------------- */

fn build_test_ipv4_synack(
    src_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    ttl: u8,
    flags: u8,
    ip_opt_words: u8,
    peer_ts_val: Option<u32>,
) -> Vec<u8> {
    let ihl = 5u8 + ip_opt_words;
    let ip_len = usize::from(ihl) * 4;
    let mut tcp_opts = Vec::new();
    if let Some(ts) = peer_ts_val {
        tcp_opts.extend_from_slice(&[1, 1, 8, 10]); // NOP, NOP, TS kind=8 len=10
        tcp_opts.extend_from_slice(&ts.to_be_bytes());
        tcp_opts.extend_from_slice(&0u32.to_be_bytes());
    }
    let tcp_len = 20 + tcp_opts.len();
    let total_len = (ip_len + tcp_len) as u16;

    let mut pkt = vec![0u8; usize::from(total_len)];
    pkt[0] = (4 << 4) | (ihl & 0x0f);
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = ttl;
    pkt[9] = 6; // IPPROTO_TCP
    pkt[12..16].copy_from_slice(&src_ip);
    pkt[16..20].copy_from_slice(&[192, 168, 90, 3]);

    pkt[ip_len..ip_len + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[ip_len + 2..ip_len + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[ip_len + 12] = ((tcp_len / 4) as u8) << 4;
    pkt[ip_len + 13] = flags;
    pkt[ip_len + 20..ip_len + tcp_len].copy_from_slice(&tcp_opts);
    pkt
}

#[test]
fn synack_parser_extracts_ttl_and_timestamp_and_rejects_malformed() {
    let ip = [162, 159, 135, 232];
    let pkt = build_test_ipv4_synack(ip, 443, 51234, 57, 0x12, 0, Some(0x1122_3344));
    assert_eq!(
        awgm_desync::parse_ipv4_synack_packet(&pkt, ip, 443, 51234),
        Some((57, Some(0x1122_3344)))
    );

    // Without TCP timestamp option
    let pkt_nots = build_test_ipv4_synack(ip, 443, 51234, 118, 0x12, 0, None);
    assert_eq!(
        awgm_desync::parse_ipv4_synack_packet(&pkt_nots, ip, 443, 51234),
        Some((118, None))
    );

    // With IPv4 options (IHL=6 -> 24-byte IP header)
    let pkt_opts = build_test_ipv4_synack(ip, 443, 51234, 54, 0x12, 1, Some(0xAABB_CCDD));
    assert_eq!(
        awgm_desync::parse_ipv4_synack_packet(&pkt_opts, ip, 443, 51234),
        Some((54, Some(0xAABB_CCDD)))
    );

    // Wrong source IP / source port / local port / flags / protocol / truncated
    assert_eq!(
        awgm_desync::parse_ipv4_synack_packet(&pkt, [1, 1, 1, 1], 443, 51234),
        None
    );
    assert_eq!(
        awgm_desync::parse_ipv4_synack_packet(&pkt, ip, 80, 51234),
        None
    );
    assert_eq!(
        awgm_desync::parse_ipv4_synack_packet(&pkt, ip, 443, 51235),
        None
    );
    let ack_only = build_test_ipv4_synack(ip, 443, 51234, 57, 0x10, 0, None);
    assert_eq!(
        awgm_desync::parse_ipv4_synack_packet(&ack_only, ip, 443, 51234),
        None
    );
    assert_eq!(
        awgm_desync::parse_ipv4_synack_packet(&pkt[..20], ip, 443, 51234),
        None
    );
    let mut bad_proto = pkt.clone();
    bad_proto[9] = 17; // UDP
    assert_eq!(
        awgm_desync::parse_ipv4_synack_packet(&bad_proto, ip, 443, 51234),
        None
    );
    // R3 Low #3: seen_ttl == 0 must be rejected so autottl never caches fake_ttl=63
    let zero_ttl = build_test_ipv4_synack(ip, 443, 51234, 0, 0x12, 0, Some(0x1122_3344));
    assert_eq!(
        awgm_desync::parse_ipv4_synack_packet(&zero_ttl, ip, 443, 51234),
        None
    );
}

#[test]
fn golden_zapret_1_to_45_and_silver_champions_plan_and_materialize_wire_packets() {
    let ch = build_fake_tls_client_hello("discord.com", 0).unwrap();
    let ctx = TcpRawContext {
        src: "192.168.90.3:54321".parse().unwrap(),
        dst: "162.159.135.232:443".parse().unwrap(),
        snd_nxt: 0x1000_0000,
        rcv_nxt: 0x2000_0000,
        rcv_win: 65535,
        pmtu: 1500,
        hop_limit: 64,
        timestamp: Some((123_456, 654_321)),
    };

    let mut all_ids: Vec<String> = (1..=45).map(|n| format!("zapret-{n}")).collect();
    for extra in [48, 57, 63, 73, 190, 202, 345, 481] {
        all_ids.push(format!("zapret-{extra}"));
    }

    for id in &all_ids {
        let prof = preset_by_name(id).unwrap_or_else(|e| panic!("missing preset {id}: {e}"));
        prof.validate()
            .unwrap_or_else(|e| panic!("invalid preset {id}: {e}"));
        let tcp_cfg = prof.tcp.as_ref().expect("zapret preset must be TCP");
        let plan =
            plan_tcp_desync(&ch, tcp_cfg).unwrap_or_else(|e| panic!("plan failed for {id}: {e}"));
        assert!(plan.requires_raw, "preset {id} must require raw execution");
        let ops = materialize_tcp_raw_ops(&plan, &ctx)
            .unwrap_or_else(|e| panic!("materialize_tcp_raw_ops failed for {id}: {e}"));
        assert!(
            ops.iter()
                .any(|op| matches!(op, awgm_desync::RawWireOp::Packet { .. })),
            "preset {id} must emit at least one raw wire packet"
        );
    }

    // zapret-63 uses autottl, and apply_observed_ttl replaces FakeSegment TTLs when autottl=true
    let z63 = preset_by_name("zapret-63").unwrap().tcp.unwrap();
    assert!(z63.autottl);
    let plan63 = plan_tcp_desync(&ch, &z63).unwrap();
    let obs = awgm_desync::SynAckObs {
        fake_ttl: 7,
        incoming_ttl: 56,
        peer_ts_val: Some(999),
    };
    let adjusted = awgm_desync::apply_observed_ttl(&plan63, Some(&obs));
    let mut saw_fake = false;
    for a in &adjusted.actions {
        if let TcpPlanAction::FakeSegment { ttl, .. } = a {
            assert_eq!(
                *ttl,
                Some(7),
                "autottl=true must substitute observed fake_ttl"
            );
            saw_fake = true;
        }
    }
    assert!(saw_fake);

    // autottl=false preserves original configured TTL
    let z2 = preset_by_name("zapret-2").unwrap().tcp.unwrap();
    assert!(!z2.autottl);
    let plan2 = plan_tcp_desync(&ch, &z2).unwrap();
    let untouched = awgm_desync::apply_observed_ttl(&plan2, Some(&obs));
    assert_eq!(untouched.actions, plan2.actions);

    // Strategy spec supports autottl=true/false
    let spec_cfg = parse_tcp_strategy_spec("mode=fake_split autottl=true fooling=md5").unwrap();
    assert!(spec_cfg.autottl);
    assert!(spec_cfg.fooling.md5);
}

#[test]
fn plan_needs_raw_real_segments_classifies_fake_prefix_vs_raw_real_modes() {
    let ch = build_fake_tls_client_hello("discord.com", 0).unwrap();

    // Forward fake-prefix modes (fakes BEFORE real segments, forward order, no seqovl/ipfrag) -> false
    for name in [
        "fake",
        "fake_split",
        "hostfakesplit",
        "zapret-1",
        "zapret-2",
        "zapret-22",
        "zapret-23",
    ] {
        let p = plan_tcp_desync(&ch, &preset_by_name(name).unwrap().tcp.unwrap()).unwrap();
        assert!(
            !awgm_desync::plan_needs_raw_real_segments(&p),
            "expected {name} to use fake-only raw prefix + kernel stream real segments"
        );
    }

    // Disorder, interleaved fakes (BeforeBetween), seqovl, fake_disorder -> true
    for name in [
        "disorder",
        "zapret-15",
        "zapret-21",
        "zapret-190",
        "zapret-202",
        "zapret-345",
        "zapret-481",
        "fake_disorder",
    ] {
        let p = plan_tcp_desync(&ch, &preset_by_name(name).unwrap().tcp.unwrap()).unwrap();
        assert!(
            awgm_desync::plan_needs_raw_real_segments(&p),
            "expected {name} to require raw real segments (TCP_REPAIR queue_sent)"
        );
    }

    // R1 #6 regressions: forward TTL-only DisOob and OobByte-before-FakeSegment MUST require raw real segments
    let disoob_fwd = TcpDesyncConfig {
        mode: TcpDesyncMode::DisOob,
        split_markers: parse_split_markers("midsld").unwrap(),
        segment_order: SegmentOrder::Forward,
        fake_ttl: Some(3),
        ..TcpDesyncConfig::default()
    };
    let disoob_plan = plan_tcp_desync(&ch, &disoob_fwd).unwrap();
    assert!(awgm_desync::plan_needs_raw_real_segments(&disoob_plan));

    // R1 #4 & #5 regressions: autottl=true without static ttl does NOT force badseq in plan_tcp_desync,
    // substitutes observed TTL into BOTH FakeSegment and OobByte, and still falls back to badseq if obs is None!
    let auto_fake = TcpDesyncConfig {
        mode: TcpDesyncMode::FakeSplit,
        split_markers: parse_split_markers("1,midsld").unwrap(),
        autottl: true,
        fake_ttl: None,
        ..TcpDesyncConfig::default()
    };
    let auto_plan = plan_tcp_desync(&ch, &auto_fake).unwrap();
    let has_forced_badseq = auto_plan
        .actions
        .iter()
        .any(|a| matches!(a, TcpPlanAction::FakeSegment { fooling, .. } if fooling.badseq));
    assert!(
        !has_forced_badseq,
        "autottl=true must not eagerly force badseq in plan_tcp_desync"
    );
    let obs = awgm_desync::SynAckObs {
        fake_ttl: 7,
        incoming_ttl: 56,
        peer_ts_val: Some(555),
    };
    let ctx = TcpRawContext {
        src: "192.168.90.3:54321".parse().unwrap(),
        dst: "162.159.135.232:443".parse().unwrap(),
        snd_nxt: 0x1000_0000,
        rcv_nxt: 0x2000_0000,
        rcv_win: 65535,
        pmtu: 1500,
        hop_limit: 64,
        timestamp: Some((123_456, 555)),
    };
    // With observed TTL=7: fake packet has TTL=7 and seq == snd_nxt (no forced badseq!)
    let with_obs = awgm_desync::apply_observed_ttl(&auto_plan, Some(&obs));
    let ops_obs = materialize_tcp_raw_ops(&with_obs, &ctx).unwrap();
    let first_pkt = match &ops_obs[0] {
        awgm_desync::RawWireOp::Packet { bytes, .. } => bytes,
        _ => panic!("expected packet"),
    };
    assert_eq!(first_pkt[8], 7, "IPv4 TTL must be observed autottl=7");
    let seq_obs = u32::from_be_bytes([first_pkt[24], first_pkt[25], first_pkt[26], first_pkt[27]]);
    assert_eq!(
        seq_obs, ctx.snd_nxt,
        "with observed autottl, fake packet must keep clean snd_nxt (no forced badseq)"
    );
    // Without SYN-ACK observation (obs=None): runtime drop-guard in materialize_tcp_raw_ops still engages badseq!
    let ops_no_obs = materialize_tcp_raw_ops(&auto_plan, &ctx).unwrap();
    let fallback_pkt = match &ops_no_obs[0] {
        awgm_desync::RawWireOp::Packet { bytes, .. } => bytes,
        _ => panic!("expected packet"),
    };
    let seq_no_obs = u32::from_be_bytes([
        fallback_pkt[24],
        fallback_pkt[25],
        fallback_pkt[26],
        fallback_pkt[27],
    ]);
    assert_ne!(
        seq_no_obs, ctx.snd_nxt,
        "without observed autottl, runtime drop-guard must engage badseq"
    );

    // Oob with autottl=true updates OobByte ttl_override
    let auto_oob = TcpDesyncConfig {
        mode: TcpDesyncMode::Oob,
        split_markers: parse_split_markers("midsld").unwrap(),
        autottl: true,
        fake_ttl: None,
        ..TcpDesyncConfig::default()
    };
    let oob_plan = plan_tcp_desync(&ch, &auto_oob).unwrap();
    let oob_obs = awgm_desync::apply_observed_ttl(&oob_plan, Some(&obs));
    assert!(oob_obs.actions.iter().any(|a| matches!(
        a,
        TcpPlanAction::OobByte {
            ttl_override: Some(7),
            ..
        }
    )));
}

#[cfg(unix)]
#[tokio::test]
async fn r4_dialer_bounds_wire_attempts_for_non_replayable_and_backoff_flows() {
    use awgm_desync::{DesyncDialerConfig, DesyncTcpDialer, FlowVia};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    // 1. Non-replayable HTTP POST sends strictly once on the wire (attempts == 1, no duplicate).
    let post_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let post_addr = post_listener.local_addr().unwrap();
    let post_payload =
        b"POST /submit HTTP/1.1\r\nHost: post.example\r\nContent-Length: 4\r\n\r\ndata";
    let post_len = post_payload.len();
    let post_srv = tokio::spawn(async move {
        let (mut s, _) = post_listener.accept().await.unwrap();
        let mut buf = vec![0u8; post_len];
        s.read_exact(&mut buf).await.unwrap();
        buf
    });

    let cache = Arc::new(
        AdaptiveStrategyCache::new(
            ProfileCatalog::socket_safe_tcp(),
            AdaptiveCacheConfig {
                require_non_raw: true,
                ..AdaptiveCacheConfig::default()
            },
        )
        .unwrap(),
    );
    let dialer = DesyncTcpDialer::new(
        cache.clone(),
        None,
        None,
        DesyncDialerConfig {
            max_redials: 4,
            first_response_timeout: Duration::from_millis(200),
            ..DesyncDialerConfig::default()
        },
    )
    .unwrap();
    let dialed = dialer
        .dial_with_payload(
            post_addr,
            TargetHint::host("post.example", post_addr.port()),
            post_payload,
        )
        .await
        .unwrap();
    assert_eq!(dialed.via, FlowVia::Desync);
    assert_eq!(dialed.attempts, 1);
    drop(dialed);
    assert_eq!(post_srv.await.unwrap(), post_payload);

    // 2. When cache is in backoff and no fallback is configured, `max_wire_tries = 1` still limits
    //    a failing replayable handshake to strictly 1 wire attempt (even with `max_redials = 4`).
    let drop_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let drop_addr = drop_listener.local_addr().unwrap();
    let accepted = Arc::new(portable_atomic::AtomicUsize::new(0));
    let accepted_c = Arc::clone(&accepted);
    let drop_srv = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok((s, _)) = drop_listener.accept().await else {
                break;
            };
            accepted_c.fetch_add(1, portable_atomic::Ordering::SeqCst);
            drop(s);
        }
    });

    let target = TargetHint::host("backoff-wire.example", drop_addr.port());
    // Exhaust all socket-safe profiles so `select_candidates` enters backoff (`in_backoff == true`).
    for p in ProfileCatalog::socket_safe_tcp().profiles() {
        for _ in 0..3 {
            cache.record_failure(&target, &p.id, FailureKind::Reset);
        }
    }
    let ch = build_fake_tls_client_hello("backoff-wire.example", 0).unwrap();
    assert!(
        dialer
            .dial_with_payload(drop_addr, target, &ch)
            .await
            .is_err(),
        "all-drop server during backoff must fail"
    );
    drop_srv.abort();
    let _ = drop_srv.await;
    assert_eq!(
        accepted.load(portable_atomic::Ordering::SeqCst),
        1,
        "backoff flow must make at most 1 wire attempt despite keeping max_redials candidates"
    );
}
