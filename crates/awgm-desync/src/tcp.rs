use std::io::Write;
use std::net::SocketAddr;
use std::time::Duration;

use portable_atomic::{AtomicU32, Ordering};
use serde::{Deserialize, Serialize};
use socket2::Socket;

/// Process-wide non-zero IPv4/IPv6 fragment ID allocator preventing reassembly collisions
/// across concurrent connections sharing the same `(src_ip, dst_ip, protocol)`.
static NEXT_IP_FRAG_ID: AtomicU32 = AtomicU32::new(1);

fn next_frag_id() -> u32 {
    loop {
        let id = NEXT_IP_FRAG_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 && (id as u16) != 0 {
            return id;
        }
    }
}

use crate::error::{DesyncError, Result};
use crate::parser::{
    HostAnchors, SplitMarker, fragment_tls_record, parse_split_markers, parse_tls_client_hello,
    resolve_split_positions,
};
#[cfg(target_os = "linux")]
use crate::sock::LinuxRawTcpSession;
use crate::sock::{
    DEFAULT_FALLBACK_TTL, SynAckObs, TcpRawContext, TtlGuard, send_oob_byte, send_raw_ip_packet,
    set_tcp_nodelay,
};
#[cfg(unix)]
use crate::sock::{is_native_ipv6, send_oob_raw_fd};
use crate::wire::{
    Ipv6ExtHeader, MAX_RAW_TCP_PAYLOAD, TcpSegmentParams, build_fake_tls_client_hello,
    build_tcp_packet, fragment_ip_packet, replace_tls_record_sni,
};

/// Maximum number of fake packet repeats allowed per TCP handshake.
pub const MAX_TCP_REPEATS: u8 = 16;

/// Default decoy SNI used when generating synthetic fake TLS ClientHello packets.
pub const DEFAULT_FAKE_SNI: &str = "www.google.com";

/// TCP desync transformation mode (compatible with `firc` / Zapret2 modes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpDesyncMode {
    #[default]
    None,
    Split,
    MultiSplit,
    TlsRec,
    Disorder,
    MultiDisorder,
    Fake,
    FakeSplit,
    FakeDisorder,
    Oob,
    DisOob,
    HostFakeSplit,
}

impl TcpDesyncMode {
    /// Returns `true` if this mode relies on raw IP/TCP packet injection (`CAP_NET_RAW` + `TCP_REPAIR`)
    /// to preserve TCP stream integrity on real servers.
    pub const fn requires_raw_socket(self) -> bool {
        matches!(
            self,
            Self::Disorder
                | Self::MultiDisorder
                | Self::Fake
                | Self::FakeSplit
                | Self::FakeDisorder
                | Self::DisOob
                | Self::HostFakeSplit
        )
    }

    pub const fn uses_fake(self) -> bool {
        matches!(
            self,
            Self::Fake
                | Self::FakeSplit
                | Self::FakeDisorder
                | Self::HostFakeSplit
                | Self::Oob
                | Self::DisOob
        )
    }
}

/// Segment emission order for split / disorder strategies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentOrder {
    #[default]
    Forward,
    Reverse,
    /// Send non-host segments first and the segment carrying the SNI/Host last.
    HostLast,
}

/// Placement of fake packets relative to real TCP segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FakePlacement {
    #[default]
    Before,
    Between,
    BeforeBetween,
    PerSegment,
}

/// TCP/IP header fooling modifiers applied to fake/decoy packets so the real server drops them
/// while intermediate DPI processes them.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TcpFooling {
    /// Shift TCP sequence number (`badseq`, default `-10000` or `-payload_len`).
    #[serde(default)]
    pub badseq: bool,
    /// Optional explicit signed TCP sequence delta (Zapret2 `tcp_seq=...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq_offset: Option<i32>,
    /// Shift TCP acknowledgment number (`badack`, `-0x7fff_ffff` or custom).
    #[serde(default)]
    pub badack: bool,
    /// Optional explicit signed TCP ack delta (Zapret2 `tcp_ack=...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_offset: Option<i32>,
    /// Corrupt TCP checksum (`badsum`).
    #[serde(default)]
    pub badsum: bool,
    /// Append a 16-byte TCP MD5 signature option (`md5`, RFC 2385).
    #[serde(default)]
    pub md5: bool,
    /// Backdate TCP Timestamp (`ts` / `badtimestamp`; default `-600_000` or custom Zapret2 `tcp_ts`).
    #[serde(default)]
    pub bad_timestamp: bool,
    /// Optional explicit signed TCP timestamp delta (e.g., `-1000` in Zapret2 Golden F1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_offset: Option<i32>,
    /// Place TCP Timestamp option ahead of NOP padding (`tcp_ts_up`).
    #[serde(default)]
    pub ts_first: bool,
    /// Clear TCP ACK flag on fake data segment (`datanoack`).
    #[serde(default)]
    pub data_no_ack: bool,
    /// Insert IPv6 Hop-by-Hop extension header.
    #[serde(default)]
    pub ipv6_hopbyhop: bool,
    /// Insert IPv6 Destination Options extension header.
    #[serde(default)]
    pub ipv6_destopt: bool,
    /// IP-layer fragment size in bytes (8-byte aligned, e.g., 48).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipfrag_size: Option<u16>,
}

impl TcpFooling {
    /// Parses a `firc` / Zapret2 underscore- or comma-separated fooling string
    /// (e.g. `"badseq"`, `"md5_ts"`, `"md5_ts_up"`, `"badseq_badack_badsum"`, `"none"`).
    pub fn parse(spec: &str) -> Result<Self> {
        let mut f = Self::default();
        let trimmed = spec.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            return Ok(f);
        }
        for group in trimmed.split([',', '+']) {
            let group_trimmed = group.trim();
            if group_trimmed.is_empty() {
                return Err(DesyncError::InvalidProfile(format!(
                    "empty fooling token in '{spec}'"
                )));
            }
            let mut parts = group_trimmed.split('_').peekable();
            while let Some(raw_tok) = parts.next() {
                let t = raw_tok.trim();
                if t.is_empty() {
                    return Err(DesyncError::InvalidProfile(format!(
                        "empty fooling token in '{spec}'"
                    )));
                }
                let low = t.to_ascii_lowercase();
                if low == "ts"
                    && parts
                        .peek()
                        .is_some_and(|next| next.trim().eq_ignore_ascii_case("up"))
                {
                    let _ = parts.next();
                    f.ts_first = true;
                    continue;
                }
                match low.as_str() {
                    "none" => {}
                    "badseq" => f.badseq = true,
                    "badack" => f.badack = true,
                    "badsum" => f.badsum = true,
                    "md5" => f.md5 = true,
                    "ts" | "badtimestamp" => f.bad_timestamp = true,
                    "tsup" => f.ts_first = true,
                    "datanoack" => f.data_no_ack = true,
                    "hopbyhop" => f.ipv6_hopbyhop = true,
                    "destopt" => f.ipv6_destopt = true,
                    "ipfrag" => f.ipfrag_size = Some(48),
                    _ => {
                        return Err(DesyncError::InvalidProfile(format!(
                            "unknown TCP fooling token '{t}'"
                        )));
                    }
                }
            }
        }
        if f.ipv6_hopbyhop && f.ipv6_destopt {
            return Err(DesyncError::InvalidProfile(
                "hopbyhop and destopt cannot be combined".into(),
            ));
        }
        Ok(f)
    }

    pub fn validate(&self) -> Result<()> {
        if self.ipv6_hopbyhop && self.ipv6_destopt {
            return Err(DesyncError::InvalidProfile(
                "hopbyhop and destopt cannot be combined".into(),
            ));
        }
        if let Some(sz) = self.ipfrag_size
            && sz < 8
        {
            return Err(DesyncError::InvalidProfile(format!(
                "ipfrag_size {sz} must be >= 8 bytes"
            )));
        }
        Ok(())
    }

    /// Returns `true` if at least one server-drop fooling mechanism is active (`badseq`,
    /// non-zero `seq_offset`, `badack`, non-zero `ack_offset`, `badsum`, `md5`,
    /// `bad_timestamp`, non-zero `ts_offset`, or `data_no_ack`).
    ///
    /// Modifiers that only reshape framing (`ipfrag_size`, IPv6 extension headers, `ts_first`)
    /// do NOT guarantee that the real remote TCP stack drops a fake packet on their own.
    pub const fn has_drop_fooling(&self) -> bool {
        self.badseq
            || matches!(self.seq_offset, Some(v) if v != 0)
            || self.badack
            || matches!(self.ack_offset, Some(v) if v != 0)
            || self.badsum
            || self.md5
            || self.bad_timestamp
            || matches!(self.ts_offset, Some(v) if v != 0)
            || self.data_no_ack
    }

    pub const fn has_any(&self) -> bool {
        self.has_drop_fooling()
            || self.ts_first
            || self.ipv6_hopbyhop
            || self.ipv6_destopt
            || matches!(self.ipfrag_size, Some(n) if n > 0)
    }
}

/// Complete configuration for one TCP desync execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpDesyncConfig {
    pub mode: TcpDesyncMode,
    /// Split markers (e.g. `1,midsld`, `sni+1`, `midhost`).
    #[serde(default)]
    pub split_markers: Vec<SplitMarker>,
    /// Apply TLS record fragmentation before TCP-level splitting/faking (`tlsrec_first`).
    #[serde(default)]
    pub tlsrec_first: bool,
    /// Optional separate TLS record split markers (falls back to `split_markers` / `midhost`).
    #[serde(default)]
    pub tlsrec_markers: Vec<SplitMarker>,
    /// Segment order for split/disorder modes.
    #[serde(default)]
    pub segment_order: SegmentOrder,
    /// Fake packet TTL (`1..=255`); `None` keeps socket default TTL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fake_ttl: Option<u8>,
    /// Infer fake packet TTL dynamically from peer SYN-ACK TTL (`hops - 1`, `autottl`).
    #[serde(default)]
    pub autottl: bool,
    /// Number of fake packets sent per placement point (`1..=16`).
    #[serde(default = "default_one")]
    pub repeats: u8,
    /// Placement of fake packets relative to real segments.
    #[serde(default)]
    pub fake_placement: FakePlacement,
    /// Decoy SNI embedded into synthetic or SNI-replaced fake TLS ClientHello packets.
    #[serde(default = "default_fake_sni")]
    pub fake_sni: String,
    /// Optional explicit fake payload bytes (overrides synthetic TLS ClientHello generation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_fake_payload: Option<Vec<u8>>,
    /// Extra TLS padding extension bytes added to synthetic fake ClientHello (`0..=4096`).
    #[serde(default)]
    pub fake_tls_pad: usize,
    /// Header fooling modifiers for fake/decoy packets.
    #[serde(default)]
    pub fooling: TcpFooling,
    /// TCP sequence overlap bytes for `seqovl` strategies (`0` = disabled).
    #[serde(default)]
    pub seqovl: u16,
    /// Out-of-band urgent byte sent in `Oob` / `DisOob` modes (default `b'a'`).
    #[serde(default = "default_oob_byte")]
    pub oob_byte: u8,
    /// Inter-segment delay in milliseconds (capped at 500 ms).
    #[serde(default)]
    pub delay_ms: u16,
    /// Delay after sending fake packet(s) in milliseconds (capped at 500 ms).
    #[serde(default)]
    pub fake_delay_ms: u16,
}

const fn default_one() -> u8 {
    1
}

fn default_fake_sni() -> String {
    DEFAULT_FAKE_SNI.to_string()
}

const fn default_oob_byte() -> u8 {
    b'a'
}

impl Default for TcpDesyncConfig {
    fn default() -> Self {
        Self {
            mode: TcpDesyncMode::Split,
            split_markers: vec![SplitMarker::semantic(
                crate::parser::MarkerAnchor::MidSld,
                0,
            )],
            tlsrec_first: false,
            tlsrec_markers: Vec::new(),
            segment_order: SegmentOrder::Forward,
            fake_ttl: None,
            autottl: false,
            repeats: 1,
            fake_placement: FakePlacement::Before,
            fake_sni: DEFAULT_FAKE_SNI.to_string(),
            custom_fake_payload: None,
            fake_tls_pad: 0,
            fooling: TcpFooling::default(),
            seqovl: 0,
            oob_byte: b'a',
            delay_ms: 0,
            fake_delay_ms: 0,
        }
    }
}

impl TcpDesyncConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(ttl) = self.fake_ttl
            && ttl == 0
        {
            return Err(DesyncError::InvalidProfile(
                "fake_ttl must be in 1..=255".into(),
            ));
        }
        if self.repeats > MAX_TCP_REPEATS {
            return Err(DesyncError::InvalidProfile(format!(
                "repeats {} exceeds maximum {MAX_TCP_REPEATS}",
                self.repeats
            )));
        }
        if self.delay_ms > 500 || self.fake_delay_ms > 500 {
            return Err(DesyncError::InvalidProfile(
                "TCP desync delay must be <= 500ms".into(),
            ));
        }
        if self.fake_tls_pad > 4096 {
            return Err(DesyncError::InvalidProfile(format!(
                "fake_tls_pad {} exceeds maximum 4096",
                self.fake_tls_pad
            )));
        }
        let sni = self.fake_sni.trim();
        if !sni.is_empty() && !crate::parser::is_valid_hostname_bytes(sni.as_bytes()) {
            return Err(DesyncError::InvalidProfile(format!(
                "invalid TCP fake_sni hostname '{}'",
                self.fake_sni
            )));
        }
        self.fooling.validate()?;
        Ok(())
    }

    /// Convenience helper to set split markers from a Zapret2/firc spec string.
    pub fn with_split_spec(mut self, spec: &str) -> Result<Self> {
        self.split_markers = parse_split_markers(spec)?;
        Ok(self)
    }
}

/// One planned action emitted by [`plan_tcp_desync`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpPlanAction {
    /// Real payload segment at `seq_offset` from the start of the transformed payload.
    RealSegment {
        seq_offset: usize,
        data: Vec<u8>,
        /// Optional temporary TTL override (none = normal socket TTL).
        ttl_override: Option<u8>,
        /// Optional sequence-overlap decoy prefix bytes (`seqovl`).
        seqovl_prefix_len: usize,
        /// Optional IP-layer fragment size in bytes (`fooling=ipfrag`).
        ipfrag_size: Option<u16>,
    },
    /// Fake/decoy packet at `seq_offset` intended to be dropped before reaching the real server.
    FakeSegment {
        seq_offset: usize,
        data: Vec<u8>,
        ttl: Option<u8>,
        fooling: TcpFooling,
    },
    /// Send a single TCP Out-Of-Band (`MSG_OOB`) byte.
    OobByte {
        byte: u8,
        ttl_override: Option<u8>,
        /// Header fooling modifiers applied when materialized as a raw packet (`DisOob`).
        fooling: TcpFooling,
    },
    /// Wait between segments/fakes.
    Delay(Duration),
}

/// Complete deterministic plan for sending a TCP handshake payload with desync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpDesyncPlan {
    pub mode: TcpDesyncMode,
    /// Full transformed real payload (identical to original unless TLS record fragmentation applied).
    pub transformed_payload: Vec<u8>,
    /// True if raw IP/TCP injection is required to preserve exact segment order or inject fakes.
    pub requires_raw: bool,
    /// True if fake segments should adopt observed SYN-ACK `autottl` when available.
    pub autottl: bool,
    pub actions: Vec<TcpPlanAction>,
}

/// Plans all TCP desync actions for `payload` under `cfg` without performing any syscalls.
pub fn plan_tcp_desync(payload: &[u8], cfg: &TcpDesyncConfig) -> Result<TcpDesyncPlan> {
    cfg.validate()?;
    if payload.is_empty() {
        return Ok(TcpDesyncPlan {
            mode: cfg.mode,
            transformed_payload: Vec::new(),
            requires_raw: false,
            autottl: false,
            actions: Vec::new(),
        });
    }

    if cfg.mode == TcpDesyncMode::None {
        return Ok(TcpDesyncPlan {
            mode: TcpDesyncMode::None,
            transformed_payload: payload.to_vec(),
            requires_raw: false,
            autottl: false,
            actions: vec![TcpPlanAction::RealSegment {
                seq_offset: 0,
                data: payload.to_vec(),
                ttl_override: None,
                seqovl_prefix_len: 0,
                ipfrag_size: None,
            }],
        });
    }

    // Step 1: Optional TLS record fragmentation (`TlsRec` mode or `tlsrec_first`).
    let orig_anchors = HostAnchors::detect(payload);
    let mut working = payload.to_vec();
    let mut tls_record_boundaries: Vec<usize> = Vec::new();
    let mut applied_tls_cuts: Vec<usize> = Vec::new();
    if (cfg.mode == TcpDesyncMode::TlsRec || cfg.tlsrec_first)
        && let Ok(tls_info) = parse_tls_client_hello(payload)
    {
        let tls_anchors = HostAnchors::from_tls(&tls_info);
        let markers = if !cfg.tlsrec_markers.is_empty() {
            &cfg.tlsrec_markers
        } else if !cfg.split_markers.is_empty() {
            &cfg.split_markers
        } else {
            &[SplitMarker::semantic(
                crate::parser::MarkerAnchor::MidSld,
                0,
            )][..]
        };
        let mut cuts = resolve_split_positions(markers, &tls_anchors, tls_info.record_range.1);
        cuts.retain(|&c| c > 5);
        if cuts.is_empty() && tls_info.record_range.1 > 7 {
            cuts.push(6); // Split 1 byte into the handshake payload as universal fallback.
        }
        if let Ok(fragged) = fragment_tls_record(payload, &cuts)
            && fragged.len() != payload.len()
        {
            // Record both wire boundaries and original-payload cut offsets so semantic TCP markers
            // (`sni+1`, `midsld`, `endhost`) translate accurately across inserted 5-byte headers.
            let recs = crate::parser::scan_tls_records(&fragged);
            let mut orig_cursor = 5usize;
            for r in &recs {
                let pay_len = r.payload_range.1.saturating_sub(r.payload_range.0);
                orig_cursor = orig_cursor.saturating_add(pay_len);
                if orig_cursor < tls_info.record_range.1 {
                    tls_record_boundaries.push(r.record_range.1);
                    applied_tls_cuts.push(orig_cursor);
                } else {
                    break;
                }
            }
            working = fragged;
        }
    }

    // Translate semantic anchors accurately when `tlsrec_first` / `TlsRec` inserted 5-byte headers.
    let shift_offset = |o: usize| -> usize {
        let inserted = applied_tls_cuts.iter().filter(|&&c| c <= o).count();
        o.saturating_add(inserted.saturating_mul(5))
    };
    let anchors = if applied_tls_cuts.is_empty() {
        orig_anchors
    } else {
        HostAnchors {
            host_start: orig_anchors.host_start.map(shift_offset),
            mid_host: orig_anchors.mid_host.map(shift_offset),
            mid_sld: orig_anchors.mid_sld.map(shift_offset),
            host_end: orig_anchors.host_end.map(shift_offset),
            sni_ext: orig_anchors.sni_ext.map(shift_offset),
            ext_len: orig_anchors.ext_len.map(shift_offset),
        }
    };
    let host_offset = anchors.host_start.unwrap_or(0);
    let real_ipfrag = cfg.fooling.ipfrag_size.filter(|&n| n > 0);
    let seqovl_for = |off: usize| -> usize { if off == 0 { usize::from(cfg.seqovl) } else { 0 } };

    if cfg.mode == TcpDesyncMode::TlsRec {
        let mut segs = if tls_record_boundaries.is_empty() {
            vec![(0usize, working.as_slice())]
        } else {
            slice_at_cuts(&working, &tls_record_boundaries)
        };
        apply_segment_order(&mut segs, cfg.segment_order, host_offset);
        let is_out_of_order = segs.windows(2).any(|w| w[0].0 > w[1].0);
        let mut actions = Vec::with_capacity(segs.len());
        for (idx, (off, slice)) in segs.into_iter().enumerate() {
            if idx > 0 && cfg.delay_ms > 0 {
                actions.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                    cfg.delay_ms,
                ))));
            }
            actions.push(TcpPlanAction::RealSegment {
                seq_offset: off,
                data: slice.to_vec(),
                ttl_override: None,
                seqovl_prefix_len: seqovl_for(off),
                ipfrag_size: real_ipfrag,
            });
        }
        return Ok(TcpDesyncPlan {
            mode: cfg.mode,
            transformed_payload: working,
            requires_raw: is_out_of_order || cfg.seqovl > 0 || real_ipfrag.is_some(),
            autottl: cfg.autottl,
            actions,
        });
    }

    // Step 2: Resolve TCP split cuts against the working payload (`Fake` keeps real payload unsplit).
    let mut cuts = if cfg.mode == TcpDesyncMode::Fake {
        Vec::new()
    } else if applied_tls_cuts.is_empty() {
        resolve_split_positions(&cfg.split_markers, &anchors, working.len())
    } else {
        let mut translated = Vec::with_capacity(cfg.split_markers.len());
        for m in &cfg.split_markers {
            if m.anchor == crate::parser::MarkerAnchor::Offset {
                translated.extend(resolve_split_positions(&[*m], &anchors, working.len()));
            } else {
                for orig_pos in resolve_split_positions(&[*m], &orig_anchors, payload.len()) {
                    let mapped = shift_offset(orig_pos);
                    if mapped > 0 && mapped < working.len() {
                        translated.push(mapped);
                    }
                }
            }
        }
        translated.sort_unstable();
        translated.dedup();
        translated
    };
    if cuts.is_empty() && cfg.mode != TcpDesyncMode::Fake {
        // Fallback cut: TLS record boundary if fragmented, else byte 1 (or 2 if TLS record).
        if !tls_record_boundaries.is_empty() {
            cuts = tls_record_boundaries.clone();
        } else if working.len() > 2 {
            let fallback = anchors.mid_sld.or(anchors.mid_host).unwrap_or(2);
            if fallback > 0 && fallback < working.len() {
                cuts.push(fallback);
            } else {
                cuts.push(1);
            }
        } else if working.len() == 2 {
            cuts.push(1);
        }
    }

    let mut segments = slice_at_cuts(&working, &cuts);
    let effective_order = match cfg.mode {
        TcpDesyncMode::Disorder
        | TcpDesyncMode::MultiDisorder
        | TcpDesyncMode::FakeDisorder
        | TcpDesyncMode::DisOob
            if cfg.segment_order == SegmentOrder::Forward =>
        {
            SegmentOrder::Reverse
        }
        _ => cfg.segment_order,
    };

    apply_segment_order(&mut segments, effective_order, host_offset);

    let is_out_of_order = segments.windows(2).any(|w| w[0].0 > w[1].0);
    let needs_raw = cfg.mode.requires_raw_socket()
        || (cfg.mode == TcpDesyncMode::Oob && cfg.fooling.has_any())
        || is_out_of_order
        || cfg.seqovl > 0
        || real_ipfrag.is_some();

    let mut actions = Vec::new();
    let repeats = cfg.repeats.max(1);

    // Step 3: Build mode-specific actions.
    match cfg.mode {
        TcpDesyncMode::Split | TcpDesyncMode::MultiSplit => {
            for (i, (off, slice)) in segments.iter().enumerate() {
                if i > 0 && cfg.delay_ms > 0 {
                    actions.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                        cfg.delay_ms,
                    ))));
                }
                actions.push(TcpPlanAction::RealSegment {
                    seq_offset: *off,
                    data: slice.to_vec(),
                    ttl_override: None,
                    seqovl_prefix_len: seqovl_for(*off),
                    ipfrag_size: real_ipfrag,
                });
            }
        }
        TcpDesyncMode::Disorder | TcpDesyncMode::MultiDisorder => {
            for (i, (off, slice)) in segments.iter().enumerate() {
                if i > 0 && cfg.delay_ms > 0 {
                    actions.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                        cfg.delay_ms,
                    ))));
                }
                actions.push(TcpPlanAction::RealSegment {
                    seq_offset: *off,
                    data: slice.to_vec(),
                    ttl_override: None,
                    seqovl_prefix_len: seqovl_for(*off),
                    ipfrag_size: real_ipfrag,
                });
            }
        }
        TcpDesyncMode::Oob | TcpDesyncMode::DisOob => {
            let mut oob_fooling = cfg.fooling.clone();
            if needs_raw
                && !cfg.autottl
                && cfg.fake_ttl.is_none()
                && !oob_fooling.has_drop_fooling()
            {
                // Raw OOB/DisOob MUST NOT collide with RealSegment { seq_offset: 0 }.
                oob_fooling.badseq = true;
                if oob_fooling.seq_offset == Some(0) {
                    oob_fooling.seq_offset = None;
                }
            }
            if segments.len() == 1 {
                actions.push(TcpPlanAction::OobByte {
                    byte: cfg.oob_byte,
                    ttl_override: cfg.fake_ttl,
                    fooling: oob_fooling,
                });
                if cfg.fake_delay_ms > 0 {
                    actions.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                        cfg.fake_delay_ms,
                    ))));
                }
                let (off, slice) = segments[0];
                actions.push(TcpPlanAction::RealSegment {
                    seq_offset: off,
                    data: slice.to_vec(),
                    ttl_override: None,
                    seqovl_prefix_len: seqovl_for(off),
                    ipfrag_size: real_ipfrag,
                });
            } else {
                for (i, (off, slice)) in segments.iter().enumerate() {
                    if i > 0 && cfg.delay_ms > 0 {
                        actions.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                            cfg.delay_ms,
                        ))));
                    }
                    if i == 1 {
                        actions.push(TcpPlanAction::OobByte {
                            byte: cfg.oob_byte,
                            ttl_override: cfg.fake_ttl,
                            fooling: oob_fooling.clone(),
                        });
                        if cfg.fake_delay_ms > 0 {
                            actions.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                                cfg.fake_delay_ms,
                            ))));
                        }
                    }
                    actions.push(TcpPlanAction::RealSegment {
                        seq_offset: *off,
                        data: slice.to_vec(),
                        ttl_override: None,
                        seqovl_prefix_len: seqovl_for(*off),
                        ipfrag_size: real_ipfrag,
                    });
                }
            }
        }
        TcpDesyncMode::Fake
        | TcpDesyncMode::FakeSplit
        | TcpDesyncMode::FakeDisorder
        | TcpDesyncMode::HostFakeSplit => {
            // Pass the original unfragmented payload so HostFakeSplit can replace SNI even when
            // `tlsrec_first` fragmented `working` into multiple TLS records.
            let fake_payload = build_fake_payload_for_mode(payload, cfg)?;
            let mut fake_fooling = cfg.fooling.clone();
            if !cfg.autottl && cfg.fake_ttl.is_none() && !fake_fooling.has_drop_fooling() {
                // Guarantee a fake packet never silently corrupts the real server stream.
                fake_fooling.badseq = true;
                if fake_fooling.seq_offset == Some(0) {
                    fake_fooling.seq_offset = None;
                }
            }
            let emit_fakes = |out: &mut Vec<TcpPlanAction>, seq_offset: usize| {
                for _ in 0..repeats {
                    out.push(TcpPlanAction::FakeSegment {
                        seq_offset,
                        data: fake_payload.clone(),
                        ttl: cfg.fake_ttl,
                        fooling: fake_fooling.clone(),
                    });
                }
                if cfg.fake_delay_ms > 0 {
                    out.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                        cfg.fake_delay_ms,
                    ))));
                }
            };

            match cfg.fake_placement {
                FakePlacement::Before => {
                    emit_fakes(&mut actions, 0);
                    for (i, (off, slice)) in segments.iter().enumerate() {
                        if i > 0 && cfg.delay_ms > 0 {
                            actions.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                                cfg.delay_ms,
                            ))));
                        }
                        actions.push(TcpPlanAction::RealSegment {
                            seq_offset: *off,
                            data: slice.to_vec(),
                            ttl_override: None,
                            seqovl_prefix_len: seqovl_for(*off),
                            ipfrag_size: real_ipfrag,
                        });
                    }
                }
                FakePlacement::Between => {
                    if segments.len() == 1 {
                        emit_fakes(&mut actions, 0);
                    }
                    for (i, (off, slice)) in segments.iter().enumerate() {
                        if i > 0 && cfg.delay_ms > 0 {
                            actions.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                                cfg.delay_ms,
                            ))));
                        }
                        if i == 1 {
                            emit_fakes(&mut actions, *off);
                        }
                        actions.push(TcpPlanAction::RealSegment {
                            seq_offset: *off,
                            data: slice.to_vec(),
                            ttl_override: None,
                            seqovl_prefix_len: seqovl_for(*off),
                            ipfrag_size: real_ipfrag,
                        });
                    }
                }
                FakePlacement::BeforeBetween => {
                    emit_fakes(&mut actions, 0);
                    for (i, (off, slice)) in segments.iter().enumerate() {
                        if i > 0 && cfg.delay_ms > 0 {
                            actions.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                                cfg.delay_ms,
                            ))));
                        }
                        if i == 1 {
                            emit_fakes(&mut actions, *off);
                        }
                        actions.push(TcpPlanAction::RealSegment {
                            seq_offset: *off,
                            data: slice.to_vec(),
                            ttl_override: None,
                            seqovl_prefix_len: seqovl_for(*off),
                            ipfrag_size: real_ipfrag,
                        });
                    }
                }
                FakePlacement::PerSegment => {
                    for (i, (off, slice)) in segments.iter().enumerate() {
                        if i > 0 && cfg.delay_ms > 0 {
                            actions.push(TcpPlanAction::Delay(Duration::from_millis(u64::from(
                                cfg.delay_ms,
                            ))));
                        }
                        emit_fakes(&mut actions, *off);
                        actions.push(TcpPlanAction::RealSegment {
                            seq_offset: *off,
                            data: slice.to_vec(),
                            ttl_override: None,
                            seqovl_prefix_len: seqovl_for(*off),
                            ipfrag_size: real_ipfrag,
                        });
                    }
                }
            }
        }
        TcpDesyncMode::None | TcpDesyncMode::TlsRec => unreachable!(),
    }

    Ok(TcpDesyncPlan {
        mode: cfg.mode,
        transformed_payload: working,
        requires_raw: needs_raw,
        autottl: cfg.autottl,
        actions,
    })
}

fn build_fake_payload_for_mode(working: &[u8], cfg: &TcpDesyncConfig) -> Result<Vec<u8>> {
    if let Some(custom) = &cfg.custom_fake_payload
        && !custom.is_empty()
    {
        return Ok(custom.clone());
    }
    let decoy_sni = if cfg.fake_sni.trim().is_empty() {
        DEFAULT_FAKE_SNI
    } else {
        cfg.fake_sni.trim()
    };
    if cfg.mode == TcpDesyncMode::HostFakeSplit
        && let Ok(replaced) = replace_tls_record_sni(working, decoy_sni)
    {
        return Ok(replaced);
    }
    build_fake_tls_client_hello(decoy_sni, cfg.fake_tls_pad)
}

fn slice_at_cuts<'a>(buf: &'a [u8], cuts: &[usize]) -> Vec<(usize, &'a [u8])> {
    let mut out = Vec::with_capacity(cuts.len() + 1);
    let mut start = 0usize;
    for &cut in cuts {
        if cut > start && cut < buf.len() {
            out.push((start, &buf[start..cut]));
            start = cut;
        }
    }
    if start < buf.len() {
        out.push((start, &buf[start..]));
    }
    out
}

fn apply_segment_order(segments: &mut [(usize, &[u8])], order: SegmentOrder, host_offset: usize) {
    if segments.len() <= 1 {
        return;
    }
    match order {
        SegmentOrder::Forward => {}
        SegmentOrder::Reverse => segments.reverse(),
        SegmentOrder::HostLast => {
            if let Some(pos) = segments
                .iter()
                .position(|(off, s)| *off <= host_offset && host_offset < off + s.len())
            {
                let last = segments.len() - 1;
                if pos < last {
                    segments[pos..=last].rotate_left(1);
                }
            }
        }
    }
}

/* -------------------------------------------------------------------------- */
/*  Wire-level IPv4/IPv6 + TCP packet materialization for raw injection       */
/* -------------------------------------------------------------------------- */

/// One materialized raw wire packet (or delay) ready for [`RawPacketSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawWireOp {
    Packet { bytes: Vec<u8>, dst: SocketAddr },
    Delay(Duration),
}

/// Converts a [`TcpDesyncPlan`] and [`TcpRawContext`] into exact IPv4/IPv6 + TCP wire packets,
/// applying `badseq`, `badack`, `badsum`, `md5`, `ts`, `datanoack`, IPv6 extension headers,
/// `seqovl`, `pmtu` bounds, and optional IP fragmentation.
pub fn materialize_tcp_raw_ops(
    plan: &TcpDesyncPlan,
    ctx: &TcpRawContext,
) -> Result<Vec<RawWireOp>> {
    let mut ops = Vec::with_capacity(plan.actions.len());
    let src = crate::sock::normalize_socket_addr(ctx.src);
    let dst = crate::sock::normalize_socket_addr(ctx.dst);
    let is_v6 = dst.is_ipv6();
    let pmtu = usize::from(ctx.pmtu);
    let base_ttl = if ctx.hop_limit == 0 {
        DEFAULT_FALLBACK_TTL
    } else {
        ctx.hop_limit
    };

    let wire_hdr_len = |ext: Ipv6ExtHeader, has_ts: bool, has_md5: bool| -> usize {
        let ip_len = if is_v6 {
            40 + usize::from(ext != Ipv6ExtHeader::None) * 8
        } else {
            20
        };
        let tcp_len = 20 + usize::from(has_ts) * 12 + usize::from(has_md5) * 20;
        ip_len + tcp_len
    };

    struct AppliedFooling {
        seq: u32,
        ack: u32,
        timestamp: Option<(u32, u32)>,
        md5_sig: Option<[u8; 16]>,
        ipv6_ext: Ipv6ExtHeader,
    }

    let apply_fooling_headers = |seq_offset: usize,
                                 payload_len: usize,
                                 ttl_override: Option<u8>,
                                 fooling: &TcpFooling,
                                 force_drop_guard: bool|
     -> Result<AppliedFooling> {
        let mut seq = ctx.snd_nxt.wrapping_add(seq_offset as u32);
        if let Some(delta) = fooling.seq_offset.filter(|&d| d != 0) {
            seq = seq.wrapping_add_signed(delta);
        } else if fooling.badseq
            || (force_drop_guard && ttl_override.is_none() && !fooling.has_drop_fooling())
        {
            let shift = (seq_offset as u32)
                .saturating_add(payload_len as u32)
                .max(10_000);
            seq = seq.wrapping_sub(shift);
        }

        let mut ack = ctx.rcv_nxt;
        if let Some(delta) = fooling.ack_offset.filter(|&d| d != 0) {
            ack = ack.wrapping_add_signed(delta);
        } else if fooling.badack {
            ack = ack.wrapping_sub(0x7fff_ffff);
        }

        let ts_delta = fooling.ts_offset.filter(|&d| d != 0);
        let timestamp = match (ctx.timestamp, ts_delta, fooling.bad_timestamp) {
            (Some((tv, te)), Some(delta), _) => Some((tv.wrapping_add_signed(delta), te)),
            (Some((tv, te)), None, true) => Some((tv.wrapping_sub(600_000), te)),
            (Some(ts), None, false) => Some(ts),
            (None, Some(_), _) | (None, None, true) => {
                return Err(DesyncError::InvalidProfile(
                    "TCP timestamp fooling requires negotiated TCP timestamps".into(),
                ));
            }
            (None, None, false) => None,
        };

        let md5_sig = if fooling.md5 {
            let mut sig = [0xaa; 16];
            let _ = getrandom::getrandom(&mut sig);
            Some(sig)
        } else {
            None
        };

        let ipv6_ext = if fooling.ipv6_hopbyhop {
            Ipv6ExtHeader::HopByHop
        } else if fooling.ipv6_destopt {
            Ipv6ExtHeader::DestOpt
        } else {
            Ipv6ExtHeader::None
        };

        Ok(AppliedFooling {
            seq,
            ack,
            timestamp,
            md5_sig,
            ipv6_ext,
        })
    };

    let clamp_frag_size = |frag_size: u16| -> Result<usize> {
        let requested = usize::from(frag_size);
        if pmtu == 0 {
            return Ok(requested);
        }
        let frag_hdr_ovh = if is_v6 { 48usize } else { 20usize };
        let max_frag = pmtu.saturating_sub(frag_hdr_ovh) & !7usize;
        if max_frag < 8 {
            return Err(DesyncError::InvalidProfile(format!(
                "PMTU {pmtu} is too small for IP fragmentation"
            )));
        }
        Ok(requested.min(max_frag))
    };

    for action in &plan.actions {
        match action {
            TcpPlanAction::Delay(d) => ops.push(RawWireOp::Delay(*d)),
            TcpPlanAction::OobByte {
                byte,
                ttl_override,
                fooling,
            } => {
                let b = [*byte];
                let af = apply_fooling_headers(0, b.len(), *ttl_override, fooling, true)?;
                let sp = TcpSegmentParams {
                    src,
                    dst,
                    seq: af.seq,
                    ack: af.ack,
                    window: ctx.rcv_win,
                    ttl: ttl_override.unwrap_or(base_ttl),
                    ip_id: 0,
                    tcp_flags: 0x18,
                    flags_set: 0x20,
                    flags_unset: 0,
                    data_no_ack: fooling.data_no_ack,
                    urgent: true,
                    corrupt_checksum: fooling.badsum,
                    timestamp: af.timestamp,
                    ts_first: fooling.ts_first,
                    md5_sig: af.md5_sig,
                    ipv6_ext: af.ipv6_ext,
                    payload: &b,
                };
                let pkt = build_tcp_packet(&sp)?;
                if let Some(frag_size) = fooling.ipfrag_size
                    && frag_size > 0
                {
                    let eff_frag = clamp_frag_size(frag_size)?;
                    let frags = fragment_ip_packet(&pkt, eff_frag, next_frag_id())?;
                    for f in frags {
                        ops.push(RawWireOp::Packet { bytes: f, dst });
                    }
                } else {
                    ops.push(RawWireOp::Packet { bytes: pkt, dst });
                }
            }
            TcpPlanAction::RealSegment {
                seq_offset,
                data,
                ttl_override,
                seqovl_prefix_len,
                ipfrag_size,
            } => {
                let real_frag = ipfrag_size.filter(|&n| n > 0);
                let hdr_len = wire_hdr_len(Ipv6ExtHeader::None, ctx.timestamp.is_some(), false);
                let max_payload = if real_frag.is_some() || pmtu == 0 {
                    MAX_RAW_TCP_PAYLOAD
                } else {
                    pmtu.checked_sub(hdr_len)
                        .filter(|&m| m > 0)
                        .ok_or_else(|| {
                            DesyncError::InvalidProfile(format!(
                                "PMTU {pmtu} is too small for {hdr_len}-byte IP/TCP headers"
                            ))
                        })?
                        .min(MAX_RAW_TCP_PAYLOAD)
                };

                let emit_real =
                    |ops: &mut Vec<RawWireOp>, seq: u32, payload: &[u8]| -> Result<()> {
                        let sp = TcpSegmentParams {
                            src,
                            dst,
                            seq,
                            ack: ctx.rcv_nxt,
                            window: ctx.rcv_win,
                            ttl: ttl_override.unwrap_or(base_ttl),
                            ip_id: 0,
                            tcp_flags: 0x18,
                            flags_set: 0,
                            flags_unset: 0,
                            data_no_ack: false,
                            urgent: false,
                            corrupt_checksum: false,
                            timestamp: ctx.timestamp,
                            ts_first: false,
                            md5_sig: None,
                            ipv6_ext: Ipv6ExtHeader::None,
                            payload,
                        };
                        let pkt = build_tcp_packet(&sp)?;
                        if let Some(frag_size) = real_frag {
                            let eff_frag = clamp_frag_size(frag_size)?;
                            let frags = fragment_ip_packet(&pkt, eff_frag, next_frag_id())?;
                            for f in frags {
                                ops.push(RawWireOp::Packet { bytes: f, dst });
                            }
                        } else {
                            ops.push(RawWireOp::Packet { bytes: pkt, dst });
                        }
                        Ok(())
                    };

                if data.len() <= max_payload {
                    let eff_ovl = if *seqovl_prefix_len > 0 {
                        (*seqovl_prefix_len).min(max_payload.saturating_sub(data.len()))
                    } else {
                        0
                    };
                    if eff_ovl > 0 {
                        let mut ovl = vec![0u8; eff_ovl];
                        ovl.extend_from_slice(data);
                        let seq = ctx
                            .snd_nxt
                            .wrapping_add(*seq_offset as u32)
                            .wrapping_sub(eff_ovl as u32);
                        emit_real(&mut ops, seq, &ovl)?;
                    } else {
                        let seq = ctx.snd_nxt.wrapping_add(*seq_offset as u32);
                        emit_real(&mut ops, seq, data)?;
                    }
                } else {
                    // Chunk oversized real segments to respect PMTU / MAX_RAW_TCP_PAYLOAD.
                    let mut pos = 0usize;
                    if *seqovl_prefix_len > 0 && max_payload > 1 {
                        let eff_ovl = (*seqovl_prefix_len).min(max_payload / 2);
                        let first_real = max_payload - eff_ovl;
                        let mut ovl = vec![0u8; eff_ovl + first_real];
                        ovl[eff_ovl..].copy_from_slice(&data[..first_real]);
                        let seq = ctx
                            .snd_nxt
                            .wrapping_add(*seq_offset as u32)
                            .wrapping_sub(eff_ovl as u32);
                        emit_real(&mut ops, seq, &ovl)?;
                        pos = first_real;
                    }
                    while pos < data.len() {
                        let end = (pos + max_payload).min(data.len());
                        let seq = ctx
                            .snd_nxt
                            .wrapping_add(seq_offset.saturating_add(pos) as u32);
                        emit_real(&mut ops, seq, &data[pos..end])?;
                        pos = end;
                    }
                }
            }
            TcpPlanAction::FakeSegment {
                seq_offset,
                data,
                ttl,
                fooling,
            } => {
                let af = apply_fooling_headers(*seq_offset, data.len(), *ttl, fooling, true)?;
                let fake_frag = fooling.ipfrag_size.filter(|&n| n > 0);
                let hdr_len =
                    wire_hdr_len(af.ipv6_ext, af.timestamp.is_some(), af.md5_sig.is_some());
                let max_fake_payload = if fake_frag.is_some() || pmtu == 0 {
                    MAX_RAW_TCP_PAYLOAD
                } else {
                    pmtu.checked_sub(hdr_len)
                        .filter(|&m| m > 0)
                        .ok_or_else(|| {
                            DesyncError::InvalidProfile(format!(
                                "PMTU {pmtu} is too small for {hdr_len}-byte fake IP/TCP headers"
                            ))
                        })?
                        .min(MAX_RAW_TCP_PAYLOAD)
                };
                let fake_payload = &data[..data.len().min(max_fake_payload)];

                let sp = TcpSegmentParams {
                    src,
                    dst,
                    seq: af.seq,
                    ack: af.ack,
                    window: ctx.rcv_win,
                    ttl: ttl.unwrap_or(base_ttl),
                    ip_id: 0,
                    tcp_flags: 0x18,
                    flags_set: 0,
                    flags_unset: 0,
                    data_no_ack: fooling.data_no_ack,
                    urgent: false,
                    corrupt_checksum: fooling.badsum,
                    timestamp: af.timestamp,
                    ts_first: fooling.ts_first,
                    md5_sig: af.md5_sig,
                    ipv6_ext: af.ipv6_ext,
                    payload: fake_payload,
                };
                let pkt = build_tcp_packet(&sp)?;
                if let Some(frag_size) = fake_frag {
                    let eff_frag = clamp_frag_size(frag_size)?;
                    let frags = fragment_ip_packet(&pkt, eff_frag, next_frag_id())?;
                    for f in frags {
                        ops.push(RawWireOp::Packet { bytes: f, dst });
                    }
                } else {
                    ops.push(RawWireOp::Packet { bytes: pkt, dst });
                }
            }
        }
    }
    Ok(ops)
}

/// Sink abstraction for transmitting raw IP packets (real Linux `SOCK_RAW` or test recorder).
pub trait RawPacketSink {
    fn send_raw(&mut self, packet: &[u8], dst: SocketAddr) -> Result<usize>;
}

/// Production Linux raw IP packet sink (`SOCK_RAW` + `IP_HDRINCL` / `IPV6_HDRINCL`).
#[derive(Debug, Default, Clone)]
pub struct LinuxRawPacketSink {
    pub mark: Option<u32>,
    pub bind_dev: Option<String>,
}

impl RawPacketSink for LinuxRawPacketSink {
    fn send_raw(&mut self, packet: &[u8], dst: SocketAddr) -> Result<usize> {
        send_raw_ip_packet(packet, dst, self.mark, self.bind_dev.as_deref())
    }
}

/* -------------------------------------------------------------------------- */
/*  Safe Stream Executor (unprivileged TCP sockets + loopback testable)       */
/* -------------------------------------------------------------------------- */

/// Executes a non-raw [`TcpDesyncPlan`] (`None`, `Split`, `MultiSplit`, `TlsRec`, `Oob`) directly
/// on a connected [`socket2::Socket`], applying `TCP_NODELAY` and RAII [`TtlGuard`].
///
/// Refuses plans containing raw-only fake segments or out-of-order segments (which would corrupt
/// a kernel TCP stream if written directly to the stream socket); pass a [`TcpRawContext`] and
/// [`RawPacketSink`] to [`execute_tcp_raw_plan`] for raw strategies.
pub fn execute_tcp_stream_plan(sock: &Socket, is_v6: bool, plan: &TcpDesyncPlan) -> Result<usize> {
    if plan.requires_raw {
        return Err(DesyncError::Unsupported(format!(
            "TCP desync mode {:?} requires raw packet injection (use execute_tcp_raw_plan)",
            plan.mode
        )));
    }
    set_tcp_nodelay(sock, true)?;

    let mut total_written = 0usize;
    let mut writer = sock;
    for action in &plan.actions {
        match action {
            TcpPlanAction::RealSegment {
                data, ttl_override, ..
            } => {
                if let Some(ttl) = ttl_override {
                    let _guard = TtlGuard::enter(sock, is_v6, *ttl)?;
                    writer.write_all(data)?;
                } else {
                    writer.write_all(data)?;
                }
                total_written += data.len();
            }
            TcpPlanAction::OobByte {
                byte, ttl_override, ..
            } => {
                if let Some(ttl) = ttl_override {
                    let _guard = TtlGuard::enter(sock, is_v6, *ttl)?;
                    send_oob_byte(sock, *byte)?;
                } else {
                    send_oob_byte(sock, *byte)?;
                }
            }
            TcpPlanAction::Delay(d) => {
                if !d.is_zero() {
                    std::thread::sleep(*d);
                }
            }
            TcpPlanAction::FakeSegment { .. } => {
                return Err(DesyncError::Unsupported(
                    "FakeSegment cannot be written directly to kernel TCP stream".into(),
                ));
            }
        }
    }
    Ok(total_written)
}

/// Async version of [`execute_tcp_stream_plan`] for [`tokio::net::TcpStream`], using non-blocking
/// readiness waits, cancel-safe synchronous [`TtlGuard`] scopes, and `tokio::time::sleep`.
#[cfg(unix)]
pub async fn execute_tcp_stream_plan_tokio(
    stream: &mut tokio::net::TcpStream,
    plan: &TcpDesyncPlan,
) -> Result<usize> {
    use std::os::fd::{AsFd, AsRawFd};
    use tokio::io::{AsyncWriteExt, Interest};

    if plan.requires_raw {
        return Err(DesyncError::Unsupported(format!(
            "TCP desync mode {:?} requires raw packet injection",
            plan.mode
        )));
    }
    stream
        .set_nodelay(true)
        .map_err(|source| DesyncError::SocketOption {
            option: "TCP_NODELAY",
            source,
        })?;
    let is_v6 = stream.peer_addr().map(is_native_ipv6).unwrap_or(false);

    // Clone the fd lazily only when an action actually needs temporary TTL override.
    let needs_ttl = plan.actions.iter().any(|a| {
        matches!(
            a,
            TcpPlanAction::RealSegment {
                ttl_override: Some(_),
                ..
            } | TcpPlanAction::OobByte {
                ttl_override: Some(_),
                ..
            }
        )
    });
    let dup_sock = if needs_ttl {
        let fd = stream.as_fd();
        let sock_ref = socket2::SockRef::from(&fd);
        Some(sock_ref.try_clone()?)
    } else {
        None
    };

    let mut total_written = 0usize;
    for action in &plan.actions {
        match action {
            TcpPlanAction::RealSegment {
                data, ttl_override, ..
            } => {
                if let Some(ttl) = ttl_override {
                    let sock_ref = dup_sock
                        .as_ref()
                        .expect("dup_sock initialized when ttl_override is present");
                    let mut written = 0usize;
                    while written < data.len() {
                        stream.writable().await?;
                        // Never hold TtlGuard across `.await` so cancellation always restores TTL.
                        let res = {
                            let _guard = TtlGuard::enter(sock_ref, is_v6, *ttl)?;
                            stream.try_write(&data[written..])
                        };
                        match res {
                            Ok(0) => {
                                return Err(DesyncError::Io(std::io::Error::new(
                                    std::io::ErrorKind::WriteZero,
                                    "failed to write TCP segment",
                                )));
                            }
                            Ok(n) => written += n,
                            Err(ref e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock
                                        | std::io::ErrorKind::Interrupted
                                ) =>
                            {
                                continue;
                            }
                            Err(e) => return Err(DesyncError::Io(e)),
                        }
                    }
                } else {
                    stream.write_all(data).await?;
                }
                total_written += data.len();
            }
            TcpPlanAction::OobByte {
                byte, ttl_override, ..
            } => loop {
                stream.writable().await?;
                let fd = stream.as_raw_fd();
                // Keep TtlGuard strictly synchronous around the non-blocking `try_io` send.
                let res = if let Some(ttl) = ttl_override {
                    let sock_ref = dup_sock
                        .as_ref()
                        .expect("dup_sock initialized when ttl_override is present");
                    let _guard = TtlGuard::enter(sock_ref, is_v6, *ttl)?;
                    stream.try_io(Interest::WRITABLE, || send_oob_raw_fd(fd, *byte))
                } else {
                    stream.try_io(Interest::WRITABLE, || send_oob_raw_fd(fd, *byte))
                };
                match res {
                    Ok(_) => break,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(source) => {
                        return Err(DesyncError::SocketOption {
                            option: "MSG_OOB",
                            source,
                        });
                    }
                }
            },
            TcpPlanAction::Delay(d) => {
                if !d.is_zero() {
                    tokio::time::sleep(*d).await;
                }
            }
            TcpPlanAction::FakeSegment { .. } => {
                return Err(DesyncError::Unsupported(
                    "FakeSegment cannot be written directly to kernel TCP stream".into(),
                ));
            }
        }
    }
    Ok(total_written)
}

/// Executes a materialized raw wire plan against `sink` (synchronous).
pub fn execute_tcp_raw_plan<S: RawPacketSink>(
    plan: &TcpDesyncPlan,
    ctx: &TcpRawContext,
    sink: &mut S,
) -> Result<usize> {
    let ops = materialize_tcp_raw_ops(plan, ctx)?;
    let mut packets_sent = 0usize;
    for op in ops {
        match op {
            RawWireOp::Packet { bytes, dst } => {
                sink.send_raw(&bytes, dst)?;
                packets_sent += 1;
            }
            RawWireOp::Delay(d) => {
                if !d.is_zero() {
                    std::thread::sleep(d);
                }
            }
        }
    }
    Ok(packets_sent)
}

/// Maximum flight size queued into kernel `TCP_SEND_QUEUE` while `TCP_REPAIR` is active
/// (matching `DESYNC_MAX_QUEUED_FLIGHT` in `hoaxisr/firc`).
pub const MAX_QUEUED_RAW_FLIGHT: usize = 65_536;

/// Returns `true` when `plan` must transmit its `RealSegment`s over raw IP sockets while holding
/// `TCP_REPAIR` (out-of-order segments, `seqovl`, IP fragmentation, interleaved fakes after real
/// segments, or raw-fooled OOB). Otherwise only leading `FakeSegment`s need raw injection and the
/// real segments can be written directly over the kernel TCP stream.
pub fn plan_needs_raw_real_segments(plan: &TcpDesyncPlan) -> bool {
    let mut saw_real = false;
    let mut expected_off = 0usize;
    for action in &plan.actions {
        match action {
            TcpPlanAction::RealSegment {
                seq_offset,
                data,
                seqovl_prefix_len,
                ipfrag_size,
                ..
            } => {
                saw_real = true;
                if *seq_offset != expected_off
                    || *seqovl_prefix_len > 0
                    || ipfrag_size.is_some_and(|n| n > 0)
                {
                    return true;
                }
                expected_off = expected_off.saturating_add(data.len());
            }
            TcpPlanAction::FakeSegment { .. } => {
                if saw_real {
                    return true;
                }
            }
            TcpPlanAction::OobByte { fooling, .. } => {
                saw_real = true;
                if fooling.has_any() || plan.mode == TcpDesyncMode::DisOob {
                    return true;
                }
            }
            TcpPlanAction::Delay(_) => {}
        }
    }
    expected_off != plan.transformed_payload.len()
}

/// Returns a plan with observed SYN-ACK `autottl` substituted into `FakeSegment` and `OobByte`
/// TTL overrides when `plan.autottl` is enabled and `obs` carries a positive `fake_ttl`.
pub fn apply_observed_ttl<'a>(
    plan: &'a TcpDesyncPlan,
    obs: Option<&SynAckObs>,
) -> std::borrow::Cow<'a, TcpDesyncPlan> {
    let Some(ft) = obs.map(|o| o.fake_ttl).filter(|&t| t > 0) else {
        return std::borrow::Cow::Borrowed(plan);
    };
    if !plan.autottl {
        return std::borrow::Cow::Borrowed(plan);
    }
    let mut cloned = plan.clone();
    for action in &mut cloned.actions {
        match action {
            TcpPlanAction::FakeSegment { ttl, .. } => {
                *ttl = Some(ft);
            }
            TcpPlanAction::OobByte { ttl_override, .. } => {
                *ttl_override = Some(ft);
            }
            TcpPlanAction::RealSegment { .. } | TcpPlanAction::Delay(_) => {}
        }
    }
    std::borrow::Cow::Owned(cloned)
}

#[cfg(unix)]
async fn write_all_with_deadline(
    stream: &mut tokio::net::TcpStream,
    data: &[u8],
    deadline: std::time::Instant,
) -> Result<usize> {
    use tokio::io::AsyncWriteExt;

    let rem = deadline.saturating_duration_since(std::time::Instant::now());
    if rem.is_zero() {
        return Err(DesyncError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "TCP desync stream write timed out",
        )));
    }
    match tokio::time::timeout(rem, stream.write_all(data)).await {
        Ok(Ok(())) => Ok(data.len()),
        Ok(Err(e)) => Err(DesyncError::Io(e)),
        Err(_) => Err(DesyncError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "TCP desync stream write timed out",
        ))),
    }
}

#[cfg(unix)]
async fn execute_stream_with_deadline(
    stream: &mut tokio::net::TcpStream,
    plan: &TcpDesyncPlan,
    deadline: std::time::Instant,
) -> Result<usize> {
    let rem = deadline.saturating_duration_since(std::time::Instant::now());
    if rem.is_zero() {
        return Err(DesyncError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "TCP desync stream plan timed out",
        )));
    }
    match tokio::time::timeout(rem, execute_tcp_stream_plan_tokio(stream, plan)).await {
        Ok(res) => res,
        Err(_) => Err(DesyncError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "TCP desync stream plan timed out",
        ))),
    }
}

/// Async Linux `TCP_REPAIR` + `SOCK_RAW`/`IP_HDRINCL` executor for raw TCP desync plans
/// (`disorder`, `fake`, `fake_split`, `fake_disorder`, `hostfakesplit`, `disoob`, `zapret-1..481`).
#[cfg(unix)]
pub async fn execute_tcp_raw_plan_tokio(
    stream: &mut tokio::net::TcpStream,
    plan: &TcpDesyncPlan,
    obs: Option<&SynAckObs>,
    send_timeout: Duration,
) -> Result<usize> {
    let send_deadline = std::time::Instant::now()
        .checked_add(send_timeout)
        .unwrap_or_else(|| std::time::Instant::now() + Duration::from_secs(3600));
    if !plan.requires_raw {
        let eff_plan = apply_observed_ttl(plan, obs);
        return execute_stream_with_deadline(stream, &eff_plan, send_deadline).await;
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (stream, obs, send_deadline);
        return Err(DesyncError::Unsupported(format!(
            "TCP desync mode {:?} requires Linux raw packet injection",
            plan.mode
        )));
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;
        use std::time::Instant;

        let eff_plan = apply_observed_ttl(plan, obs);
        let send_real_raw = plan_needs_raw_real_segments(&eff_plan);
        if send_real_raw && eff_plan.transformed_payload.len() > MAX_QUEUED_RAW_FLIGHT {
            // Flight exceeds safe TCP_REPAIR queue bound: fall back cleanly to normal stream write
            // without injecting duplicate raw segments.
            return write_all_with_deadline(stream, &eff_plan.transformed_payload, send_deadline)
                .await;
        }

        let mut session = LinuxRawTcpSession::open(stream.as_fd(), send_real_raw, obs)?;
        if session.carried_data() {
            drop(session);
            return write_all_with_deadline(stream, &eff_plan.transformed_payload, send_deadline)
                .await;
        }

        if send_real_raw {
            // Materialize raw wire operations BEFORE mutating kernel TCP_SEND_QUEUE via queue_sent
            // so pure failures (e.g. peer did not negotiate TCP timestamps for a `ts` preset) never
            // leave unsplit bytes queued in TCP_SEND_QUEUE on exit from TCP_REPAIR.
            let ops = materialize_tcp_raw_ops(&eff_plan, session.raw_ctx())?;
            session.queue_sent(&eff_plan.transformed_payload)?;
            for op in ops {
                match op {
                    RawWireOp::Packet { bytes, dst } => {
                        let rem = send_deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            return Err(DesyncError::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "raw TCP desync send timed out",
                            )));
                        }
                        session.send_raw_packet_async(&bytes, dst, rem).await?;
                    }
                    RawWireOp::Delay(d) => {
                        if !d.is_zero() {
                            let rem = send_deadline.saturating_duration_since(Instant::now());
                            if rem.is_zero() || d > rem {
                                return Err(DesyncError::Io(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "raw TCP desync send timed out",
                                )));
                            }
                            tokio::time::sleep(d).await;
                        }
                    }
                }
            }
            session.leave_repair()?;
            drop(session);
            return Ok(eff_plan.transformed_payload.len());
        }

        // Fake-only raw mode (e.g. `fake` or forward `fake_split` without seqovl/ipfrag):
        // emit leading fakes via raw IP socket, then transmit real segments over kernel TCP stream.
        let first_real_idx = eff_plan
            .actions
            .iter()
            .position(|a| {
                matches!(
                    a,
                    TcpPlanAction::RealSegment { .. } | TcpPlanAction::OobByte { .. }
                )
            })
            .unwrap_or(eff_plan.actions.len());

        let fake_prefix_plan = TcpDesyncPlan {
            mode: eff_plan.mode,
            transformed_payload: Vec::new(),
            requires_raw: true,
            autottl: false,
            actions: eff_plan.actions[..first_real_idx].to_vec(),
        };
        let fake_ops = materialize_tcp_raw_ops(&fake_prefix_plan, session.raw_ctx())?;
        for op in fake_ops {
            match op {
                RawWireOp::Packet { bytes, dst } => {
                    let rem = send_deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(DesyncError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "raw TCP fake send timed out",
                        )));
                    }
                    session.send_raw_packet_async(&bytes, dst, rem).await?;
                }
                RawWireOp::Delay(d) => {
                    if !d.is_zero() {
                        let rem = send_deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() || d > rem {
                            return Err(DesyncError::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "raw TCP fake send timed out",
                            )));
                        }
                        tokio::time::sleep(d).await;
                    }
                }
            }
        }
        drop(session);

        let real_suffix_plan = TcpDesyncPlan {
            mode: eff_plan.mode,
            transformed_payload: eff_plan.transformed_payload.clone(),
            requires_raw: false,
            autottl: false,
            actions: eff_plan.actions[first_real_idx..].to_vec(),
        };
        execute_stream_with_deadline(stream, &real_suffix_plan, send_deadline).await
    }
}

/// Unified async TCP desync executor dispatching to the stream executor for socket-safe plans
/// and the Linux `TCP_REPAIR` + `SOCK_RAW` executor for raw plans.
#[cfg(unix)]
pub async fn execute_tcp_plan_tokio(
    stream: &mut tokio::net::TcpStream,
    plan: &TcpDesyncPlan,
    obs: Option<&SynAckObs>,
    send_timeout: Duration,
) -> Result<usize> {
    if plan.requires_raw {
        execute_tcp_raw_plan_tokio(stream, plan, obs, send_timeout).await
    } else {
        let send_deadline = std::time::Instant::now()
            .checked_add(send_timeout)
            .unwrap_or_else(|| std::time::Instant::now() + Duration::from_secs(3600));
        let eff_plan = apply_observed_ttl(plan, obs);
        execute_stream_with_deadline(stream, &eff_plan, send_deadline).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_desync_config_validate_rejects_oversized_fake_tls_pad() {
        let mut cfg = TcpDesyncConfig {
            fake_tls_pad: 4096,
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());

        cfg.fake_tls_pad = 4097;
        assert!(matches!(
            cfg.validate(),
            Err(DesyncError::InvalidProfile(_))
        ));

        cfg.fake_tls_pad = 100_000_000;
        assert!(matches!(
            cfg.validate(),
            Err(DesyncError::InvalidProfile(_))
        ));
    }
}
