use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::{DesyncError, Result};
use crate::parser::{MarkerAnchor, SplitMarker, parse_split_markers};
use crate::quic::{QuicDesyncConfig, QuicFakeKind, QuicFrameOrder};
use crate::tcp::{FakePlacement, SegmentOrder, TcpDesyncConfig, TcpDesyncMode, TcpFooling};

/// Protocol family targeted by a [`DesyncProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileProtocol {
    Tcp,
    Quic,
}

/// A named DPI-bypass profile compatible with Zapret2 / `firc` desync presets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesyncProfile {
    pub id: String,
    pub description: String,
    pub protocol: ProfileProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<TcpDesyncConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic: Option<QuicDesyncConfig>,
}

impl DesyncProfile {
    pub fn tcp(
        id: impl Into<String>,
        description: impl Into<String>,
        cfg: TcpDesyncConfig,
    ) -> Self {
        Self {
            id: id.into(),
            description: description.into(),
            protocol: ProfileProtocol::Tcp,
            tcp: Some(cfg),
            quic: None,
        }
    }

    pub fn quic(
        id: impl Into<String>,
        description: impl Into<String>,
        cfg: QuicDesyncConfig,
    ) -> Self {
        Self {
            id: id.into(),
            description: description.into(),
            protocol: ProfileProtocol::Quic,
            tcp: None,
            quic: Some(cfg),
        }
    }

    /// Returns `true` if executing this TCP profile requires raw IP/TCP socket privileges.
    pub fn requires_raw(&self) -> bool {
        self.tcp.as_ref().is_some_and(|c| {
            if c.mode == TcpDesyncMode::None {
                return false;
            }
            c.mode.requires_raw_socket()
                || (c.mode == TcpDesyncMode::Oob && c.fooling.has_any())
                || c.segment_order != SegmentOrder::Forward
                || c.seqovl > 0
                || c.fooling.ipfrag_size.is_some_and(|n| n > 0)
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(DesyncError::InvalidProfile("profile id is empty".into()));
        }
        match self.protocol {
            ProfileProtocol::Tcp => {
                let tcp = self.tcp.as_ref().ok_or_else(|| {
                    DesyncError::InvalidProfile(format!(
                        "TCP profile '{}' missing tcp config",
                        self.id
                    ))
                })?;
                tcp.validate()
            }
            ProfileProtocol::Quic => {
                let quic = self.quic.as_ref().ok_or_else(|| {
                    DesyncError::InvalidProfile(format!(
                        "QUIC profile '{}' missing quic config",
                        self.id
                    ))
                })?;
                quic.validate()
            }
        }
    }
}

/// Ordered catalog of desync profiles for lookup and adaptive selection.
#[derive(Debug, Clone)]
pub struct ProfileCatalog {
    profiles: Vec<DesyncProfile>,
    index: HashMap<String, usize>,
}

impl ProfileCatalog {
    pub fn from_profiles(profiles: Vec<DesyncProfile>) -> Result<Self> {
        let mut deduped = Vec::with_capacity(profiles.len());
        let mut index = HashMap::with_capacity(profiles.len());
        for p in profiles {
            p.validate()?;
            if index.contains_key(&p.id) {
                continue;
            }
            let pos = deduped.len();
            index.insert(p.id.clone(), pos);
            deduped.push(p);
        }
        if deduped.is_empty() {
            return Err(DesyncError::InvalidProfile(
                "profile catalog cannot be empty".into(),
            ));
        }
        Ok(Self {
            profiles: deduped,
            index,
        })
    }

    /// Curated default TCP catalog compatible with Zapret2 Golden/Silver champions and `firc` presets.
    pub fn default_tcp() -> Self {
        let profiles = vec![
            // Fast socket-safe split first (works on non-DPI / light DPI without raw sockets).
            preset_tcp_split(),
            // Top real-world Zapret2 Golden/Silver champions (verified against TSPU & PQ Chrome).
            preset_zapret_2(),
            preset_zapret_22(),
            preset_zapret_23(),
            preset_zapret_57(),
            preset_zapret_15(),
            preset_zapret_63(),
            preset_zapret_345(),
            preset_zapret_21(),
            preset_zapret_48(),
            preset_zapret_1(),
            preset_zapret_33(),
            preset_zapret_73(),
            preset_zapret_190(),
            preset_zapret_202(),
            preset_zapret_481(),
            preset_zapret_12(),
            // Classic firc / GoodbyeDPI presets (GT1..GT4, disorder, tlsrec, fake, oob).
            preset_tcp_disorder(),
            preset_tcp_tlsrec(),
            preset_tcp_multi_split(),
            preset_tcp_oob(),
            preset_tcp_fake(),
            preset_tcp_fake_split(),
            preset_tcp_fake_disorder(),
            preset_tcp_hostfakesplit(),
            preset_gt1(),
            preset_gt2(),
            preset_gt3(),
            preset_gt4(),
            preset_tcp_none(),
        ];
        Self::from_profiles(profiles).expect("built-in TCP profile catalog must be valid")
    }

    /// Socket-safe TCP catalog containing only profiles that execute on unprivileged TCP streams.
    pub fn socket_safe_tcp() -> Self {
        let profiles = vec![
            preset_tcp_split(),
            preset_tcp_tlsrec(),
            preset_tcp_multi_split(),
            preset_tlsrec_split(),
            preset_tcp_oob(),
            preset_tcp_none(),
        ];
        Self::from_profiles(profiles).expect("built-in socket-safe TCP catalog must be valid")
    }

    /// Full 25-slot Adaptive QUIC catalog (`quic-0` passthrough + 24 Golden QUIC profiles
    /// matching `hoaxisr/firc` `dsyqgold.c`).
    pub fn default_quic() -> Self {
        let mut profiles = Vec::with_capacity(25);
        profiles.push(DesyncProfile::quic(
            "quic-0",
            "none (passthrough)",
            QuicDesyncConfig::default(),
        ));
        for id in 1u8..=24u8 {
            profiles.push(golden_quic_profile(id).expect("golden QUIC id 1..=24 is valid"));
        }
        Self::from_profiles(profiles).expect("built-in QUIC profile catalog must be valid")
    }

    pub fn profiles(&self) -> &[DesyncProfile] {
        &self.profiles
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&DesyncProfile> {
        self.index.get(id).map(|&i| &self.profiles[i])
    }

    pub fn index_of(&self, id: &str) -> Option<usize> {
        self.index.get(id).copied()
    }
}

/// Resolves any named Zapret2 / `firc` preset (`split`, `disorder`, `tlsrec`, `fake`, `fake_split`,
/// `oob`, `GT1`..`GT4`, `zapret-2`, `quic-1`..`quic-24`, etc.).
pub fn preset_by_name(name: &str) -> Result<DesyncProfile> {
    let key = name.trim();
    if key.is_empty() {
        return Err(DesyncError::InvalidProfile("empty preset name".into()));
    }
    let lower = key.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("quic-") {
        let id: u8 = rest
            .parse()
            .map_err(|_| DesyncError::InvalidProfile(format!("unknown QUIC preset '{name}'")))?;
        if id == 0 {
            return Ok(DesyncProfile::quic(
                "quic-0",
                "none (passthrough)",
                QuicDesyncConfig::default(),
            ));
        }
        return golden_quic_profile(id);
    }

    if let Some(rest) = lower.strip_prefix("zapret-")
        && let Ok(num) = rest.parse::<u16>()
        && let Some(profile) = golden_zapret_profile(num)
    {
        return Ok(profile);
    }

    match lower.as_str() {
        "none" | "passthrough" => Ok(preset_tcp_none()),
        "split" => Ok(preset_tcp_split()),
        "multi_split" | "multisplit" => Ok(preset_tcp_multi_split()),
        "tlsrec" => Ok(preset_tcp_tlsrec()),
        "tlsrec_split" => Ok(preset_tlsrec_split()),
        "disorder" => Ok(preset_tcp_disorder()),
        "multi_disorder" | "multidisorder" => Ok(preset_tcp_multi_disorder()),
        "fake" => Ok(preset_tcp_fake()),
        "fake_split" | "fakedsplit" => Ok(preset_tcp_fake_split()),
        "fake_disorder" | "fakeddisorder" => Ok(preset_tcp_fake_disorder()),
        "oob" => Ok(preset_tcp_oob()),
        "disoob" => Ok(preset_tcp_disoob()),
        "hostfakesplit" => Ok(preset_tcp_hostfakesplit()),
        "gt1" => Ok(preset_gt1()),
        "gt2" => Ok(preset_gt2()),
        "gt3" => Ok(preset_gt3()),
        "gt4" => Ok(preset_gt4()),
        "zapret-48" => Ok(preset_zapret_48()),
        "zapret-57" => Ok(preset_zapret_57()),
        "zapret-63" => Ok(preset_zapret_63()),
        "zapret-73" => Ok(preset_zapret_73()),
        "zapret-190" => Ok(preset_zapret_190()),
        "zapret-202" => Ok(preset_zapret_202()),
        "zapret-345" => Ok(preset_zapret_345()),
        "zapret-481" => Ok(preset_zapret_481()),
        _ => Err(DesyncError::InvalidProfile(format!(
            "unknown desync preset '{name}'"
        ))),
    }
}

/// Parses a `firc` / `awg-manager` key=value strategy string (e.g.
/// `"mode=fake_split split_pos=1,midsld fooling=badseq ttl=3 repeats=4 tlsrec_first=true"`).
pub fn parse_tcp_strategy_spec(spec: &str) -> Result<TcpDesyncConfig> {
    apply_tcp_strategy_spec(TcpDesyncConfig::default(), spec)
}

/// Applies a `firc` / `awg-manager` key=value strategy string on top of an existing `base`
/// `TcpDesyncConfig` so `preset -> strategy -> explicit fields` layering preserves unset preset
/// parameters (unless `preset=...` appears inside `spec`).
pub fn apply_tcp_strategy_spec(mut cfg: TcpDesyncConfig, spec: &str) -> Result<TcpDesyncConfig> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(cfg);
    }

    // First pass: check if `preset=...` is present (case-insensitive) so explicit overrides layer cleanly.
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    for tok in &tokens {
        if let Some((k, val)) = tok.split_once('=')
            && k.trim().eq_ignore_ascii_case("preset")
        {
            let p = preset_by_name(val)?;
            if let Some(tcp) = p.tcp {
                cfg = tcp;
            } else {
                return Err(DesyncError::InvalidProfile(format!(
                    "preset '{val}' is not a TCP profile"
                )));
            }
        }
    }

    let mut explicit_seq_offset: Option<i32> = None;
    let mut explicit_ack_offset: Option<i32> = None;
    let mut explicit_ts_offset: Option<i32> = None;

    for tok in tokens {
        let Some((k, v)) = tok.split_once('=') else {
            return Err(DesyncError::InvalidProfile(format!(
                "expected key=value token, got '{tok}'"
            )));
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "preset" => {}
            "mode" => {
                cfg.mode = match v.to_ascii_lowercase().as_str() {
                    "none" => TcpDesyncMode::None,
                    "split" => TcpDesyncMode::Split,
                    "multi_split" | "multisplit" => TcpDesyncMode::MultiSplit,
                    "tlsrec" => TcpDesyncMode::TlsRec,
                    "disorder" => TcpDesyncMode::Disorder,
                    "multi_disorder" | "multidisorder" => TcpDesyncMode::MultiDisorder,
                    "fake" => TcpDesyncMode::Fake,
                    "fake_split" | "fakedsplit" => TcpDesyncMode::FakeSplit,
                    "fake_disorder" | "fakeddisorder" => TcpDesyncMode::FakeDisorder,
                    "oob" => TcpDesyncMode::Oob,
                    "disoob" => TcpDesyncMode::DisOob,
                    "hostfakesplit" => TcpDesyncMode::HostFakeSplit,
                    _ => {
                        return Err(DesyncError::InvalidProfile(format!(
                            "unknown TCP desync mode '{v}'"
                        )));
                    }
                };
            }
            "split_pos" | "pos" => {
                cfg.split_markers = parse_split_markers(v)?;
            }
            "tlsrec_pos" => {
                cfg.tlsrec_markers = parse_split_markers(v)?;
            }
            "tlsrec_first" => {
                cfg.tlsrec_first = parse_bool_flag(v)?;
            }
            "segment_order" | "order" => {
                cfg.segment_order = match v.to_ascii_lowercase().as_str() {
                    "forward" | "normal" => SegmentOrder::Forward,
                    "reverse" | "rev" => SegmentOrder::Reverse,
                    "host_last" | "host-last" => SegmentOrder::HostLast,
                    _ => {
                        return Err(DesyncError::InvalidProfile(format!(
                            "unknown segment_order '{v}'"
                        )));
                    }
                };
            }
            "ttl" | "fake_ttl" | "ip_ttl" => {
                let ttl: u8 = v
                    .parse()
                    .map_err(|_| DesyncError::InvalidProfile(format!("invalid ttl '{v}'")))?;
                cfg.fake_ttl = if ttl == 0 { None } else { Some(ttl) };
            }
            "autottl" => {
                cfg.autottl = parse_bool_flag(v)?;
            }
            "repeats" => {
                cfg.repeats = v
                    .parse()
                    .map_err(|_| DesyncError::InvalidProfile(format!("invalid repeats '{v}'")))?;
            }
            "fooling" => {
                cfg.fooling = TcpFooling::parse(v)?;
                if let Some(off) = explicit_seq_offset {
                    cfg.fooling.seq_offset = Some(off);
                }
                if let Some(off) = explicit_ack_offset {
                    cfg.fooling.ack_offset = Some(off);
                }
                if let Some(off) = explicit_ts_offset {
                    cfg.fooling.ts_offset = Some(off);
                }
            }
            "tcp_seq" => {
                let off: i32 = v
                    .parse()
                    .map_err(|_| DesyncError::InvalidProfile(format!("invalid tcp_seq '{v}'")))?;
                explicit_seq_offset = Some(off);
                cfg.fooling.seq_offset = Some(off);
            }
            "tcp_ack" => {
                let off: i32 = v
                    .parse()
                    .map_err(|_| DesyncError::InvalidProfile(format!("invalid tcp_ack '{v}'")))?;
                explicit_ack_offset = Some(off);
                cfg.fooling.ack_offset = Some(off);
            }
            "tcp_ts" => {
                let off: i32 = v
                    .parse()
                    .map_err(|_| DesyncError::InvalidProfile(format!("invalid tcp_ts '{v}'")))?;
                explicit_ts_offset = Some(off);
                cfg.fooling.ts_offset = Some(off);
            }
            "fake_sni" | "host" => {
                cfg.fake_sni = v.to_string();
            }
            "fake_placement" => {
                cfg.fake_placement = match v.to_ascii_lowercase().as_str() {
                    "before" => FakePlacement::Before,
                    "between" => FakePlacement::Between,
                    "before_between" => FakePlacement::BeforeBetween,
                    "per_segment" => FakePlacement::PerSegment,
                    _ => {
                        return Err(DesyncError::InvalidProfile(format!(
                            "unknown fake_placement '{v}'"
                        )));
                    }
                };
            }
            "seqovl" => {
                cfg.seqovl = v
                    .parse()
                    .map_err(|_| DesyncError::InvalidProfile(format!("invalid seqovl '{v}'")))?;
            }
            "delay" | "delay_ms" => {
                cfg.delay_ms = parse_ms_u16(v)?;
            }
            "fake_delay" | "fake_delay_ms" => {
                cfg.fake_delay_ms = parse_ms_u16(v)?;
            }
            "oob_byte" => {
                cfg.oob_byte = v
                    .parse()
                    .map_err(|_| DesyncError::InvalidProfile(format!("invalid oob_byte '{v}'")))?;
            }
            _ => {
                return Err(DesyncError::InvalidProfile(format!(
                    "unknown TCP strategy option '{k}'"
                )));
            }
        }
    }
    cfg.validate()?;
    Ok(cfg)
}

fn parse_bool_flag(v: &str) -> Result<bool> {
    match v.to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Ok(true),
        "0" | "false" | "off" | "no" => Ok(false),
        _ => Err(DesyncError::InvalidProfile(format!(
            "invalid boolean '{v}'"
        ))),
    }
}

fn parse_ms_u16(v: &str) -> Result<u16> {
    let s = v.strip_suffix("ms").unwrap_or(v);
    s.parse::<u16>()
        .map_err(|_| DesyncError::InvalidProfile(format!("invalid ms duration '{v}'")))
}

/* -------------------------------------------------------------------------- */
/*  24 Golden QUIC Profiles (hoaxisr/firc dsyqgold.c parity)                  */
/* -------------------------------------------------------------------------- */

/// Returns one of the 24 Golden QUIC profiles (`id` in `1..=24`), matching `hoaxisr/firc`.
pub fn golden_quic_profile(id: u8) -> Result<DesyncProfile> {
    let mk = |fake_kind: QuicFakeKind,
              fake_ttl: u8,
              repeats: u8,
              out_range: u8,
              pad_extra_bytes: u16,
              split: &str,
              order: QuicFrameOrder,
              desc: &str|
     -> DesyncProfile {
        DesyncProfile::quic(
            format!("quic-{id}"),
            desc,
            QuicDesyncConfig {
                fake_kind,
                fake_ttl: if fake_ttl == 0 { None } else { Some(fake_ttl) },
                repeats,
                out_range,
                pad_extra_bytes,
                split_markers: parse_split_markers(split).expect("static QUIC markers are valid"),
                order,
                ..QuicDesyncConfig::default()
            },
        )
    };

    let p = match id {
        1 => mk(
            QuicFakeKind::Generic,
            3,
            1,
            1,
            0,
            "",
            QuicFrameOrder::Forward,
            "fake ttl=3 x1",
        ),
        2 => mk(
            QuicFakeKind::Generic,
            3,
            2,
            2,
            0,
            "",
            QuicFrameOrder::Forward,
            "fake ttl=3 x2 (1:2)",
        ),
        3 => mk(
            QuicFakeKind::Generic,
            3,
            3,
            3,
            0,
            "",
            QuicFrameOrder::Forward,
            "fake ttl=3 x3 (1:3)",
        ),
        4 => mk(
            QuicFakeKind::Generic,
            3,
            4,
            4,
            0,
            "",
            QuicFrameOrder::Forward,
            "fake ttl=3 x4 (1:4)",
        ),
        5 => mk(
            QuicFakeKind::Generic,
            3,
            6,
            1,
            0,
            "",
            QuicFrameOrder::Forward,
            "fake ttl=3 x6",
        ),
        6 => mk(
            QuicFakeKind::Generic,
            0,
            1,
            1,
            0,
            "",
            QuicFrameOrder::Forward,
            "fake default-ttl x1",
        ),
        7 => mk(
            QuicFakeKind::Generic,
            0,
            2,
            1,
            0,
            "",
            QuicFrameOrder::Forward,
            "fake default-ttl x2",
        ),
        8 => mk(
            QuicFakeKind::SniDecoy,
            3,
            1,
            1,
            0,
            "",
            QuicFrameOrder::Forward,
            "sni-decoy ttl=3 x1",
        ),
        9 => mk(
            QuicFakeKind::SniDecoy,
            3,
            2,
            1,
            0,
            "",
            QuicFrameOrder::Forward,
            "sni-decoy ttl=3 x2",
        ),
        10 => mk(
            QuicFakeKind::SniDecoy,
            3,
            4,
            1,
            0,
            "",
            QuicFrameOrder::Forward,
            "sni-decoy ttl=3 x4",
        ),
        11 => mk(
            QuicFakeKind::None,
            0,
            0,
            0,
            64,
            "",
            QuicFrameOrder::Forward,
            "pad +64B",
        ),
        12 => mk(
            QuicFakeKind::None,
            0,
            0,
            0,
            256,
            "",
            QuicFrameOrder::Forward,
            "pad +256B",
        ),
        13 => mk(
            QuicFakeKind::None,
            0,
            0,
            0,
            0,
            "sni+1",
            QuicFrameOrder::Forward,
            "split sni+1",
        ),
        14 => mk(
            QuicFakeKind::None,
            0,
            0,
            0,
            0,
            "midsld",
            QuicFrameOrder::Forward,
            "split midsld",
        ),
        15 => mk(
            QuicFakeKind::None,
            0,
            0,
            0,
            0,
            "sni+1,endhost-1",
            QuicFrameOrder::Forward,
            "split sni+1,endhost-1",
        ),
        16 => mk(
            QuicFakeKind::None,
            0,
            0,
            0,
            0,
            "",
            QuicFrameOrder::Reverse,
            "order reverse",
        ),
        17 => mk(
            QuicFakeKind::None,
            0,
            0,
            0,
            0,
            "",
            QuicFrameOrder::HostLast,
            "order host-last",
        ),
        18 => mk(
            QuicFakeKind::None,
            0,
            0,
            0,
            0,
            "sni+1",
            QuicFrameOrder::Reverse,
            "split sni+1 + reverse",
        ),
        19 => mk(
            QuicFakeKind::None,
            0,
            0,
            0,
            0,
            "midsld",
            QuicFrameOrder::HostLast,
            "split midsld + host-last",
        ),
        20 => mk(
            QuicFakeKind::Generic,
            3,
            2,
            2,
            0,
            "sni+1",
            QuicFrameOrder::Forward,
            "fake ttl=3 x2 + split sni+1",
        ),
        21 => mk(
            QuicFakeKind::Generic,
            3,
            2,
            2,
            256,
            "",
            QuicFrameOrder::Forward,
            "fake ttl=3 x2 + pad +256B",
        ),
        22 => mk(
            QuicFakeKind::Generic,
            3,
            4,
            4,
            0,
            "midsld",
            QuicFrameOrder::Forward,
            "fake ttl=3 x4 + split midsld",
        ),
        23 => mk(
            QuicFakeKind::SniDecoy,
            3,
            2,
            1,
            0,
            "sni+1",
            QuicFrameOrder::Forward,
            "sni-decoy ttl=3 x2 + split sni+1",
        ),
        24 => mk(
            QuicFakeKind::SniDecoy,
            3,
            2,
            1,
            0,
            "",
            QuicFrameOrder::Reverse,
            "sni-decoy ttl=3 x2 + reverse",
        ),
        _ => {
            return Err(DesyncError::InvalidProfile(format!(
                "QUIC Golden profile id {id} out of range 1..=24"
            )));
        }
    };
    Ok(p)
}

/* -------------------------------------------------------------------------- */
/*  Built-in TCP Presets & Curated Zapret2 Champions                          */
/* -------------------------------------------------------------------------- */

fn markers(spec: &str) -> Vec<SplitMarker> {
    parse_split_markers(spec).expect("static split markers are valid")
}

fn preset_tcp_none() -> DesyncProfile {
    DesyncProfile::tcp(
        "none",
        "Passthrough (no TCP desync)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::None,
            split_markers: Vec::new(),
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_split() -> DesyncProfile {
    DesyncProfile::tcp(
        "split",
        "TCP split at midsld",
        TcpDesyncConfig {
            mode: TcpDesyncMode::Split,
            split_markers: vec![SplitMarker::semantic(MarkerAnchor::MidSld, 0)],
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_multi_split() -> DesyncProfile {
    DesyncProfile::tcp(
        "multi_split",
        "TCP multi-split at 1,midsld",
        TcpDesyncConfig {
            mode: TcpDesyncMode::MultiSplit,
            split_markers: markers("1,midsld"),
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_tlsrec() -> DesyncProfile {
    DesyncProfile::tcp(
        "tlsrec",
        "TLS record fragmentation at midsld",
        TcpDesyncConfig {
            mode: TcpDesyncMode::TlsRec,
            split_markers: markers("midsld"),
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tlsrec_split() -> DesyncProfile {
    DesyncProfile::tcp(
        "tlsrec_split",
        "TLS record fragment + TCP split at 1,midsld",
        TcpDesyncConfig {
            mode: TcpDesyncMode::MultiSplit,
            split_markers: markers("1,midsld"),
            tlsrec_first: true,
            tlsrec_markers: markers("sni+1"),
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_disorder() -> DesyncProfile {
    DesyncProfile::tcp(
        "disorder",
        "TCP reverse disorder at midsld",
        TcpDesyncConfig {
            mode: TcpDesyncMode::Disorder,
            split_markers: markers("midsld"),
            segment_order: SegmentOrder::Reverse,
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_multi_disorder() -> DesyncProfile {
    DesyncProfile::tcp(
        "multi_disorder",
        "TCP multi-disorder at 1,midsld",
        TcpDesyncConfig {
            mode: TcpDesyncMode::MultiDisorder,
            split_markers: markers("1,midsld"),
            segment_order: SegmentOrder::Reverse,
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_fake() -> DesyncProfile {
    DesyncProfile::tcp(
        "fake",
        "Fake TLS ClientHello (ttl=3, badseq)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::Fake,
            split_markers: Vec::new(),
            fake_ttl: Some(3),
            repeats: 2,
            fooling: TcpFooling {
                badseq: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_fake_split() -> DesyncProfile {
    DesyncProfile::tcp(
        "fake_split",
        "Fake TLS + TCP split at 1,midsld (badseq, ttl=3)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("1,midsld"),
            fake_ttl: Some(3),
            repeats: 2,
            fooling: TcpFooling {
                badseq: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_fake_disorder() -> DesyncProfile {
    DesyncProfile::tcp(
        "fake_disorder",
        "Fake TLS + TCP disorder at 1,midsld (md5, x6)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeDisorder,
            split_markers: markers("1,midsld"),
            segment_order: SegmentOrder::Reverse,
            fake_ttl: Some(64),
            repeats: 6,
            fooling: TcpFooling {
                md5: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_oob() -> DesyncProfile {
    DesyncProfile::tcp(
        "oob",
        "TCP split + MSG_OOB urgent byte at sni+1",
        TcpDesyncConfig {
            mode: TcpDesyncMode::Oob,
            split_markers: markers("sni+1"),
            oob_byte: b'a',
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_disoob() -> DesyncProfile {
    DesyncProfile::tcp(
        "disoob",
        "TCP disorder + OOB at midsld (ttl=3, badseq)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::DisOob,
            split_markers: markers("midsld"),
            segment_order: SegmentOrder::Reverse,
            fake_ttl: Some(3),
            fooling: TcpFooling {
                badseq: true,
                ..TcpFooling::default()
            },
            oob_byte: b'a',
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_tcp_hostfakesplit() -> DesyncProfile {
    DesyncProfile::tcp(
        "hostfakesplit",
        "Host-replaced decoy TLS + split (md5)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::HostFakeSplit,
            split_markers: markers("midsld"),
            fake_sni: "www.google.com".into(),
            fooling: TcpFooling {
                md5: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_gt1() -> DesyncProfile {
    DesyncProfile::tcp(
        "GT1",
        "GT1: fake_split (badseq, ttl=6, split 1,midsld)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("1,midsld"),
            fake_ttl: Some(6),
            repeats: 2,
            fooling: TcpFooling {
                badseq: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_gt2() -> DesyncProfile {
    DesyncProfile::tcp(
        "GT2",
        "GT2: fake_disorder (md5, split 1,midsld, x4)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeDisorder,
            split_markers: markers("1,midsld"),
            segment_order: SegmentOrder::Reverse,
            repeats: 4,
            fooling: TcpFooling {
                md5: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_gt3() -> DesyncProfile {
    DesyncProfile::tcp(
        "GT3",
        "GT3: tlsrec_first + fake_split (badsum, split sni+1)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("sni+1"),
            tlsrec_first: true,
            tlsrec_markers: markers("midsld"),
            repeats: 2,
            fooling: TcpFooling {
                badsum: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_gt4() -> DesyncProfile {
    DesyncProfile::tcp(
        "GT4",
        "GT4: hostfakesplit (ts=-1000, midsld)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::HostFakeSplit,
            split_markers: markers("midsld"),
            fake_sni: "www.google.com".into(),
            fooling: TcpFooling {
                ts_offset: Some(-1000),
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_1() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-1",
        "Zapret2 Golden F1: fake(ts=-1000) + multisplit(1,midsld)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("1,midsld"),
            repeats: 1,
            fooling: TcpFooling {
                ts_offset: Some(-1000),
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_2() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-2",
        "Zapret2 Golden F1 PQ: fake(ts=-1000) + multisplit(1,midsld,1220)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("1,midsld,1220"),
            repeats: 1,
            fooling: TcpFooling {
                ts_offset: Some(-1000),
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_12() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-12",
        "Zapret2 Golden F1: fake(ts=-1000, seq=+1000000) + multisplit(1,midsld)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("1,midsld"),
            repeats: 1,
            fooling: TcpFooling {
                ts_offset: Some(-1000),
                seq_offset: Some(1_000_000),
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_15() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-15",
        "Zapret2 Golden F2: fake(ts=-1000, pad) + multisplit(1,midsld,1220)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("1,midsld,1220"),
            repeats: 2,
            fake_placement: FakePlacement::BeforeBetween,
            fooling: TcpFooling {
                ts_offset: Some(-1000),
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_21() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-21",
        "Zapret2 Golden F3: fake(ts=-1000) + multidisorder(2,midsld, seqovl=1)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeDisorder,
            split_markers: markers("2,midsld"),
            segment_order: SegmentOrder::Reverse,
            seqovl: 1,
            fooling: TcpFooling {
                ts_offset: Some(-1000),
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_22() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-22",
        "Zapret2 Golden F4: hostfakesplit(host=google.com, ts=-1000)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::HostFakeSplit,
            split_markers: markers("midsld"),
            fake_sni: "google.com".into(),
            fooling: TcpFooling {
                ts_offset: Some(-1000),
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_23() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-23",
        "Zapret2 Golden F4: hostfakesplit(host=google.com, tcp_md5)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::HostFakeSplit,
            split_markers: markers("midsld"),
            fake_sni: "google.com".into(),
            fooling: TcpFooling {
                md5: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_33() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-33",
        "Zapret2 Golden F5: hostfakesplit(sni=google.com, ts=-1000) + multisplit(1,midsld)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::HostFakeSplit,
            split_markers: markers("1,midsld"),
            fake_sni: "google.com".into(),
            fooling: TcpFooling {
                ts_offset: Some(-1000),
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_48() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-48",
        "Zapret2 Silver F6 PQ: fake(0x00000000, seq=+1000000) + multisplit(1,midsld,1220)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("1,midsld,1220"),
            custom_fake_payload: Some(vec![0u8; 4]),
            fooling: TcpFooling {
                seq_offset: Some(1_000_000),
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_57() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-57",
        "Zapret2 Silver F6: fake(ack=-66000, ts_up) + multisplit(midsld)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("midsld"),
            fooling: TcpFooling {
                ack_offset: Some(-66_000),
                ts_first: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_63() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-63",
        "Zapret2 Silver F6: fake(autottl, ttl=5) + multisplit(sniext+1)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("sniext+1"),
            fake_ttl: Some(5),
            autottl: true,
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_73() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-73",
        "Zapret2 Silver F6 PQ: fake(md5) + multisplit(1,midsld,1220)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("1,midsld,1220"),
            fooling: TcpFooling {
                md5: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_190() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-190",
        "Zapret2 Silver F12: fake(ttl=1) + fakeddisorder(midsld, ttl=1)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeDisorder,
            split_markers: markers("midsld"),
            segment_order: SegmentOrder::Reverse,
            fake_ttl: Some(1),
            repeats: 2,
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_202() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-202",
        "Zapret2 Silver F13: fake(ack=-66000, ts_up) + multidisorder(1,midsld)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeDisorder,
            split_markers: markers("1,midsld"),
            segment_order: SegmentOrder::Reverse,
            repeats: 2,
            fooling: TcpFooling {
                ack_offset: Some(-66_000),
                ts_first: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_345() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-345",
        "Zapret2 Silver F16: fake(md5) + fakedsplit(1,midsld, md5)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers("1,midsld"),
            repeats: 2,
            fake_placement: FakePlacement::BeforeBetween,
            fooling: TcpFooling {
                md5: true,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        },
    )
}

fn preset_zapret_481() -> DesyncProfile {
    DesyncProfile::tcp(
        "zapret-481",
        "Zapret2 Silver F23: multisplit(1,midsld, seqovl=2048)",
        TcpDesyncConfig {
            mode: TcpDesyncMode::MultiSplit,
            split_markers: markers("1,midsld"),
            seqovl: 2048,
            ..TcpDesyncConfig::default()
        },
    )
}

/// Resolves all 45 Zapret2 Golden profiles (`zapret-1`..`zapret-45`) matching `hoaxisr/firc`
/// `desync_zapret.c` Families 1..5 so both Quick and Golden scans resolve every profile natively.
fn golden_zapret_profile(num: u16) -> Option<DesyncProfile> {
    const DEEP_POS: &str = "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1";
    let mk_fake_split = |n: u16,
                         desc: &str,
                         pos: &str,
                         sni: Option<&str>,
                         ts: bool,
                         seq: Option<i32>,
                         placement: FakePlacement| {
        let mut cfg = TcpDesyncConfig {
            mode: TcpDesyncMode::FakeSplit,
            split_markers: markers(pos),
            fake_placement: placement,
            fooling: TcpFooling {
                ts_offset: ts.then_some(-1000),
                seq_offset: seq,
                ..TcpFooling::default()
            },
            ..TcpDesyncConfig::default()
        };
        if let Some(host) = sni {
            cfg.fake_sni = host.into();
        }
        DesyncProfile::tcp(format!("zapret-{n}"), desc, cfg)
    };
    let mk_hostfake = |n: u16, desc: &str, host: &str, pos: &str, use_md5: bool| {
        DesyncProfile::tcp(
            format!("zapret-{n}"),
            desc,
            TcpDesyncConfig {
                mode: TcpDesyncMode::HostFakeSplit,
                split_markers: markers(pos),
                fake_sni: host.into(),
                fooling: TcpFooling {
                    ts_offset: (!use_md5).then_some(-1000),
                    md5: use_md5,
                    ..TcpFooling::default()
                },
                ..TcpDesyncConfig::default()
            },
        )
    };

    match num {
        1 => Some(preset_zapret_1()),
        2 => Some(preset_zapret_2()),
        3 => Some(mk_fake_split(
            3,
            "Zapret2 Golden F1: fake(ts=-1000) + multisplit(deep)",
            DEEP_POS,
            None,
            true,
            None,
            FakePlacement::Before,
        )),
        4 => Some(mk_fake_split(
            4,
            "Zapret2 Golden F1: fake(dl.google.com, ts=-1000) + multisplit(1,midsld)",
            "1,midsld",
            Some("dl.google.com"),
            true,
            None,
            FakePlacement::Before,
        )),
        5 => Some(mk_fake_split(
            5,
            "Zapret2 Golden F1: fake(dl.google.com, ts=-1000) + multisplit(deep)",
            DEEP_POS,
            Some("dl.google.com"),
            true,
            None,
            FakePlacement::Before,
        )),
        6 => Some(mk_fake_split(
            6,
            "Zapret2 Golden F1: fake(dl.google.com, seq=+1M) + multisplit(1,midsld)",
            "1,midsld",
            Some("dl.google.com"),
            false,
            Some(1_000_000),
            FakePlacement::Before,
        )),
        7 => Some(mk_fake_split(
            7,
            "Zapret2 Golden F1: fake(open.spotify.com, ts=-1000) + multisplit(1,midsld)",
            "1,midsld",
            Some("open.spotify.com"),
            true,
            None,
            FakePlacement::Before,
        )),
        8 => Some(mk_fake_split(
            8,
            "Zapret2 Golden F1: fake(open.spotify.com, ts=-1000) + multisplit(deep)",
            DEEP_POS,
            Some("open.spotify.com"),
            true,
            None,
            FakePlacement::Before,
        )),
        9 => Some(mk_fake_split(
            9,
            "Zapret2 Golden F1: fake(open.spotify.com, seq=+1M) + multisplit(1,midsld)",
            "1,midsld",
            Some("open.spotify.com"),
            false,
            Some(1_000_000),
            FakePlacement::Before,
        )),
        10 => Some(mk_fake_split(
            10,
            "Zapret2 Golden F1: fake(open.spotify.com, seq=+1M) + multisplit(deep)",
            DEEP_POS,
            Some("open.spotify.com"),
            false,
            Some(1_000_000),
            FakePlacement::Before,
        )),
        11 => Some(mk_fake_split(
            11,
            "Zapret2 Golden F1: fake(dl.google.com, seq=+1M) + multisplit(deep)",
            DEEP_POS,
            Some("dl.google.com"),
            false,
            Some(1_000_000),
            FakePlacement::Before,
        )),
        12 => Some(preset_zapret_12()),
        13 => Some(mk_fake_split(
            13,
            "Zapret2 Golden F1: fake(seq=+1M, ts=-1000) + multisplit(deep)",
            DEEP_POS,
            None,
            true,
            Some(1_000_000),
            FakePlacement::Before,
        )),
        14 => Some(mk_fake_split(
            14,
            "Zapret2 Golden F2: multisplit(fake, ts=-1000) + multisplit(1,midsld)",
            "1,midsld",
            None,
            true,
            None,
            FakePlacement::BeforeBetween,
        )),
        15 => Some(preset_zapret_15()),
        16 => Some(mk_fake_split(
            16,
            "Zapret2 Golden F2: multisplit(fake, ts=-1000) + multisplit(deep)",
            DEEP_POS,
            None,
            true,
            None,
            FakePlacement::BeforeBetween,
        )),
        17 => Some(mk_fake_split(
            17,
            "Zapret2 Golden F2: multisplit(fake dl.google.com, ts=-1000) + multisplit(deep)",
            DEEP_POS,
            Some("dl.google.com"),
            true,
            None,
            FakePlacement::BeforeBetween,
        )),
        18 => Some(mk_fake_split(
            18,
            "Zapret2 Golden F2: multisplit(fake open.spotify.com, ts=-1000) + multisplit(1,midsld)",
            "1,midsld",
            Some("open.spotify.com"),
            true,
            None,
            FakePlacement::BeforeBetween,
        )),
        19 => Some(mk_fake_split(
            19,
            "Zapret2 Golden F2: multisplit(fake open.spotify.com, ts=-1000) + multisplit(deep)",
            DEEP_POS,
            Some("open.spotify.com"),
            true,
            None,
            FakePlacement::BeforeBetween,
        )),
        20 => Some(mk_fake_split(
            20,
            "Zapret2 Golden F2: multisplit(fake dl.google.com, ts=-1000) + multisplit(1,midsld)",
            "1,midsld",
            Some("dl.google.com"),
            true,
            None,
            FakePlacement::BeforeBetween,
        )),
        21 => Some(preset_zapret_21()),
        22 => Some(preset_zapret_22()),
        23 => Some(preset_zapret_23()),
        24 => Some(mk_hostfake(
            24,
            "Zapret2 Golden F4: hostfakesplit(4pda.to, ts=-1000)",
            "4pda.to",
            "midsld",
            false,
        )),
        25 => Some(mk_hostfake(
            25,
            "Zapret2 Golden F4: hostfakesplit(vk.com, ts=-1000)",
            "vk.com",
            "midsld",
            false,
        )),
        26 => Some(mk_hostfake(
            26,
            "Zapret2 Golden F4: hostfakesplit(vk.com, tcp_md5)",
            "vk.com",
            "midsld",
            true,
        )),
        27 => Some(mk_hostfake(
            27,
            "Zapret2 Golden F4: hostfakesplit(w3.org, tcp_md5)",
            "w3.org",
            "midsld",
            true,
        )),
        28 => Some(mk_hostfake(
            28,
            "Zapret2 Golden F4: hostfakesplit(icloud.com, ts=-1000)",
            "icloud.com",
            "midsld",
            false,
        )),
        29 => Some(mk_hostfake(
            29,
            "Zapret2 Golden F4: hostfakesplit(yandex.ru, ts=-1000)",
            "yandex.ru",
            "midsld",
            false,
        )),
        30 => Some(mk_hostfake(
            30,
            "Zapret2 Golden F4: hostfakesplit(yandex.ru, tcp_md5)",
            "yandex.ru",
            "midsld",
            true,
        )),
        31 => Some(mk_hostfake(
            31,
            "Zapret2 Golden F4: hostfakesplit(w3.org, ts=-1000)",
            "w3.org",
            "midsld",
            false,
        )),
        32 => Some(mk_hostfake(
            32,
            "Zapret2 Golden F4: hostfakesplit(icloud.com, tcp_md5)",
            "icloud.com",
            "midsld",
            true,
        )),
        33 => Some(preset_zapret_33()),
        34 => Some(mk_hostfake(
            34,
            "Zapret2 Golden F5: fake(reasm, google.com, ts=-1000) + multisplit(deep)",
            "google.com",
            DEEP_POS,
            false,
        )),
        35 => Some(mk_hostfake(
            35,
            "Zapret2 Golden F5: fake(reasm, 4pda.to, ts=-1000) + multisplit(1,midsld)",
            "4pda.to",
            "1,midsld",
            false,
        )),
        36 => Some(mk_hostfake(
            36,
            "Zapret2 Golden F5: fake(reasm, 4pda.to, ts=-1000) + multisplit(deep)",
            "4pda.to",
            DEEP_POS,
            false,
        )),
        37 => Some(mk_hostfake(
            37,
            "Zapret2 Golden F5: fake(reasm, vk.com, ts=-1000) + multisplit(1,midsld)",
            "vk.com",
            "1,midsld",
            false,
        )),
        38 => Some(mk_hostfake(
            38,
            "Zapret2 Golden F5: fake(reasm, vk.com, ts=-1000) + multisplit(deep)",
            "vk.com",
            DEEP_POS,
            false,
        )),
        39 => Some(mk_hostfake(
            39,
            "Zapret2 Golden F5: fake(reasm, w3.org, ts=-1000) + multisplit(1,midsld)",
            "w3.org",
            "1,midsld",
            false,
        )),
        40 => Some(mk_hostfake(
            40,
            "Zapret2 Golden F5: fake(reasm, w3.org, ts=-1000) + multisplit(deep)",
            "w3.org",
            DEEP_POS,
            false,
        )),
        41 => Some(mk_hostfake(
            41,
            "Zapret2 Golden F5: fake(reasm, yandex.ru, ts=-1000) + multisplit(deep)",
            "yandex.ru",
            DEEP_POS,
            false,
        )),
        42 => Some(mk_hostfake(
            42,
            "Zapret2 Golden F5: fake(reasm, www.microsoft.com, ts=-1000) + multisplit(1,midsld)",
            "www.microsoft.com",
            "1,midsld",
            false,
        )),
        43 => Some(mk_hostfake(
            43,
            "Zapret2 Golden F5: fake(reasm, yandex.ru, ts=-1000) + multisplit(1,midsld)",
            "yandex.ru",
            "1,midsld",
            false,
        )),
        44 => Some(mk_hostfake(
            44,
            "Zapret2 Golden F5: fake(reasm, icloud.com, ts=-1000) + multisplit(deep)",
            "icloud.com",
            DEEP_POS,
            false,
        )),
        45 => Some(mk_hostfake(
            45,
            "Zapret2 Golden F5: fake(reasm, www.microsoft.com, ts=-1000) + multisplit(deep)",
            "www.microsoft.com",
            DEEP_POS,
            false,
        )),
        _ => None,
    }
}
