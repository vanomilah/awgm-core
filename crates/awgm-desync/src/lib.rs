//! Pure-Rust native DPI bypass engine (`awgm-desync`).
//!
//! Provides:
//! - Zero-panic protocol parsers for TLS ClientHello (SNI, extensions, record spans),
//!   HTTP/1.x `Host`, and QUIC Initial (v1 / v2 / draft-29 decryption, `CRYPTO` reassembly, SNI).
//! - TCP desync strategies: split (SNI / `midhost` / `midsld` / offset), TLS record fragmentation,
//!   disorder, fake packets with configurable TTL / `badseq` / `badsum` / `md5` / `ts` / OOB,
//!   plus safe Linux socket helpers (`IP_TTL`, `IPV6_UNICAST_HOPS`, `TCP_NODELAY`, `MSG_OOB`).
//! - UDP / QUIC desync strategies: fake QUIC Initial, SNI-decoy Initial, repeats, padding &
//!   length offset, `CRYPTO` frame splitting & reordering, and RFC 5389 STUN padding.
//! - Zapret2 / `firc` compatible profile catalog (including 24 Golden QUIC profiles).
//! - 32-bit MIPS-safe [`AdaptiveStrategyCache`] with LRU eviction, auto-rotation on
//!   RST/timeout/stall, anti-flapping hysteresis + cooldown, and exponential backoff.

pub mod cache;
pub mod dialer;
pub mod error;
pub mod learner;
pub mod parser;
pub mod profiles;
pub mod quic;
pub mod sock;
pub mod tcp;
pub mod wire;

pub use cache::{
    AdaptiveCacheConfig, AdaptiveStrategyCache, CacheMetrics, CacheMetricsSnapshot, CacheSnapshot,
    DetailedCacheSnapshot, DetailedEntrySnapshot, DetailedStrategyScore, EntrySnapshot,
    FailureKind, InstantClock, MonotonicClock, ProbePermit, RotationOutcome, SelectionPlan,
    TargetHint, build_lookup_keys,
};
#[cfg(unix)]
pub use dialer::DesyncTcpDialer;
pub use dialer::{
    CloseReason, DesyncDialerConfig, DesyncUdpSession, DialedTcpConnection, DirectConnectFuture,
    DirectTcpConnector, FallbackConnectFuture, FallbackStream, FallbackTcpConnector,
    InterfaceFallbackTcpConnector, MAX_HELD_QUIC_INITIALS, RelayStats, TokioDirectTcpConnector,
    UdpIngressAction, bind_udp_with_options, classify_close, classify_desync_error,
    classify_io_error, connect_tcp_with_observer, connect_tcp_with_options,
    relay_tcp_bidirectional,
};
pub use error::{DesyncError, Result};
#[cfg(unix)]
pub use learner::TokioStrategyProber;
pub use learner::{
    BackgroundLearner, DEFAULT_LEARNER_BACKOFF_CAP, DEFAULT_LEARNER_CHANGES_CAP,
    DEFAULT_LEARNER_QUEUE_CAP, DEFAULT_LEARNER_WORKERS, FallbackStatus, FlowVia, LearnChange,
    LearnerCardRow, LearnerCardSnapshot, LearnerConfig, LearnerMetrics, LearnerMetricsSnapshot,
    ProbeFuture, RouteDecision, StrategyProber, SubmitStatus, TokenBucket,
};
pub use parser::{
    HostAnchors, HttpRequestInfo, MarkerAnchor, QuicCryptoFrame, QuicCryptoReassembler,
    QuicInitialDecrypted, QuicInitialHeader, QuicInitialKeys, QuicVersion, SniInfo, SplitMarker,
    TlsClientHelloInfo, TlsExtensionSpan, TlsRecordSpan, compute_mid_sld_offset,
    decrypt_quic_initial, derive_quic_initial_keys, fragment_tls_record,
    is_replayable_client_hello, is_replayable_http_request, parse_http_request,
    parse_quic_initial_header, parse_quic_initial_sni, parse_split_markers, parse_tls_client_hello,
    parse_tls_client_hello_any, parse_tls_handshake_client_hello, read_varint,
    resolve_split_positions, scan_tls_records, seal_quic_initial, seal_quic_initial_with_keys,
    write_varint,
};
pub use profiles::{
    DesyncProfile, ProfileCatalog, ProfileProtocol, apply_tcp_strategy_spec, golden_quic_profile,
    parse_tcp_strategy_spec, preset_by_name,
};
#[cfg(unix)]
pub use quic::execute_quic_plan_tokio;
pub use quic::{
    DEFAULT_QUIC_DECOY_SNI, DEFAULT_QUIC_MTU, MAX_QUIC_REPEATS, PlannedDatagram,
    QUIC_MIN_INITIAL_SIZE, QuicDesyncConfig, QuicDesyncPlan, QuicFakeKind, QuicFrameOrder,
    build_fake_quic_initial, execute_quic_plan_on_socket, plan_quic_desync,
};
#[cfg(target_os = "linux")]
pub use sock::LinuxRawTcpSession;
pub use sock::{
    DEFAULT_FALLBACK_TTL, SynAckObs, SynAckObserver, TcpRawContext, TtlGuard, bind_to_device,
    get_ip_ttl, infer_auto_ttl, parse_ipv4_synack_packet, probe_raw_tcp_capability, send_oob_byte,
    send_raw_ip_packet, set_ip_ttl, set_sock_mark, set_tcp_cork, set_tcp_nodelay,
};
pub use tcp::{
    DEFAULT_FAKE_SNI, FakePlacement, LinuxRawPacketSink, MAX_QUEUED_RAW_FLIGHT, MAX_TCP_REPEATS,
    RawPacketSink, RawWireOp, SegmentOrder, TcpDesyncConfig, TcpDesyncMode, TcpDesyncPlan,
    TcpFooling, TcpPlanAction, apply_observed_ttl, execute_tcp_raw_plan, execute_tcp_stream_plan,
    materialize_tcp_raw_ops, plan_needs_raw_real_segments, plan_tcp_desync,
};
#[cfg(unix)]
pub use tcp::{execute_tcp_plan_tokio, execute_tcp_raw_plan_tokio, execute_tcp_stream_plan_tokio};
pub use wire::{
    Ipv6ExtHeader, MAX_RAW_TCP_PAYLOAD, TcpSegmentParams, build_fake_tls_client_hello,
    build_fake_tls_handshake, build_tcp_packet, corrupt_checksum, fragment_ip_packet,
    inet_checksum, is_stun_packet, pad_stun_packet, replace_tls_handshake_sni,
    replace_tls_record_sni,
};
