//! Server-side data-plane primitives for `awgm-core`:
//! - `guard`: unified `ServerClientGuard` (IP normalization, Last-IP-Wins + 15s cooldown,
//!   ABA-safe slot generations, immediate eviction via `CancellationToken`, per-client traffic stats).
//! - `acl`: destination ACL matching `c-core/xhttpd` (private/LAN/RFC1918/CGNAT/link-local/FakeIP).
//! - `tg_mtproto`: native Telegram Proxy (Direct MTProto Fake-TLS `ee...`, anti-replay, cover fallback,
//!   Raw/Web `obfuscated2`, per-user `allow_mtproto`/`allow_web`) over `awgm_proto::Outbound`.
//! - `tg_web`: native Telegram Web Proxy (`tproxy` + `mux` + `obfuscated2`) with `https`, `https-lanes`,
//!   `websocket`, `websocket-lanes`, probing-parity cover, and in-process bridge into `tg_mtproto`.
//! - `vless`: native VLESS v0 + XHTTP (`stream-one`, `packet-up`) server over `awgm_proto::Outbound`.
//! - `reality_server`: native VLESS + REALITY TLS 1.3 server (X25519 + PQ X25519MLKEM768,
//!   cover-site record-length mimicry & transparent fallback, TCP/UDP/Mux.Cool, optional XTLS-Vision).
//! - `fp_server`: native FiniteProto (`FP01` / `fp/1`) HTTP tunnel server (universal HTTP methods,
//!   `X-FP-Data*` / `X-FP-Resp`, VLESS-in-FP, out-of-order reassembly, live credential rotation).
//! - `control`: unified token-authenticated HTTP Control/Stats API (`/v1/servers/stats`, `/v1/servers/kick`).
//! - `config`: declarative JSON configuration schemas and strict validators.

pub mod acl;
pub mod config;
pub mod control;
pub mod fp_server;
pub mod guard;
pub mod reality_server;
pub mod tg_mtproto;
pub mod tg_web;
pub(crate) mod util;
pub mod vless;

pub use util::{
    DnsResolveConfig, DomainStrategy, SNIFF_DEFER_TIMEOUT, TargetResolveOptions,
    is_local_or_keendns_host, resolve_host_addrs_with_config, should_defer_dial_for_sniff,
};
