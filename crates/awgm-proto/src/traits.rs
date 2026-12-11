use std::any::Any;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use crate::addr::TargetAddr;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin + 'static {
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> AsyncReadWrite for T {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

pub type ProxyStream = Box<dyn AsyncReadWrite>;

/// Bidirectional UDP packet channel over a proxy or direct socket.
pub trait PacketStream: Send + Sync {
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>>;
    fn recv_from<'a>(&'a self, buf: &'a mut [u8])
    -> BoxFuture<'a, io::Result<(usize, TargetAddr)>>;
}

/// Metadata of a native L3 tunnel's inner IPv4/IPv6 addresses, MTU, and disjoint NAT port pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L3TunnelInfo {
    pub local_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
    pub mtu: usize,
    /// Disjoint NAT source port / ICMP Echo ID range exclusively owned by this L3 attachment
    /// (does not overlap with the outbound's `VirtualIpStack` ephemeral port range).
    pub nat_port_min: u16,
    pub nat_port_max: u16,
}

/// Raw L3 IP packet channel exposed by L3 tunnel outbounds (`wireguard`, `awg`, `masque`)
/// so `tun` / `tun-mux` inbounds can NAT-forward IP packets directly without `smoltcp` TCP termination.
pub struct L3Channel {
    pub info: L3TunnelInfo,
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
}

/// Zeroize-on-drop secret string wrapper that redacts itself in `Debug` output
/// and wipes plaintext automatically on partial JSON deserialization failure or drop.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

/// Parameters for hot-swapping an active tunnel outbound's upstream endpoint (`wireguard`, `awg`, `masque`)
/// without restarting the process or tearing down attached TUN / `VirtualIpStack` sessions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EndpointSwapSpec {
    /// New upstream `"host:port"` (or `"[ipv6]:port"`).
    pub endpoint: String,
    /// Optional WireGuard/AWG peer public key override (base64, e.g. ProtonVPN server switch).
    #[serde(default)]
    pub peer_public_key: Option<String>,
    /// Optional WireGuard/AWG preshared key override (base64; empty string clears PSK).
    #[serde(default)]
    pub preshared_key: Option<SecretString>,
    /// Optional 3-byte WARP reserved header override.
    #[serde(default)]
    pub reserved: Option<[u8; 3]>,
    /// Optional MASQUE TLS/QUIC SNI override.
    #[serde(default)]
    pub sni: Option<String>,
    /// Optional MASQUE transport override (`"h3"`/`"http3"` or `"h2"`/`"http2"`).
    #[serde(default)]
    pub transport: Option<String>,
}

/// Snapshot returned after a successful live endpoint swap.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointSwapResult {
    pub tag: String,
    pub kind: String,
    pub endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
}

/// Core proxy outbound interface implemented by Direct, Block, Shadowsocks, VLESS,
/// Trojan, AnyTLS, SOCKS5, HTTP, Hysteria2, TUIC, Naive, Mieru, TrustTunnel,
/// WireGuard, AmneziaWG, MASQUE, Selector, URLTest, and Fallback.
pub trait Outbound: Send + Sync {
    fn tag(&self) -> &str;
    fn kind(&self) -> &'static str;
    fn supports_udp(&self) -> bool {
        false
    }

    /// Whether a single UDP `PacketStream` from `dial_udp` can multiplex arbitrary target addresses.
    /// Protocols like VLESS fix the UDP destination in the stream header and must return `false`.
    fn udp_multiplexes_targets(&self) -> bool {
        true
    }

    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, Result<ProxyStream>>;

    fn dial_udp<'a>(
        &'a self,
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, Result<Box<dyn PacketStream>>> {
        let _ = target;
        Box::pin(async move {
            Err(anyhow::anyhow!(
                "outbound '{}' ({}) does not support UDP",
                self.tag(),
                self.kind()
            ))
        })
    }

    /// For group outbounds (Selector / URLTest / Fallback): currently active member tag.
    fn selected(&self) -> Option<String> {
        None
    }

    /// For group outbounds: all member tags.
    fn all_members(&self) -> Option<Vec<String>> {
        None
    }

    /// For Selector / URLTest / Fallback outbounds: switch active member dynamically (Clash API PUT /proxies/:name).
    fn select(&self, _member: &str) -> Result<()> {
        Err(anyhow::anyhow!(
            "outbound '{}' is not selectable",
            self.tag()
        ))
    }

    /// Whether this outbound exposes a direct L3 raw IP packet channel (`wireguard`, `awg`, `masque`).
    fn supports_l3(&self) -> bool {
        false
    }

    /// Returns `(supports_ipv4, supports_ipv6)` for direct L3 forwarding so `tun` can avoid
    /// pinning/opening an L3 channel for an unsupported address family before first attach.
    fn l3_families(&self) -> (bool, bool) {
        (false, false)
    }

    /// Opens a direct L3 raw IP packet channel for zero-TCP-termination TUN forwarding.
    fn open_l3<'a>(&'a self) -> BoxFuture<'a, Result<L3Channel>> {
        Box::pin(async move {
            Err(anyhow::anyhow!(
                "outbound '{}' ({}) does not support direct L3 forwarding",
                self.tag(),
                self.kind()
            ))
        })
    }

    /// Configured upstream detour outbound tag, if any.
    fn detour_tag(&self) -> Option<&str> {
        None
    }

    /// Notifies the outbound that host network interfaces or IP addresses changed (e.g. WAN/PPPoE/LTE
    /// reconnect) so persistent tunnels and connection pools rebind/refresh immediately instead of
    /// waiting for transport idle timeouts.
    fn on_network_change(&self) {}

    /// Whether this outbound supports live hot-swapping of its upstream endpoint via
    /// [`Outbound::swap_endpoint`] (`wireguard`, `awg`, `masque`). Group outbounds (`selector`,
    /// `urltest`, `fallback`) intentionally return `false`.
    fn supports_endpoint_swap(&self) -> bool {
        false
    }

    /// Hot-swaps the upstream endpoint (and optional peer key / SNI / transport) on a running
    /// tunnel outbound (`wireguard`, `awg`, `masque`) without tearing down TUN / `VirtualIpStack`.
    fn swap_endpoint(&self, _spec: &EndpointSwapSpec) -> Result<EndpointSwapResult> {
        Err(anyhow::anyhow!(
            "outbound '{}' ({}) does not support live endpoint swap",
            self.tag(),
            self.kind()
        ))
    }

    /// Returns a live JSON diagnostics snapshot for `type: "desync"` outbounds (learner card,
    /// adaptive cache metrics, fallback health), or `None` for non-desync outbounds.
    fn desync_status(&self) -> Option<serde_json::Value> {
        None
    }

    /// Clears adaptive strategy caches and learner backoff state for `type: "desync"` outbounds.
    fn clear_desync_cache(&self) -> Result<()> {
        Err(anyhow::anyhow!(
            "outbound '{}' ({}) is not a desync outbound",
            self.tag(),
            self.kind()
        ))
    }

    /// Best-effort synchronous flush of adaptive desync persistence to disk (called on shutdown).
    fn flush_desync_cache(&self) {}
}

pub type OutboundRef = Arc<dyn Outbound>;

/// Read-only outbound registry lookup trait shared across crates (e.g., `awgm-router` DNS detour)
/// without introducing circular dependencies between `awgm-router` and `awgm-outbound`.
pub trait OutboundLookup: Send + Sync {
    fn get_outbound(&self, tag: &str) -> Option<OutboundRef>;
}

/// Pure-Rust DNS resolver interface shared across crates (`awgm-router::DnsServer` -> `awgm-outbound`)
/// so outbounds honor `domain_resolver` / `default_domain_resolver` and avoid musl `getaddrinfo` quirks.
pub trait DomainResolver: Send + Sync {
    fn resolve_host<'a>(
        &'a self,
        host: &'a str,
        server_tag: Option<&'a str>,
        strategy: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>>>;

    /// Queries DNS `HTTPS` (Type 65) records for `domain` using optional `server_tag` and returns
    /// the raw wire `ECHConfigList` extracted from SvcParam key `5` (`ech`), if published.
    fn lookup_ech_config<'a>(
        &'a self,
        _domain: &'a str,
        _server_tag: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>>> {
        Box::pin(async { Ok(None) })
    }
}
