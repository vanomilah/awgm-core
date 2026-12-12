use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::Mutex;

use anyhow::{Result, bail};
use ipnet::{Ipv4Net, Ipv6Net};
use lru::LruCache;

use awgm_proto::config::FakeIpConfig;

struct PoolInner {
    v4_net: Ipv4Net,
    v4_base: u32,
    v4_size: u32,
    v4_cursor: u32,
    v6_net: Ipv6Net,
    v6_base: u128,
    v6_size: u128,
    v6_cursor: u128,
    domain_to_v4: LruCache<String, Ipv4Addr>,
    v4_to_domain: LruCache<Ipv4Addr, String>,
    domain_to_v6: LruCache<String, Ipv6Addr>,
    v6_to_domain: LruCache<Ipv6Addr, String>,
}

/// Thread-safe bidirectional FakeIP allocator (`198.18.0.0/15` + `fc00::/18`) with bounded LRU memory.
pub struct FakeIpPool {
    inner: Mutex<PoolInner>,
    v4_net: Ipv4Net,
    v6_net: Ipv6Net,
}

impl FakeIpPool {
    pub fn from_config(cfg: &FakeIpConfig) -> Result<Self> {
        let v4_net: Ipv4Net = cfg.inet4_range.parse().map_err(|e| {
            anyhow::anyhow!("invalid fakeip inet4_range '{}': {e}", cfg.inet4_range)
        })?;
        let v6_net: Ipv6Net = cfg.inet6_range.parse().map_err(|e| {
            anyhow::anyhow!("invalid fakeip inet6_range '{}': {e}", cfg.inet6_range)
        })?;

        let v4_base = u32::from(v4_net.network());
        let v4_host_bits = 32u32.saturating_sub(v4_net.prefix_len() as u32);
        let v4_size = if v4_host_bits >= 31 {
            u32::MAX / 2
        } else {
            (1u32 << v4_host_bits).saturating_sub(4)
        };
        if v4_size < 16 {
            bail!("fakeip inet4_range '{}' too small", cfg.inet4_range);
        }

        let v6_base = u128::from(v6_net.network());
        let v6_host_bits = 128u32.saturating_sub(v6_net.prefix_len() as u32);
        let v6_size: u128 = if v6_host_bits >= 32 {
            1u128 << 30
        } else {
            (1u128 << v6_host_bits).saturating_sub(4)
        };
        if v6_size < 16 {
            bail!("fakeip inet6_range '{}' too small", cfg.inet6_range);
        }

        #[cfg(target_pointer_width = "32")]
        const FAKEIP_MAX_ENTRIES: usize = 8_192;
        #[cfg(not(target_pointer_width = "32"))]
        const FAKEIP_MAX_ENTRIES: usize = 32_768;

        let v4_cap =
            NonZeroUsize::new((v4_size.saturating_sub(2) as usize).min(FAKEIP_MAX_ENTRIES))
                .unwrap();
        let v6_cap =
            NonZeroUsize::new((v6_size.saturating_sub(2) as usize).min(FAKEIP_MAX_ENTRIES))
                .unwrap();
        Ok(Self {
            v4_net,
            v6_net,
            inner: Mutex::new(PoolInner {
                v4_net,
                v4_base,
                v4_size,
                v4_cursor: 2, // skip .0 and .1 (gateway)
                v6_net,
                v6_base,
                v6_size,
                v6_cursor: 2,
                domain_to_v4: LruCache::new(v4_cap),
                v4_to_domain: LruCache::new(v4_cap),
                domain_to_v6: LruCache::new(v6_cap),
                v6_to_domain: LruCache::new(v6_cap),
            }),
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4_net.contains(&v4),
            IpAddr::V6(v6) => self.v6_net.contains(&v6),
        }
    }

    /// Allocates or returns the cached FakeIPv4 for `domain`, returning `None` for empty,
    /// overlong (`> 253` bytes), or control-character hostnames so LRU memory stays bounded.
    pub fn try_allocate_v4(&self, domain: &str) -> Option<Ipv4Addr> {
        let key = normalize_domain(domain);
        if key.is_empty() || key.len() > 253 || key.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&ip) = g.domain_to_v4.get(&key) {
            g.v4_to_domain.get(&ip);
            return Some(ip);
        }
        // L11: When at capacity, recycle the true LRU IP (never overwriting MRU slots on wrap).
        let ip = if g.v4_to_domain.len() >= g.v4_to_domain.cap().get() {
            let (lru_ip, lru_domain) = g.v4_to_domain.pop_lru().unwrap();
            g.domain_to_v4.pop(&lru_domain);
            lru_ip
        } else {
            let mut chosen = Ipv4Addr::from(g.v4_base.wrapping_add(2));
            for _ in 0..g.v4_size {
                let offset = g.v4_cursor;
                g.v4_cursor += 1;
                if g.v4_cursor >= g.v4_size {
                    g.v4_cursor = 2;
                }
                let cand = Ipv4Addr::from(g.v4_base.wrapping_add(offset));
                if !g.v4_to_domain.contains(&cand) {
                    chosen = cand;
                    break;
                }
            }
            chosen
        };
        if let Some((evicted_ip, old_domain)) = g.v4_to_domain.push(ip, key.clone())
            && (evicted_ip != ip || old_domain != key)
        {
            g.domain_to_v4.pop(&old_domain);
        }
        if let Some((evicted_domain, evicted_ip)) = g.domain_to_v4.push(key, ip)
            && evicted_ip != ip
        {
            let _ = evicted_domain;
            g.v4_to_domain.pop(&evicted_ip);
        }
        let _ = g.v4_net;
        Some(ip)
    }

    pub fn allocate_v4(&self, domain: &str) -> Ipv4Addr {
        self.try_allocate_v4(domain)
            .unwrap_or_else(|| Ipv4Addr::from(u32::from(self.v4_net.network()).wrapping_add(1)))
    }

    /// Allocates or returns the cached FakeIPv6 for `domain`, returning `None` for empty,
    /// overlong (`> 253` bytes), or control-character hostnames so LRU memory stays bounded.
    pub fn try_allocate_v6(&self, domain: &str) -> Option<Ipv6Addr> {
        let key = normalize_domain(domain);
        if key.is_empty() || key.len() > 253 || key.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&ip) = g.domain_to_v6.get(&key) {
            g.v6_to_domain.get(&ip);
            return Some(ip);
        }
        let ip = if g.v6_to_domain.len() >= g.v6_to_domain.cap().get() {
            let (lru_ip, lru_domain) = g.v6_to_domain.pop_lru().unwrap();
            g.domain_to_v6.pop(&lru_domain);
            lru_ip
        } else {
            let mut chosen = Ipv6Addr::from(g.v6_base.wrapping_add(2));
            let steps = g.v6_size.min(65_540) as usize;
            for _ in 0..steps {
                let offset = g.v6_cursor;
                g.v6_cursor += 1;
                if g.v6_cursor >= g.v6_size {
                    g.v6_cursor = 2;
                }
                let cand = Ipv6Addr::from(g.v6_base.wrapping_add(offset));
                if !g.v6_to_domain.contains(&cand) {
                    chosen = cand;
                    break;
                }
            }
            chosen
        };
        if let Some((evicted_ip, old_domain)) = g.v6_to_domain.push(ip, key.clone())
            && (evicted_ip != ip || old_domain != key)
        {
            g.domain_to_v6.pop(&old_domain);
        }
        if let Some((evicted_domain, evicted_ip)) = g.domain_to_v6.push(key, ip)
            && evicted_ip != ip
        {
            let _ = evicted_domain;
            g.v6_to_domain.pop(&evicted_ip);
        }
        let _ = g.v6_net;
        Some(ip)
    }

    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        self.try_allocate_v6(domain)
            .unwrap_or_else(|| Ipv6Addr::from(u128::from(self.v6_net.network()).wrapping_add(1)))
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        if !self.contains(ip) {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match ip {
            IpAddr::V4(v4) => {
                let d = g.v4_to_domain.get(&v4).cloned()?;
                g.domain_to_v4.get(&d);
                Some(d)
            }
            IpAddr::V6(v6) => {
                let d = g.v6_to_domain.get(&v6).cloned()?;
                g.domain_to_v6.get(&d);
                Some(d)
            }
        }
    }
}

pub fn normalize_domain(d: &str) -> String {
    d.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakeip_alloc_and_reverse_lookup() {
        let pool = FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/15".to_string(),
            inet6_range: "fc00::/18".to_string(),
        })
        .unwrap();
        let ip1 = pool.allocate_v4("Example.COM.");
        let ip2 = pool.allocate_v4("example.com");
        assert_eq!(ip1, ip2);
        assert!(pool.contains(IpAddr::V4(ip1)));
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(ip1)).as_deref(),
            Some("example.com")
        );

        let ip6 = pool.allocate_v6("ipv6.test");
        assert!(pool.contains(IpAddr::V6(ip6)));
        assert_eq!(
            pool.lookup_domain(IpAddr::V6(ip6)).as_deref(),
            Some("ipv6.test")
        );
    }

    #[test]
    fn fakeip_lru_eviction_keeps_reverse_map_consistent() {
        // /27 has 28 usable slots -> cap=28; allocating 40 distinct domains triggers LRU evictions.
        let pool = FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/27".to_string(),
            inet6_range: "fc00::/120".to_string(),
        })
        .unwrap();
        let mut last = Vec::new();
        for i in 0..40 {
            let d = format!("d{i}.example.test");
            let ip = pool.allocate_v4(&d);
            assert_eq!(
                pool.lookup_domain(IpAddr::V4(ip)).as_deref(),
                Some(d.as_str())
            );
            last.push((d, ip));
        }
        // Re-allocating an evicted domain must allocate a fresh IP that resolves back to itself.
        let ip_re = pool.allocate_v4("d0.example.test");
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(ip_re)).as_deref(),
            Some("d0.example.test")
        );

        // L11: Keeping an entry hot via lookup_domain prevents cursor wrap from overwriting it.
        let hot_ip = ip_re;
        for i in 100..115 {
            assert_eq!(
                pool.lookup_domain(IpAddr::V4(hot_ip)).as_deref(),
                Some("d0.example.test")
            );
            let _ = pool.allocate_v4(&format!("extra{i}.example.test"));
        }
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(hot_ip)).as_deref(),
            Some("d0.example.test")
        );
    }

    #[test]
    fn fakeip_rejects_tiny_ipv6_range() {
        let res = FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/15".to_string(),
            inet6_range: "fc00::/126".to_string(),
        });
        assert!(res.is_err());
    }

    #[test]
    fn fakeip_rejects_empty_and_overlong_domains_without_storing() {
        let pool = FakeIpPool::from_config(&FakeIpConfig {
            enabled: true,
            inet4_range: "198.18.0.0/15".to_string(),
            inet6_range: "fc00::/18".to_string(),
        })
        .unwrap();
        let overlong = format!("{}.test", "a".repeat(255));
        assert!(pool.try_allocate_v4("").is_none());
        assert!(pool.try_allocate_v4(".").is_none());
        assert!(pool.try_allocate_v4(&overlong).is_none());
        assert!(pool.try_allocate_v6("").is_none());
        assert!(pool.try_allocate_v6(&overlong).is_none());

        // Fallback `allocate_v4`/`allocate_v6` must not insert invalid domains into reverse maps
        // and must not alias an active valid allocation (cursor starts at +2, fallback uses +1).
        let valid_v4 = pool.allocate_v4("valid.example.com");
        let fallback_v4 = pool.allocate_v4(&overlong);
        assert_ne!(fallback_v4, valid_v4);
        assert!(pool.lookup_domain(IpAddr::V4(fallback_v4)).is_none());

        let valid_v6 = pool.allocate_v6("valid.example.com");
        let fallback_v6 = pool.allocate_v6("");
        assert_ne!(fallback_v6, valid_v6);
        assert!(pool.lookup_domain(IpAddr::V6(fallback_v6)).is_none());
    }
}
