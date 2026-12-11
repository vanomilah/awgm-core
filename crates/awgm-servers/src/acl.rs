use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns `true` if `ip` is a FIRC FakeIP (`198.18.0.0/15` or `10.255.0.0/16`).
pub fn is_firc_fake_ip(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)) || (oct[0] == 10 && oct[1] == 255)
}

/// Returns `true` if `ip` is a local/private LAN address that should bypass policy marks,
/// tunnel bindings, and SOCKS5 egress when `allow_private` / `bypass_lan` is enabled.
/// FIRC FakeIP ranges (`198.18.0.0/15`, `10.255.0.0/16`) are explicitly excluded so FakeIP
/// connections always traverse the configured routing mark / egress.
pub fn is_private_lan_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            if is_firc_fake_ip(v4) {
                return false;
            }
            let oct = v4.octets();
            oct[0] == 127
                || oct[0] == 10
                || (oct[0] == 172 && (16..=31).contains(&oct[1]))
                || (oct[0] == 192 && oct[1] == 168)
                || (oct[0] == 100 && (64..=127).contains(&oct[1]))
                || (oct[0] == 169 && oct[1] == 254)
        }
        IpAddr::V6(v6) => {
            let seg = v6.octets();
            v6.is_loopback()
                || (seg[0] == 0xfe && (seg[1] & 0xc0) == 0x80)
                || (seg[0] & 0xfe) == 0xfc
        }
    }
}

/// Returns `true` if `ip` is a special-use / non-public IPv4 address.
pub fn is_special_use_ipv4(ip: Ipv4Addr, allow_fakeip: bool) -> bool {
    let oct = ip.octets();
    if allow_fakeip && is_firc_fake_ip(ip) {
        return false;
    }
    if oct[0] == 0 || oct[0] == 10 || oct[0] == 127 || oct[0] >= 224 {
        return true;
    }
    if oct[0] == 100 && (64..=127).contains(&oct[1]) {
        return true; // CGNAT 100.64.0.0/10
    }
    if oct[0] == 169 && oct[1] == 254 {
        return true; // Link-local 169.254.0.0/16
    }
    if oct[0] == 172 && (16..=31).contains(&oct[1]) {
        return true; // RFC1918 172.16.0.0/12
    }
    if oct[0] == 192 && oct[1] == 0 && (oct[2] == 0 || oct[2] == 2) {
        return true; // 192.0.0.0/24, 192.0.2.0/24
    }
    if oct[0] == 192 && oct[1] == 168 {
        return true; // RFC1918 192.168.0.0/16
    }
    if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) {
        return true; // Benchmarking 198.18.0.0/15
    }
    if oct[0] == 198 && oct[1] == 51 && oct[2] == 100 {
        return true; // TEST-NET-2 198.51.100.0/24
    }
    if oct[0] == 203 && oct[1] == 0 && oct[2] == 113 {
        return true; // TEST-NET-3 203.0.113.0/24
    }
    false
}

/// Returns `true` if `ip` is a special-use / non-public IPv6 address.
pub fn is_special_use_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.octets();
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg[0] == 0xfe && (seg[1] & 0xc0) == 0x80) // link-local fe80::/10
        || (seg[0] == 0xfe && (seg[1] & 0xc0) == 0xc0) // site-local fec0::/10
        || (seg[0] & 0xfe) == 0xfc
    // ULA fc00::/7
    {
        return true;
    }
    // Discard-Only 0100::/64 (RFC 6666)
    if seg[0] == 0x01 && seg[1] == 0x00 && seg[2..8].iter().all(|&b| b == 0) {
        return true;
    }
    // Documentation 2001:db8::/32
    if seg[0] == 0x20 && seg[1] == 0x01 && seg[2] == 0x0d && seg[3] == 0xb8 {
        return true;
    }
    // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96
    if seg[..10].iter().all(|&b| b == 0)
        && ((seg[10] == 0xff && seg[11] == 0xff) || (seg[10] == 0x00 && seg[11] == 0x00))
    {
        let v4 = Ipv4Addr::new(seg[12], seg[13], seg[14], seg[15]);
        return is_special_use_ipv4(v4, false);
    }
    // IPv4-translated SIIT ::ffff:0:0:0/96 (RFC 2765)
    if seg[..8].iter().all(|&b| b == 0)
        && seg[8] == 0xff
        && seg[9] == 0xff
        && seg[10] == 0x00
        && seg[11] == 0x00
    {
        let v4 = Ipv4Addr::new(seg[12], seg[13], seg[14], seg[15]);
        return is_special_use_ipv4(v4, false);
    }
    // Teredo 2001::/32
    if seg[0] == 0x20 && seg[1] == 0x01 && seg[2] == 0x00 && seg[3] == 0x00 {
        return true;
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if seg[0] == 0x00 && seg[1] == 0x64 && seg[2] == 0xff && seg[3] == 0x9b {
        if seg[4..12].iter().all(|&b| b == 0) {
            let v4 = Ipv4Addr::new(seg[12], seg[13], seg[14], seg[15]);
            return is_special_use_ipv4(v4, false);
        }
        if seg[4] == 0x00 && seg[5] == 0x01 {
            return true;
        }
    }
    // 6to4 2002::/16 embedded IPv4
    if seg[0] == 0x20 && seg[1] == 0x02 {
        let v4 = Ipv4Addr::new(seg[2], seg[3], seg[4], seg[5]);
        if is_special_use_ipv4(v4, false) {
            return true;
        }
    }
    false
}

/// Parse legacy BSD `inet_aton` IPv4 forms (`127.1`, `0177.0.0.1`, `0x7f000001`, `2130706433`).
fn parse_bsd_ipv4(s: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let v = if let Some(hex_s) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex_s.is_empty() || !hex_s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u32::from_str_radix(hex_s, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
                return None;
            }
            u32::from_str_radix(part, 8).ok()?
        } else {
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse::<u32>().ok()?
        };
        vals.push(v);
    }

    let raw: u32 = match vals.as_slice() {
        [a] => *a,
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (*a << 24) | *b,
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (*a << 24) | (*b << 16) | *c,
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            (*a << 24) | (*b << 16) | (*c << 8) | *d
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(raw))
}

/// Destination ACL policy matching `c-core/xhttpd/sniff_and_dial.c` with hardened parsing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DestinationAcl {
    pub allow_private: bool,
    pub allow_fakeip: bool,
}

impl DestinationAcl {
    pub fn check_host(&self, host: &str) -> bool {
        if host.is_empty() || host.len() >= 256 || host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return false;
        }
        if self.allow_private {
            return true;
        }

        // Reject IPv6 zone identifiers (e.g. `fe80::1%eth0`, `::1%lo`).
        if host.contains('%') {
            return false;
        }

        // Reject unmatched or nested brackets, or trailing characters after `]`.
        let unbracketed = if host.contains('[') || host.contains(']') {
            let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
                return false;
            };
            if inner.contains('[') || inner.contains(']') || inner.is_empty() {
                return false;
            }
            inner
        } else {
            host
        };

        let clean = unbracketed.trim_end_matches('.');
        if clean.is_empty() {
            return false;
        }

        let lower = clean.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "localhost"
                | "localhost.localdomain"
                | "localdomain"
                | "localhost4"
                | "localhost4.localdomain4"
                | "localhost6"
                | "localhost6.localdomain6"
                | "ip6-localhost"
                | "ip6-loopback"
                | "ip6-localnet"
                | "ip6-mcastprefix"
                | "ip6-allnodes"
                | "ip6-allrouters"
                | "ip6-allhosts"
                | "local"
                | "lan"
                | "home.arpa"
                | "internal"
        ) || lower.ends_with(".localhost")
            || lower.ends_with(".localdomain")
            || lower.ends_with(".local")
            || lower.ends_with(".lan")
            || lower.ends_with(".home.arpa")
            || lower.ends_with(".internal")
        {
            return false;
        }

        if let Ok(ip) = clean.parse::<IpAddr>() {
            return self.check_ip(ip);
        }
        if let Some(bsd_v4) = parse_bsd_ipv4(clean) {
            return self.check_ip(IpAddr::V4(bsd_v4));
        }
        // Reject raw IPv6-like strings (containing `:`) that failed standard `IpAddr` parsing.
        if clean.contains(':') {
            return false;
        }
        true
    }

    pub fn check_ip(&self, ip: IpAddr) -> bool {
        if self.allow_private {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => !is_special_use_ipv4(v4, self.allow_fakeip),
            IpAddr::V6(v6) => !is_special_use_ipv6(v6),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_parity_and_hardened_ssrf_checks() {
        let strict = DestinationAcl {
            allow_private: false,
            allow_fakeip: false,
        };
        let fakeip_ok = DestinationAcl {
            allow_private: false,
            allow_fakeip: true,
        };
        let allow_all = DestinationAcl {
            allow_private: true,
            allow_fakeip: false,
        };

        // Blocked private/special IPv4 + BSD inet_aton forms
        for h in [
            "127.0.0.1",
            "127.1",
            "0177.0.0.1",
            "0x7f000001",
            "2130706433",
            "3232258561", // 192.168.90.1
            "10.0.0.1",
            "100.64.1.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.90.1",
            "198.18.0.25",
            "198.51.100.1",
            "203.0.113.5",
            "224.0.0.1",
            "0.0.0.0",
        ] {
            assert!(!strict.check_host(h), "expected blocked: {h}");
            assert!(
                allow_all.check_host(h),
                "expected allowed when allow_private=true: {h}"
            );
        }

        // FakeIP exception
        assert!(fakeip_ok.check_host("198.18.0.25"));
        assert!(fakeip_ok.check_host("10.255.0.1"));
        assert!(!fakeip_ok.check_host("10.0.0.1"));

        // Public IPv4
        assert!(strict.check_host("1.1.1.1"));
        assert!(strict.check_host("8.8.8.8"));

        // Blocked special IPv6, zone IDs, malformed brackets, SIIT, Discard-Only
        for h in [
            "::1",
            "[::1]",
            "[::1].",
            "[127.0.0.1",
            "[[::1]]",
            "fe80::1%eth0",
            "::1%lo",
            "fe80::1",
            "fd00::1",
            "::ffff:192.168.10.1",
            "::ffff:0:127.0.0.1",
            "0100::1",
            "2001:db8::1",
            "2001::1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "2002:c0a8:0101::1",
        ] {
            assert!(!strict.check_host(h), "expected IPv6/bracket blocked: {h}");
        }

        // Public IPv6 + NAT64 public + 6to4 public
        assert!(strict.check_host("2606:4700:4700::1111"));
        assert!(strict.check_host("64:ff9b::1.1.1.1"));
        assert!(strict.check_host("2002:0101:0101::1"));

        // Blocked local domains (including bare local TLDs and standard Linux /etc/hosts aliases)
        for d in [
            "localhost",
            "LOCALHOST.",
            "localhost.localdomain",
            "LOCALHOST.LOCALDOMAIN.",
            "localdomain",
            "foo.localdomain",
            "localhost4",
            "localhost4.localdomain4",
            "localhost6",
            "localhost6.localdomain6",
            "ip6-localhost",
            "ip6-loopback",
            "ip6-localnet",
            "ip6-allnodes",
            "local",
            "lan",
            "home.arpa",
            "internal",
            "metadata.google.internal",
            "foo.localhost",
            "router.local",
            "nas.lan",
            "box.home.arpa",
            "",
        ] {
            assert!(!strict.check_host(d), "expected domain blocked: {d}");
        }
        assert!(strict.check_host("example.com"));
        assert!(strict.check_host("api.telegram.org."));

        // Control chars / whitespace must be rejected even when allow_private=true
        for bad in [
            "example.com\r\n",
            "example.com ",
            " example.com",
            "bad\0host",
            "bad\thost",
        ] {
            assert!(!strict.check_host(bad), "expected blocked: {bad:?}");
            assert!(
                !allow_all.check_host(bad),
                "expected blocked even with allow_private=true: {bad:?}"
            );
        }
    }

    #[test]
    fn private_lan_ip_classification_excludes_firc_fakeip() {
        for lan in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.90.1",
            "100.64.0.1",
            "169.254.1.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:192.168.90.1",
        ] {
            assert!(
                is_private_lan_ip(lan.parse().unwrap()),
                "expected private LAN: {lan}"
            );
        }
        for non_lan in [
            "198.18.0.25",
            "198.19.1.1",
            "10.255.0.1",
            "::ffff:198.18.0.25",
            "::ffff:10.255.0.1",
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
        ] {
            assert!(
                !is_private_lan_ip(non_lan.parse().unwrap()),
                "expected non-LAN: {non_lan}"
            );
        }
    }
}
