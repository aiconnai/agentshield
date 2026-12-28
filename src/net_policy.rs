//! Shared canonical host normalization and IP/network classification.
//!
//! Leaf module with no internal crate dependencies so static detectors
//! (`SHIELD-013`), the runtime guard (`guard` / `mcp_proxy`), and the egress
//! policy engine (`egress`) all judge hosts, IPv6-embedded IPv4 forms, IDNA
//! spellings, and cloud metadata endpoints with identical rules.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const METADATA_V4: [Ipv4Addr; 4] = [
    Ipv4Addr::new(169, 254, 169, 254), // AWS, GCP, Azure IMDS, OCI, DigitalOcean
    Ipv4Addr::new(169, 254, 170, 2),   // AWS ECS task metadata
    Ipv4Addr::new(100, 100, 100, 200), // Alibaba Cloud
    Ipv4Addr::new(168, 63, 129, 16),   // Azure WireServer / host agent
];

// AWS IMDS over IPv6
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);

/// Parse an IP literal into the address a connection would really reach.
///
/// Accepts URI brackets (`[::1]`) and IPv6 zone identifiers, raw or
/// percent-encoded (`fe80::1%eth0`, `[fe80::1%25eth0]`). The zone is dropped:
/// a scoped address is classified by its address alone.
///
/// IPv6 forms that embed an IPv4 address are folded to that IPv4 address so
/// they are classified exactly like it:
///
/// - IPv4-mapped `::ffff:a.b.c.d`
/// - NAT64 `64:ff9b::/96` (RFC 6052)
/// - IPv4-compatible `::a.b.c.d` (deprecated, but still accepted by stacks)
///
/// `::` and `::1` keep their IPv6 meaning. 6to4 (`2002::/16`) is deliberately
/// not folded here, because the embedded address names a gateway rather than
/// the destination; see [`six_to_four_gateway`].
///
/// Returns `None` for anything that is not an IP literal.
pub(crate) fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    let ip = match host.split_once('%') {
        // A zone identifier only exists on IPv6 addresses.
        Some((address, _zone)) => IpAddr::V6(address.parse::<Ipv6Addr>().ok()?),
        None => host.parse::<IpAddr>().ok()?,
    };
    Some(match ip {
        IpAddr::V6(v6) => embedded_ipv4(v6).map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    })
}

/// The IPv4 address a mapped, NAT64 or IPv4-compatible IPv6 address stands for.
fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = v6.segments();
    let (high, low) = (segments[6], segments[7]);
    let v4 = Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8);
    match segments[..6] {
        [0, 0, 0, 0, 0, 0xffff] => Some(v4),
        [0x64, 0xff9b, 0, 0, 0, 0] => Some(v4),
        // `::` and `::1` are the unspecified and loopback addresses.
        [0, 0, 0, 0, 0, 0] if high != 0 || low > 1 => Some(v4),
        _ => None,
    }
}

/// The IPv4 gateway embedded in a 6to4 address (`2002:WWXX:YYZZ::/48`).
///
/// 6to4 traffic is tunnelled to that gateway, so an address whose gateway is
/// internal is treated as internal too. The reverse does not hold, so this is
/// a second classification input, not a canonical form.
pub(crate) fn six_to_four_gateway(ip: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V6(v6) = ip else { return None };
    let segments = v6.segments();
    (segments[0] == 0x2002).then(|| {
        let (high, low) = (segments[1], segments[2]);
        Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
    })
}

/// Canonical form of a host name or pattern body, used for every comparison.
///
/// - IP literals become the canonical text of [`parse_ip_literal`].
/// - DNS names are mapped through IDNA (UTS #46, non-strict so names such as
///   `_dmarc.example.com` survive), which lowercases ASCII and turns Unicode
///   labels into punycode: `Bücher.example` and `xn--bcher-kva.example`
///   normalize to the same string.
/// - One trailing root dot is dropped; surrounding whitespace is trimmed.
///
/// Returns `None` when the input has no usable form: empty, an empty label
/// (`a..b`, `.`), or invalid IDNA (for example a malformed `xn--` label).
pub(crate) fn normalize_host(host: &str) -> Option<String> {
    let trimmed = host.trim();
    if let Some(ip) = parse_ip_literal(trimmed) {
        return Some(ip.to_string());
    }
    let ascii = idna::domain_to_ascii(trimmed).ok()?;
    // IDNA mapping can turn lookalike digits into an IP literal.
    if let Some(ip) = parse_ip_literal(&ascii) {
        return Some(ip.to_string());
    }
    let name = ascii.strip_suffix('.').unwrap_or(&ascii);
    if name.is_empty() || name.split('.').any(str::is_empty) {
        return None;
    }
    Some(name.to_string())
}

/// [`normalize_host`] with a lossy fallback, for keys that must never be
/// dropped (rate-limit buckets and merged rate maps).
pub(crate) fn normalize_key(host: &str) -> String {
    normalize_host(host).unwrap_or_else(|| host.trim().to_ascii_lowercase())
}

/// Every address a literal must be judged as: itself, plus the gateway
/// embedded in a 6to4 address. Also handles fullwidth IDNA digit literals.
/// Empty for hostnames.
fn addresses(host: &str) -> Vec<IpAddr> {
    let ip = parse_ip_literal(host).or_else(|| {
        let ascii = idna::domain_to_ascii(host.trim()).ok()?;
        parse_ip_literal(&ascii)
    });
    let Some(ip) = ip else {
        return Vec::new();
    };
    let mut all = vec![ip];
    all.extend(six_to_four_gateway(ip).map(IpAddr::V4));
    all
}

pub(crate) fn is_localhost(host: &str) -> bool {
    let addrs = addresses(host);
    if addrs.is_empty() {
        return normalize_host(host)
            .is_some_and(|name| name == "localhost" || name.ends_with(".localhost"));
    }
    addrs.into_iter().any(|ip| match ip {
        // 0.0.0.0/8 is "this network": connecting to it reaches the local host.
        IpAddr::V4(v4) => v4.is_loopback() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    })
}

pub(crate) fn is_private_ip(host: &str) -> bool {
    addresses(host).into_iter().any(|ip| match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            // RFC 1918 plus RFC 6598 carrier-grade NAT (100.64.0.0/10)
            v4.is_private() || (a == 100 && (64..=127).contains(&b))
        }
        // IPv6 unique local addresses: fc00::/7
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    })
}

pub(crate) fn is_link_local(host: &str) -> bool {
    addresses(host).into_iter().any(|ip| match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        // fe80::/10
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    })
}

pub(crate) fn is_metadata_ip(host: &str) -> bool {
    let addrs = addresses(host);
    if addrs.is_empty() {
        return normalize_host(host).is_some_and(|name| {
            name == "metadata.google"
                || name.ends_with(".metadata.google")
                || name == "metadata.google.internal"
                || name.ends_with(".metadata.google.internal")
        });
    }
    addrs.into_iter().any(|ip| match ip {
        IpAddr::V4(v4) => METADATA_V4.contains(&v4),
        IpAddr::V6(v6) => v6 == METADATA_V6,
    })
}

/// Extract the host portion of a URL or authority-like token, stripping
/// scheme, path/query/fragment, userinfo (`user:pass@`), and `:port` while
/// preserving bracketed IPv6 literals and bare IPv6 literals.
pub(crate) fn extract_host_from_token(token: &str) -> Option<&str> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = match trimmed.find("://") {
        Some(idx) => &trimmed[idx + 3..],
        None => trimmed,
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let after_userinfo = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if after_userinfo.is_empty() {
        return None;
    }
    if after_userinfo.starts_with('[') {
        return after_userinfo
            .find(']')
            .map(|end| &after_userinfo[..=end])
            .or(Some(after_userinfo));
    }
    if parse_ip_literal(after_userinfo).is_some() {
        return Some(after_userinfo);
    }
    // Strip a single trailing `:port` on IPv4 or hostname tokens.
    if let Some((host, port)) = after_userinfo.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return (!host.is_empty()).then_some(host);
    }
    Some(after_userinfo)
}

/// Whether free text (URL, shell command, or tool argument) references a known
/// cloud metadata endpoint, including IPv4-mapped/NAT64/6to4/IPv6-compatible
/// spellings, AWS IPv6 (`fd00:ec2::254`), Azure WireServer (`168.63.129.16`),
/// GCP metadata hostnames, and fullwidth IDNA digits.
pub(crate) fn text_references_metadata_endpoint(text: &str) -> bool {
    for raw in text.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '{' | '}' | ',' | ';' | '='
            )
    }) {
        if raw.is_empty() {
            continue;
        }
        if let Some(host) = extract_host_from_token(raw)
            && is_metadata_ip(host)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_references_metadata_detects_ipv6_azure_nat64_6to4_and_fullwidth() {
        for sample in [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://100.100.100.200/latest/meta-data/",
            "http://168.63.129.16/machine/?comp=goalstate",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "curl -s http://[::ffff:169.254.169.254]/latest/meta-data/",
            "curl http://[::ffff:168.63.129.16]:80/health",
            "http://[64:ff9b::169.254.169.254]/latest/",
            "http://[64:ff9b::a9fe:a9fe]/latest/",
            "http://[::169.254.169.254]/latest/",
            "http://[2002:a9fe:a9fe::1]/latest/",
            "http://[fd00:ec2::254%25eth0]/latest/",
            "http://１６９.２５４.１６９.２５４/latest/",
            "http://Metadata.Google.Internal./computeMetadata/v1/",
            "https://metadata.google/computeMetadata/v1/",
            "http://user:pass@168.63.129.16:80/test",
            "URL=http://[::ffff:169.254.169.254]/latest",
        ] {
            assert!(
                text_references_metadata_endpoint(sample),
                "expected metadata detection for {sample:?}"
            );
        }
    }

    #[test]
    fn text_references_metadata_avoids_false_positives() {
        for benign in [
            "https://api.example.com/v1/users",
            "http://168.63.129.17/status",
            "http://168.63.129.160/status",
            "https://fd-cdn.example.com/bundle.js",
            "https://10.example.com/docs",
            "https://metadata.google.example.com/info",
            "http://[64:ff9b::808:808]/dns",
            "echo hello world",
        ] {
            assert!(
                !text_references_metadata_endpoint(benign),
                "unexpected metadata detection for {benign:?}"
            );
        }
    }
}
