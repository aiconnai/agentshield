//! Shared canonical host normalization and IP/network classification.
//!
//! Leaf module with no internal crate dependencies so static detectors
//! (`SHIELD-013`), the runtime guard (`guard` / `mcp_proxy`), and the egress
//! policy engine (`egress`) all judge hosts, IPv6-embedded IPv4 forms, IDNA
//! spellings, and cloud metadata endpoints with identical rules.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const METADATA_V4: [Ipv4Addr; 4] = [
    Ipv4Addr::new(169, 254, 169, 254), // AWS, GCP, Azure IMDS, OCI, DigitalOcean
    Ipv4Addr::new(169, 254, 170, 2),   // AWS ECS task metadata
    Ipv4Addr::new(100, 100, 100, 200), // Alibaba Cloud
    Ipv4Addr::new(168, 63, 129, 16),   // Azure WireServer / host agent
];

const METADATA_V4_TEXTS: [&str; 4] = [
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "168.63.129.16",
];

const METADATA_DOMAINS: [&str; 3] = [
    "metadata.google.internal",
    "metadata.google",
    "metadata.goog",
];

// AWS IMDS over IPv6
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);

/// Parse an IPv4 number component under WHATWG URL / `inet_aton` rules
/// (`0x...` hex, leading `0` octal, otherwise decimal), stripping arbitrary
/// leading zeros before checking 32-bit digit bounds.
fn parse_ipv4_part(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let sig = hex.trim_start_matches('0');
        if sig.is_empty() {
            return Some(0);
        }
        if sig.len() > 8 {
            return None;
        }
        return u64::from_str_radix(sig, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        let sig = part.trim_start_matches('0');
        if sig.is_empty() {
            return Some(0);
        }
        // Max u32 in octal is 37777777777 (11 digits).
        if sig.len() > 11 {
            return None;
        }
        return u64::from_str_radix(sig, 8).ok();
    }
    if part.len() > 10 || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Parse legacy `inet_aton` / WHATWG IPv4 spellings (single integer
/// `2852039166`, hex `0xa9fea9fe`, octal `0251.0376.0251.0376`, short dotted
/// `169.254.43518`), allowing at most one trailing root dot.
fn parse_legacy_ipv4(host: &str) -> Option<Ipv4Addr> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('[')
        || trimmed.contains(':')
        || trimmed.contains('%')
    {
        return None;
    }
    let without_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_dot.is_empty() || without_dot.ends_with('.') {
        return None;
    }
    let mut nums = [0u64; 4];
    let mut count = 0usize;
    for part in without_dot.splitn(5, '.') {
        if count >= 4 {
            return None;
        }
        nums[count] = parse_ipv4_part(part)?;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    let last_idx = count - 1;
    let last_limit: u64 = 1u64 << (8 * (5 - count));
    if nums[last_idx] >= last_limit {
        return None;
    }
    let mut ipv4: u32 = nums[last_idx] as u32;
    for (idx, &num) in nums[..last_idx].iter().enumerate() {
        if num > 255 {
            return None;
        }
        ipv4 |= (num as u32) << (24 - 8 * idx);
    }
    Some(Ipv4Addr::from(ipv4))
}

/// Parse an IP literal into the address a connection would really reach.
///
/// Accepts URI brackets (`[::1]`), one optional trailing root dot on IPv4
/// literals (`169.254.169.254.`), legacy WHATWG/`inet_aton` IPv4 spellings
/// (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`, `169.254.43518`), and
/// IPv6 zone identifiers, raw or percent-encoded (`fe80::1%eth0`,
/// `[fe80::1%25eth0]`). The zone is dropped: a scoped address is classified by
/// its address alone.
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
        None => host
            .parse::<IpAddr>()
            .ok()
            .or_else(|| parse_legacy_ipv4(host).map(IpAddr::V4))?,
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

/// Canonical form of a wildcard suffix body (e.g. `169.254` in `*.169.254`
/// or `Bücher.Example.` in `*.Bücher.Example.`) using IDNA UTS #46 without
/// folding short dotted numeric suffixes via legacy `inet_aton` IPv4 parsing.
pub(crate) fn normalize_wildcard_body(body: &str) -> Option<String> {
    let trimmed = body.trim();
    let ascii = idna::domain_to_ascii(trimmed).ok()?;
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

/// Strip a valid URL scheme prefix (`scheme:/+`, `scheme:\+`, or special
/// `http:`/`https:` with optional slashes/backslashes) or scheme-relative
/// prefix (`//+` / `\\+`), returning `(rest, had_scheme_or_slashes)`.
fn strip_scheme_prefix(trimmed: &str) -> (&str, bool) {
    if let Some(rest) = trimmed
        .strip_prefix("//")
        .or_else(|| trimmed.strip_prefix("\\\\"))
    {
        return (rest.trim_start_matches(['/', '\\']), true);
    }
    if let Some(colon) = trimmed.find(':')
        && colon > 0
        && colon <= 32
    {
        let scheme = &trimmed[..colon];
        let after_colon = &trimmed[colon + 1..];
        let valid_scheme = scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if valid_scheme && after_colon.starts_with(['/', '\\']) {
            return (after_colon.trim_start_matches(['/', '\\']), true);
        }
        if (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
            && !after_colon.is_empty()
        {
            return (after_colon.trim_start_matches(['/', '\\']), true);
        }
    }
    (trimmed, false)
}

/// Extract the host portion of a URL or authority-like token, stripping
/// scheme (`scheme://`, malformed single-slash `scheme:/`, or scheme-relative
/// `//`), path/query/fragment (including `\`), userinfo (`user:pass@`), and
/// `:port` (including an empty trailing `:`) while preserving bracketed IPv6
/// literals and bare IPv6 literals.
pub(crate) fn extract_host_from_token(token: &str) -> Option<&str> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (after_scheme, _) = strip_scheme_prefix(trimmed);
    let authority = after_scheme
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or("");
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
    // Strip a single trailing `:port` (or empty trailing `:`) on IPv4 or
    // hostname tokens.
    if let Some((host, port)) = after_userinfo.rsplit_once(':')
        && !host.contains(':')
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return (!host.is_empty()).then_some(host);
    }
    Some(after_userinfo)
}

/// Fold fullwidth ASCII characters (`U+FF01..=U+FF5E`), ideographic/fullwidth
/// dots (`U+3002`, `U+FF0E`, `U+FF61`), and ASCII uppercase into lowercase
/// ASCII so lookalike spellings are caught without extra allocations on pure
/// ASCII input.
fn fold_lookalike_ascii_lower(text: &str) -> Cow<'_, str> {
    if text
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\u{FF01}'..='\u{FF5E}' => {
                let ascii = (ch as u32 - 0xFEE0) as u8 as char;
                out.push(ascii.to_ascii_lowercase());
            }
            '\u{3002}' | '\u{FF61}' => out.push('.'),
            _ => out.push(ch.to_ascii_lowercase()),
        }
    }
    Cow::Owned(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decode ASCII `%XX` percent-escapes once; returns `None` when nothing changed.
fn percent_decode_once(text: &str) -> Option<String> {
    if !text.as_bytes().contains(&b'%') {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            changed = true;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    changed.then(|| String::from_utf8_lossy(&out).into_owned())
}

/// Boundary-aware literal check matching Python `@shield(block_ssrf=True)`:
/// catches exact metadata IPv4/IPv6/domain occurrences including wildcard DNS
/// (`169.254.169.254.nip.io`, `a-169.254.169.254.sslip.io`) without prefix or
/// suffix false positives (`168.63.129.160`, `metadata.google.example.com`).
fn matches_boundary_metadata(lower: &str) -> bool {
    let bytes = lower.as_bytes();

    for ip in METADATA_V4_TEXTS {
        let mut start = 0;
        while let Some(rel) = lower[start..].find(ip) {
            let pos = start + rel;
            let end = pos + ip.len();
            let bad_before = pos > 0
                && (bytes[pos - 1].is_ascii_digit()
                    || (bytes[pos - 1] == b'.' && pos >= 2 && bytes[pos - 2].is_ascii_digit()));
            let bad_after = end < bytes.len()
                && (bytes[end].is_ascii_digit()
                    || (bytes[end] == b'.'
                        && end + 1 < bytes.len()
                        && bytes[end + 1].is_ascii_digit()));
            if !bad_before && !bad_after {
                return true;
            }
            start = pos + 1;
        }
    }

    for domain in METADATA_DOMAINS {
        let mut start = 0;
        while let Some(rel) = lower[start..].find(domain) {
            let pos = start + rel;
            let end = pos + domain.len();
            let is_domain_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
            let bad_before = pos > 0 && is_domain_char(bytes[pos - 1]);
            let bad_after = end < bytes.len()
                && (is_domain_char(bytes[end])
                    || (bytes[end] == b'.'
                        && end + 1 < bytes.len()
                        && bytes[end + 1].is_ascii_alphanumeric()));
            if !bad_before && !bad_after {
                return true;
            }
            start = pos + 1;
        }
    }

    let v6 = "fd00:ec2::254";
    let mut start = 0;
    while let Some(rel) = lower[start..].find(v6) {
        let pos = start + rel;
        let end = pos + v6.len();
        let is_v6_char = |b: u8| b.is_ascii_hexdigit() || b == b':';
        let bad_before = pos > 0 && is_v6_char(bytes[pos - 1]);
        let bad_after = end < bytes.len() && is_v6_char(bytes[end]);
        if !bad_before && !bad_after {
            return true;
        }
        start = pos + 1;
    }

    false
}

fn is_authority_stop(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(
            ch,
            '"' | '\''
                | '`'
                | '<'
                | '>'
                | '('
                | ')'
                | '{'
                | '}'
                | ','
                | ';'
                | '&'
                | '?'
                | '|'
                | '/'
                | '\\'
                | '#'
        )
}

/// Linear-time scan of URL authorities following every `:/`, `:\`, `//`,
/// `http:`, or `https:` marker (up to 512 bytes per authority).
fn embedded_authority_references_metadata(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    let bytes = lowered.as_bytes();
    let len = bytes.len();
    for marker in [":/", ":\\", "//", "http:", "https:"] {
        let mut pos = 0;
        while pos < len {
            let Some(rel) = lowered[pos..].find(marker) else {
                break;
            };
            let idx = pos + rel;
            let mut start = idx + marker.len();
            while start < len && matches!(bytes[start], b'/' | b'\\') {
                start += 1;
            }
            pos = if start > idx {
                start
            } else {
                idx + marker.len()
            };
            if start >= len {
                break;
            }
            let mut end = (start + 512).min(len);
            while end > start && !text.is_char_boundary(end) {
                end -= 1;
            }
            let window = &text[start..end];
            let auth = match window.find(is_authority_stop) {
                Some(stop) => &window[..stop],
                None => window,
            };
            if let Some(host) = extract_host_from_token(auth)
                && is_metadata_ip(host)
            {
                return true;
            }
        }
    }
    false
}

fn is_bare_decimal_integer(host: &str) -> bool {
    let stripped = host.strip_suffix('.').unwrap_or(host);
    !stripped.is_empty()
        && !stripped.starts_with('0')
        && stripped.bytes().all(|b| b.is_ascii_digit())
}

fn candidate_text_references_metadata(candidate: &str) -> bool {
    let folded = fold_lookalike_ascii_lower(candidate);
    if matches_boundary_metadata(&folded) {
        return true;
    }
    if embedded_authority_references_metadata(&folded) {
        return true;
    }
    for raw in folded.split(|ch: char| {
        ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\''
                    | '`'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | ','
                    | ';'
                    | '='
                    | '&'
                    | '?'
                    | '|'
                    | '\\'
            )
    }) {
        if raw.is_empty() {
            continue;
        }
        let (_, had_scheme) = strip_scheme_prefix(raw);
        if let Some(host) = extract_host_from_token(raw) {
            // Avoid false positives on standalone Unix timestamps or numeric IDs
            // (e.g. `created_at=1684301000` == `100.100.100.200`) in free text
            // ONLY when the entire token is the bare integer with no scheme,
            // path, userinfo, or port (`raw == host`).
            if !had_scheme && raw == host && is_bare_decimal_integer(host) {
                continue;
            }
            if is_metadata_ip(host) {
                return true;
            }
        }
    }
    false
}

fn is_uts46_ignorable(ch: char) -> bool {
    matches!(
        ch,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200d}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206a}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{e0100}'..='\u{e01ef}'
    )
}

fn is_uts46_dot(ch: char) -> bool {
    matches!(ch, '\u{3002}' | '\u{ff0e}' | '\u{ff61}')
}

fn candidate_or_normalized_references_metadata(text: &str) -> bool {
    if candidate_text_references_metadata(text) {
        return true;
    }
    if text
        .chars()
        .any(|ch| matches!(ch, '\t' | '\r' | '\n') || is_uts46_ignorable(ch) || is_uts46_dot(ch))
    {
        let normalized: String = text
            .chars()
            .filter(|&ch| !matches!(ch, '\t' | '\r' | '\n') && !is_uts46_ignorable(ch))
            .map(|ch| if is_uts46_dot(ch) { '.' } else { ch })
            .collect();
        if candidate_text_references_metadata(&normalized) {
            return true;
        }
    }
    false
}

/// Whether free text (URL, shell command, or tool argument) references a known
/// cloud metadata endpoint, including IPv4-mapped/NAT64/6to4/IPv6-compatible
/// spellings, AWS IPv6 (`fd00:ec2::254`), Azure WireServer (`168.63.129.16`),
/// GCP metadata hostnames, trailing dots, empty ports, single-slash/scheme-
/// relative/backslash/slashless-http URLs, WHATWG tab/CR/LF stripping,
/// UTS #46 ignorable/dot normalization (before and after percent-decoding),
/// wildcard metadata DNS (`169.254.169.254.nip.io`), legacy integer/hex/octal
/// IPv4 spellings (including leading zeros), percent-encoded inputs, and
/// fullwidth IDNA digits.
pub(crate) fn text_references_metadata_endpoint(text: &str) -> bool {
    check_variants_for_metadata(text)
}

fn check_variants_for_metadata(text: &str) -> bool {
    if candidate_or_normalized_references_metadata(text) {
        return true;
    }
    if let Some(decoded_once) = percent_decode_once(text) {
        if candidate_or_normalized_references_metadata(&decoded_once) {
            return true;
        }
        if let Some(decoded_twice) = percent_decode_once(&decoded_once)
            && candidate_or_normalized_references_metadata(&decoded_twice)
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
    fn text_references_metadata_matches_python_ssrf_parity_variants() {
        for sample in [
            "http://169.254.169.254./latest/meta-data/",
            "http://169.254.169.254:/latest/meta-data/",
            "//169.254.169.254/latest/meta-data/",
            "http:/169.254.169.254/latest/meta-data/",
            "http://example.com\\@169.254.169.254/latest/meta-data/",
            "http://169.254.169.254\\latest/meta-data/",
            "curl http://169.254.169.254|sh",
            "curl http://169.254.169.254&id",
            "http://%31%36%39.254.169.254/latest/meta-data/",
            "http://%2531%2536%2539.254.169.254/latest/meta-data/",
            "http://169.254.169.254.nip.io/latest/meta-data/",
            "http://a-169.254.169.254.sslip.io/latest/",
            "http://2852039166/latest/meta-data/",
            "//2852039166/latest/meta-data/",
            "http://0xa9fea9fe/latest/meta-data/",
            "http://0xa9.0xfe.0xa9.0xfe/latest/meta-data/",
            "http://0251.0376.0251.0376/latest/meta-data/",
            "http://169.254.43518/latest/meta-data/",
            "https://example.com/?next=http://[64:ff9b::a9fe:a9fe]/latest",
            "curl -s 2852039166/latest/meta-data/",
            "curl -s 1684301000/latest/meta-data/",
            "http://1684301000/latest/meta-data/",
            "http://169\u{3002}254\u{3002}169\u{3002}254/latest/meta-data/",
            "http://169.254.169\u{00ad}.254/latest/meta-data/",
            "http://169.254.169\u{00ad}.254.nip.io/latest/meta-data/",
            "http://169.254.169%C2%AD.254.nip.io/latest/meta-data/",
            "http://169.254.169\u{180f}.254/latest/meta-data/",
            "http://169.254.169\u{1bca0}.254/latest/meta-data/",
            "http://169.254.169\u{e0100}.254/latest/meta-data/",
            "http://a=b@2852039166/",
            "http:\\\\2852039166\\latest",
            "http:2852039166/",
            "http:0xa9fea9fe/",
            "http://0x00000000a9fea9fe/latest/",
            "http://000000000000251.0376.0251.0376/latest/",
            "http://169.254.\t169.254/latest/",
            "http://169.254.\n169.254/latest/",
            "http://169.254.169.254\0/latest/",
            "HTTP:2852039166/",
        ] {
            assert!(
                text_references_metadata_endpoint(sample),
                "expected metadata detection for parity variant {sample:?}"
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
            "// comment about //localhost and foo\\@bar.com",
            "created_at=1684301000",
            "order_id=2852039166",
            "version 1.169.254.169.254.1",
        ] {
            assert!(
                !text_references_metadata_endpoint(benign),
                "unexpected metadata detection for {benign:?}"
            );
        }
    }

    #[test]
    fn shared_json_ssrf_conformance_corpus_matches_net_policy() {
        let corpus_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/conformance/ssrf_vectors.json");
        let raw = std::fs::read_to_string(&corpus_path).expect("ssrf conformance corpus exists");
        let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid conformance JSON");

        for case in doc["detection_mode"]
            .as_array()
            .expect("detection_mode array")
        {
            let id = case["id"].as_str().unwrap();
            let input = case["input"].as_str().unwrap();
            let expected = case["expect_block"].as_bool().unwrap();
            assert_eq!(
                text_references_metadata_endpoint(input),
                expected,
                "SSRF detection_mode mismatch on vector {id} ({input:?})"
            );
        }

        for case in doc["authorization_mode"]
            .as_array()
            .expect("authorization_mode array")
        {
            let id = case["id"].as_str().unwrap();
            let host = case["host"].as_str().unwrap();
            let expected_canonical = case["expect_canonical"].as_str().map(str::to_string);
            let expected_meta = case["expect_metadata_ip"].as_bool().unwrap();
            let expected_local = case["expect_localhost"].as_bool().unwrap();
            assert_eq!(
                normalize_host(host),
                expected_canonical,
                "authorization_mode canonical mismatch on vector {id} ({host:?})"
            );
            assert_eq!(
                is_metadata_ip(host),
                expected_meta,
                "authorization_mode metadata mismatch on vector {id} ({host:?})"
            );
            assert_eq!(
                is_localhost(host),
                expected_local,
                "authorization_mode localhost mismatch on vector {id} ({host:?})"
            );
        }
    }
}
