//! Canonical host forms shared by every egress check.
//!
//! Domain matching, network classification, rate-limit keys and the proxy all
//! need the same answer to "which host is this?". Keeping the rules in one
//! place means a respelling that is understood by one layer cannot slip past
//! another.

#[cfg(test)]
use std::net::{IpAddr, Ipv4Addr};

/// Parse an IP literal into the address a connection would really reach.
/// Delegates to [`crate::net_policy::parse_ip_literal`].
#[cfg(test)]
pub(crate) fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    crate::net_policy::parse_ip_literal(host)
}

/// The IPv4 gateway embedded in a 6to4 address (`2002:WWXX:YYZZ::/48`).
/// Delegates to [`crate::net_policy::six_to_four_gateway`].
#[cfg(test)]
pub(crate) fn six_to_four_gateway(ip: IpAddr) -> Option<Ipv4Addr> {
    crate::net_policy::six_to_four_gateway(ip)
}

/// Canonical form of a host name or pattern body, used for every comparison.
/// Delegates to [`crate::net_policy::normalize_host`].
pub(crate) fn normalize_host(host: &str) -> Option<String> {
    crate::net_policy::normalize_host(host)
}

/// [`normalize_host`] with a lossy fallback, for keys that must never be
/// dropped (rate-limit buckets and merged rate maps).
pub(crate) fn normalize_key(host: &str) -> String {
    crate::net_policy::normalize_key(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_lowercases_trims_and_drops_one_root_dot() {
        assert_eq!(
            normalize_host("  API.GitHub.com. "),
            Some("api.github.com".into())
        );
        assert_eq!(normalize_host("a..b"), None);
        assert_eq!(normalize_host("example.com.."), None);
        assert_eq!(normalize_host("."), None);
        assert_eq!(normalize_host(""), None);
    }

    #[test]
    fn normalize_unicode_and_punycode_agree() {
        let unicode = normalize_host("bücher.example");
        assert_eq!(unicode, Some("xn--bcher-kva.example".into()));
        assert_eq!(normalize_host("XN--BCHER-KVA.example"), unicode);
        assert_eq!(normalize_host("BÜCHER.example."), unicode);
        // Ideographic full stop is a label separator under UTS #46.
        assert_eq!(normalize_host("bücher。example"), unicode);
    }

    #[test]
    fn normalize_rejects_invalid_idna() {
        assert_eq!(normalize_host("xn--.example"), None);
        assert_eq!(normalize_host("xn--a-.example"), None);
    }

    #[test]
    fn normalize_keeps_non_hostname_ascii_names() {
        assert_eq!(
            normalize_host("_dmarc.example.com"),
            Some("_dmarc.example.com".into())
        );
        assert_eq!(
            normalize_host("*.example.com"),
            Some("*.example.com".into())
        );
    }

    #[test]
    fn normalize_ip_literals_to_canonical_text() {
        assert_eq!(
            normalize_host("[::FFFF:127.0.0.1]"),
            Some("127.0.0.1".into())
        );
        assert_eq!(normalize_host("64:ff9b::7f00:1"), Some("127.0.0.1".into()));
        assert_eq!(
            normalize_host("[2001:DB8:0:0::1]"),
            Some("2001:db8::1".into())
        );
        // Fullwidth digits map to ASCII digits under UTS #46.
        assert_eq!(normalize_host("１２７.０.０.１"), Some("127.0.0.1".into()));
    }

    #[test]
    fn zone_is_dropped_but_only_from_ipv6() {
        assert_eq!(parse_ip_literal("fe80::1%eth0"), "fe80::1".parse().ok());
        assert_eq!(parse_ip_literal("[fe80::1%25eth0]"), "fe80::1".parse().ok());
        assert_eq!(parse_ip_literal("127.0.0.1%eth0"), None);
    }

    #[test]
    fn embedded_forms_fold_to_ipv4() {
        let loopback: Option<IpAddr> = "127.0.0.1".parse().ok();
        assert_eq!(parse_ip_literal("[::FFFF:127.0.0.1]"), loopback);
        assert_eq!(parse_ip_literal("64:ff9b::7f00:1"), loopback);
        assert_eq!(parse_ip_literal("::127.0.0.1"), loopback);
        assert_eq!(parse_ip_literal("::1"), "::1".parse().ok());
        assert_eq!(parse_ip_literal("::"), "::".parse().ok());
    }

    #[test]
    fn six_to_four_gateway_is_exposed_but_not_folded() {
        let ip = parse_ip_literal("2002:7f00:1::").unwrap();
        assert!(matches!(ip, IpAddr::V6(_)));
        assert_eq!(six_to_four_gateway(ip), Some(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(six_to_four_gateway("::1".parse().unwrap()), None);
    }

    #[test]
    fn legacy_ipv4_literals_normalize_and_classify_for_egress() {
        assert_eq!(normalize_host("2852039166"), Some("169.254.169.254".into()));
        assert_eq!(
            normalize_host("0x00000000a9fea9fe"),
            Some("169.254.169.254".into())
        );
        assert_eq!(
            normalize_host("0251.0376.0251.0376"),
            Some("169.254.169.254".into())
        );
        assert_eq!(normalize_host("0177.0.0.1"), Some("127.0.0.1".into()));
        assert!(crate::net_policy::is_metadata_ip("2852039166"));
        assert!(crate::net_policy::is_localhost("0177.0.0.1"));
    }
}
