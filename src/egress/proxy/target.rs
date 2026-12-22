use super::normalize_host;
use crate::http_transport::{header_values, http_authority, validate_http_destination};

pub(super) fn parse_http_target(
    method: &str,
    target: &str,
    headers: &[String],
) -> Option<(String, u16, String, String)> {
    if method == "CONNECT" {
        return None;
    }
    if target.starts_with('/') || (method == "OPTIONS" && target == "*") {
        let mut values = header_values(headers, "host");
        let authority = values.next()?;
        if values.next().is_some() {
            return None;
        }
        let (host, port) = parse_host_port(authority, 80)?;
        return Some((
            host.to_owned(),
            port,
            authority.to_owned(),
            target.to_owned(),
        ));
    }
    let (scheme, remainder) = target.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority_end = remainder.find(['/', '?']).unwrap_or(remainder.len());
    let (authority, path) = remainder.split_at(authority_end);
    let (raw_host, raw_port) = parse_host_port(authority, 80)?;
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    match url::Url::parse(target) {
        Ok(url) => {
            validate_http_destination(&url).ok()?;
            let host = url.host_str()?.to_owned();
            let port = url.port_or_known_default()?;
            Some((host, port, http_authority(&url).to_owned(), path))
        }
        // Preserve the policy's 403 and audit record for unrecognizable names.
        Err(_) if normalize_host(raw_host).is_none() => {
            Some((raw_host.to_owned(), raw_port, authority.to_owned(), path))
        }
        Err(_) => None,
    }
}

/// Parse a bracketed IPv6 authority or a host with an optional port.
pub(super) fn parse_host_port(authority: &str, default_port: u16) -> Option<(&str, u16)> {
    let (host, port) = if authority.starts_with('[') {
        let (host, rest) = authority.split_at(authority.find(']')? + 1);
        (
            host,
            if rest.is_empty() {
                default_port
            } else {
                rest.strip_prefix(':')?.parse().ok()?
            },
        )
    } else if let Some((host, port)) = authority.split_once(':') {
        (host, port.parse().ok()?)
    } else {
        (authority, default_port)
    };
    if port == 0
        || host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return None;
    }
    Some((host, port))
}
