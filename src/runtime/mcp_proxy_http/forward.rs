use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncBufRead, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use url::Url;

use super::response_redaction::{InspectedBody, inspect_body, withheld_response};
use super::sse::stream_sse_body;
use super::types::{
    AUDIT_WRITE_WAIT_TIMEOUT, AtomicMetrics, AuditFileHandle, AuditSubmitOutcome, HttpAuditEvent,
    MAX_HTTP_HEAD_BYTES, SessionRegistry, TargetAddrCache, is_valid_session_id,
};
use crate::error::ShieldError;
use crate::http_transport::{
    CONNECT_TIMEOUT, HEADER_TIMEOUT, HeadReadError, WRITE_TIMEOUT, connection_header_tokens,
    content_length, header_field, header_values, http_authority, is_hop_by_hop_header,
    read_final_response, relay_response_body, resolve_upstream_host, with_timeout,
};

pub(crate) const MAX_GET_SSE_CONNECTIONS: u64 = 32;
pub(crate) const MAX_POST_SSE_CONNECTIONS: u64 = 16;

pub(crate) struct ForwardAudit<'a> {
    pub(crate) audit_log: &'a Option<PathBuf>,
    pub(crate) audit_file: Option<&'a Arc<AuditFileHandle>>,
    pub(crate) peer_addr: &'a SocketAddr,
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) session_id: Option<&'a str>,
    pub(crate) tool_name: Option<&'a str>,
}

pub(crate) struct ForwardRequest<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) headers: &'a [String],
    pub(crate) body: Vec<u8>,
    pub(crate) session_id: Option<&'a str>,
    pub(crate) redact_response_id: Option<serde_json::Value>,
    pub(crate) audit: Option<ForwardAudit<'a>>,
    pub(crate) target_cache: Option<&'a TargetAddrCache>,
}

pub(crate) async fn forward_http_request(
    target_url: &Url,
    request: ForwardRequest<'_>,
    metrics: &AtomicMetrics,
    sessions: &SessionRegistry,
    client_reader: &mut (impl AsyncBufRead + Unpin),
    client_write: &mut tokio::net::tcp::WriteHalf<'_>,
) -> Result<(), ShieldError> {
    let legacy_get = request.method == "GET" && is_legacy_sse_path(request.path);
    let requested_get_stream = request.method == "GET"
        && (legacy_get
            || (header_values(request.headers, "accept")
                .flat_map(|value| value.split(','))
                .any(is_sse_media_type)
                && can_receive_sse(request.headers)));

    // Reject excess reconnects before they can wait on the upstream. A POST
    // also needs its reservation before the server can execute the request.
    let quota = match request.method {
        "GET" if requested_get_stream => Some((&metrics.get_sse_slots, MAX_GET_SSE_CONNECTIONS)),
        "POST" if can_receive_sse(request.headers) => {
            Some((&metrics.post_sse_slots, MAX_POST_SSE_CONNECTIONS))
        }
        _ => None,
    };
    let mut reservation = if let Some((occupied, limit)) = quota {
        let Some(slot) = SseReservation::try_new(occupied, limit) else {
            return sse_over_capacity(client_write).await;
        };
        Some(slot)
    } else {
        None
    };

    let mut upstream = match open_upstream(target_url, &request).await {
        Ok(connection) => BufReader::new(connection),
        Err(error) => {
            return upstream_error(client_write, error.kind() == io::ErrorKind::TimedOut).await;
        }
    };
    drop(request.body);
    let (response, status) =
        match read_final_response(&mut upstream, MAX_HTTP_HEAD_BYTES, HEADER_TIMEOUT).await {
            Ok(response) => response,
            Err(error) => {
                return upstream_error(client_write, matches!(error, HeadReadError::Timeout)).await;
            }
        };

    let sends_body = request.method != "HEAD" && !matches!(status, 204 | 304);
    let successful_body = sends_body && (200..=299).contains(&status);
    let mut declared_sse = false;
    let mut declared_other = false;
    for value in header_values(&response.headers, "content-type") {
        if is_sse_media_type(value) {
            declared_sse = true;
        } else {
            declared_other = true;
        }
    }
    if legacy_get && successful_body && declared_other {
        return send_http_response(
            client_write,
            502,
            "Bad Gateway",
            "text/plain",
            b"Upstream legacy SSE endpoint returned an incompatible Content-Type\n",
        )
        .await;
    }
    let legacy_sse = requested_get_stream && successful_body && !declared_sse && !declared_other;
    let is_sse = sends_body && (legacy_sse || declared_sse);
    if !is_sse {
        drop(reservation.take());
    }

    if let Some(id) = &request.redact_response_id
        && declared_sse
        && header_values(&response.headers, "content-type").count() != 1
    {
        return send_withheld_response(
            client_write,
            metrics,
            request.audit.as_ref(),
            id,
            "unsupported_http_response",
        )
        .await;
    }

    let Ok(body_len) = content_length(&response.headers) else {
        return upstream_error(client_write, false).await;
    };
    let mut transfer_codings = header_values(&response.headers, "transfer-encoding")
        .flat_map(|value| value.split(',').map(str::trim));
    let transfer_coding = transfer_codings.next();
    let is_chunked = transfer_coding.is_some_and(|coding| coding.eq_ignore_ascii_case("chunked"));
    if (transfer_coding.is_some() && body_len.is_some())
        || (is_sse
            && ((transfer_coding.is_some() && !is_chunked) || transfer_codings.next().is_some()))
        || (is_sse
            && header_values(&response.headers, "content-encoding")
                .any(|value| !value.eq_ignore_ascii_case("identity")))
    {
        return upstream_error(client_write, false).await;
    }

    if is_sse {
        match request.method {
            "GET" | "POST" if reservation.is_some() => {}
            "GET" => {
                let Some(slot) =
                    SseReservation::try_new(&metrics.get_sse_slots, MAX_GET_SSE_CONNECTIONS)
                else {
                    return sse_over_capacity(client_write).await;
                };
                reservation = Some(slot);
            }
            _ => {
                return send_http_response(
                    client_write,
                    502,
                    "Bad Gateway",
                    "text/plain",
                    b"Upstream returned an SSE response outside the requested transport\n",
                )
                .await;
            }
        }
    }
    let _reservation = reservation;
    let _sse_connection = is_sse.then(|| SseConnection::new(&metrics.active_sse_connections));
    let inspected = if let Some(id) = request.redact_response_id.as_ref().filter(|_| !is_sse) {
        match inspect_body(&mut upstream, status, &response.headers, body_len, id).await {
            Ok(body) => {
                let counter = match &body {
                    InspectedBody::Original(_) => &metrics.http_results_unchanged,
                    InspectedBody::Redacted(_) => {
                        if let Some(audit) = &request.audit {
                            log_audit(
                                audit.audit_log,
                                audit.audit_file,
                                metrics,
                                AuditRecord {
                                    client_addr: audit.peer_addr,
                                    method: request.method,
                                    path: request.path,
                                    decision: "http_result_masked",
                                    rule_id: None,
                                    tool_name: audit.tool_name,
                                    session_id: request.session_id,
                                },
                            )
                            .await;
                        }
                        &metrics.http_results_masked
                    }
                };
                counter.fetch_add(1, Ordering::Relaxed);
                Some(body)
            }
            Err(reason) => {
                return send_withheld_response(
                    client_write,
                    metrics,
                    request.audit.as_ref(),
                    id,
                    reason,
                )
                .await;
            }
        }
    } else {
        None
    };
    let new_length = inspected.as_ref().and_then(InspectedBody::changed_length);
    let response_conn_tokens = connection_header_tokens(&response.headers);
    let mut response_header = response.start_line;
    response_header.push_str("\r\n");
    for line in &response.headers {
        let Some((name, _)) = header_field(line) else {
            continue;
        };
        if is_hop_by_hop_header(name, &response_conn_tokens)
            || (is_sse && name.eq_ignore_ascii_case("content-length"))
            || (new_length.is_some()
                && ["content-length", "etag", "last-modified", "cache-control"]
                    .iter()
                    .any(|header| name.eq_ignore_ascii_case(header)))
        {
            continue;
        }
        response_header.push_str(line);
        response_header.push_str("\r\n");
    }
    if legacy_sse {
        response_header.push_str("Content-Type: text/event-stream\r\n");
    }
    if let Some(length) = new_length {
        use std::fmt::Write;
        let _ = write!(
            response_header,
            "Content-Length: {length}\r\nCache-Control: no-store\r\n"
        );
    }
    response_header.push_str("Connection: close\r\n\r\n");

    for sid in
        header_values(&response.headers, "mcp-session-id").filter(|sid| is_valid_session_id(sid))
    {
        let count = sessions.register(sid);
        metrics
            .active_sessions
            .store(count as u64, Ordering::Relaxed);
    }
    if request.method == "DELETE"
        && let Some(sid) = request.session_id
        && matches!(status, 200..=299 | 404 | 405)
    {
        let (_removed, count) = sessions.remove(sid);
        metrics
            .active_sessions
            .store(count as u64, Ordering::Relaxed);
    }

    with_timeout(
        WRITE_TIMEOUT,
        client_write.write_all(response_header.as_bytes()),
    )
    .await
    .map_err(ShieldError::Io)?;
    if is_sse {
        return stream_sse_body(
            &mut upstream,
            client_reader,
            client_write,
            is_chunked,
            body_len,
            metrics,
        )
        .await;
    }

    if let Some(body) = inspected {
        with_timeout(WRITE_TIMEOUT, client_write.write_all(body.as_bytes()))
            .await
            .map_err(ShieldError::Io)?;
    } else if sends_body {
        relay_response_body(&mut upstream, client_write, body_len).await?;
    }
    let _ = client_write.shutdown().await;
    Ok(())
}

async fn send_withheld_response(
    client_write: &mut tokio::net::tcp::WriteHalf<'_>,
    metrics: &AtomicMetrics,
    audit: Option<&ForwardAudit<'_>>,
    id: &serde_json::Value,
    reason: &str,
) -> Result<(), ShieldError> {
    metrics
        .http_results_withheld
        .fetch_add(1, Ordering::Relaxed);
    if let Some(audit) = audit {
        log_audit(
            audit.audit_log,
            audit.audit_file,
            metrics,
            AuditRecord {
                client_addr: audit.peer_addr,
                method: audit.method,
                path: audit.path,
                decision: "http_result_withheld",
                rule_id: Some(reason),
                tool_name: audit.tool_name,
                session_id: audit.session_id,
            },
        )
        .await;
    }
    let body = withheld_response(id, reason).to_string();
    send_http_response(client_write, 200, "OK", "application/json", body.as_bytes()).await
}

fn is_sse_media_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("text/event-stream"))
}

fn is_legacy_sse_path(path: &str) -> bool {
    path.strip_prefix("/sse")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?']))
}

fn can_receive_sse(headers: &[String]) -> bool {
    let mut accept = header_values(headers, "accept").peekable();
    if accept.peek().is_none() {
        return true;
    }
    accept
        .flat_map(|value| value.split(','))
        .filter_map(|range| {
            let mut parts = range.split(';');
            let specificity = match parts.next()?.trim().to_ascii_lowercase().as_str() {
                "text/event-stream" => 2,
                "text/*" => 1,
                "*/*" => 0,
                _ => return None,
            };
            let enabled = parts
                .filter_map(|part| part.split_once('='))
                .filter(|(name, _)| name.trim().eq_ignore_ascii_case("q"))
                .all(|(_, value)| {
                    value
                        .trim()
                        .parse::<f32>()
                        .map_or(true, |quality| quality > 0.0)
                });
            Some((specificity, enabled))
        })
        .max()
        .is_some_and(|(_, enabled)| enabled)
}

struct SseReservation<'a>(&'a AtomicU64);

impl<'a> SseReservation<'a> {
    fn try_new(occupied: &'a AtomicU64, limit: u64) -> Option<Self> {
        occupied
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < limit).then(|| count + 1)
            })
            .ok()?;
        Some(Self(occupied))
    }
}

impl Drop for SseReservation<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct SseConnection<'a>(&'a AtomicU64);

impl<'a> SseConnection<'a> {
    fn new(active: &'a AtomicU64) -> Self {
        active.fetch_add(1, Ordering::Relaxed);
        Self(active)
    }
}

impl Drop for SseConnection<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn sse_over_capacity(
    client_write: &mut tokio::net::tcp::WriteHalf<'_>,
) -> Result<(), ShieldError> {
    send_http_response(
        client_write,
        503,
        "Service Unavailable",
        "text/plain",
        b"Proxy SSE connection limit reached\n",
    )
    .await
}

async fn resolve_before(
    deadline: tokio::time::Instant,
    host: &str,
    port: u16,
) -> io::Result<Vec<SocketAddr>> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    with_timeout(remaining, resolve_upstream_host(host, port)).await
}

#[tokio::test]
async fn expired_connect_budget_prevents_even_immediate_resolution() {
    let result = resolve_before(tokio::time::Instant::now(), "127.0.0.1", 80).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

async fn open_upstream(target_url: &Url, request: &ForwardRequest<'_>) -> io::Result<TcpStream> {
    let host = target_url
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing upstream host"))?;
    let port = target_url
        .port_or_known_default()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing upstream port"))?;
    let host = host.trim_matches(['[', ']']);
    let connect_deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    let is_ip_literal = host.parse::<IpAddr>().is_ok();
    let (addrs, used_cache) = if is_ip_literal {
        (resolve_before(connect_deadline, host, port).await?, false)
    } else if let Some(cached) = request.target_cache.and_then(TargetAddrCache::get) {
        (cached, true)
    } else {
        let resolved = resolve_before(connect_deadline, host, port).await?;
        if let Some(cache) = request.target_cache {
            cache.set(resolved.clone());
        }
        (resolved, false)
    };
    let mut upstream = match with_timeout(
        connect_deadline.saturating_duration_since(tokio::time::Instant::now()),
        TcpStream::connect(&addrs[..]),
    )
    .await
    {
        Ok(stream) => stream,
        Err(err) => {
            if used_cache && let Some(cache) = request.target_cache {
                cache.invalidate();
                let refreshed = resolve_before(connect_deadline, host, port).await?;
                cache.set(refreshed.clone());
                with_timeout(
                    connect_deadline.saturating_duration_since(tokio::time::Instant::now()),
                    TcpStream::connect(&refreshed[..]),
                )
                .await?
            } else {
                return Err(err);
            }
        }
    };

    let mut req_header = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\n",
        request.method,
        request.path,
        http_authority(target_url)
    );
    let mut saw_accept = false;
    let request_conn_tokens = connection_header_tokens(request.headers);
    for line in request.headers {
        let Some((name, _)) = header_field(line) else {
            continue;
        };
        if is_hop_by_hop_header(name, &request_conn_tokens)
            || matches!(
                name.to_ascii_lowercase().as_str(),
                "host" | "content-length" | "transfer-encoding" | "expect" | "accept-encoding"
            )
        {
            continue;
        }
        saw_accept |= name.eq_ignore_ascii_case("accept");
        req_header.push_str(line);
        req_header.push_str("\r\n");
    }
    if !saw_accept && request.method == "GET" && is_legacy_sse_path(request.path) {
        req_header.push_str("Accept: text/event-stream\r\n");
    }
    if request.method == "POST" {
        req_header.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
    }
    req_header.push_str("\r\n");

    with_timeout(WRITE_TIMEOUT, async {
        upstream.write_all(req_header.as_bytes()).await?;
        upstream.write_all(&request.body).await
    })
    .await?;
    Ok(upstream)
}

async fn upstream_error(
    client_write: &mut tokio::net::tcp::WriteHalf<'_>,
    timed_out: bool,
) -> Result<(), ShieldError> {
    let (status, reason, body): (_, _, &[u8]) = if timed_out {
        (
            504,
            "Gateway Timeout",
            b"Upstream HTTP operation timed out\n",
        )
    } else {
        (
            502,
            "Bad Gateway",
            b"Unable to read a valid upstream HTTP response\n",
        )
    };
    send_http_response(client_write, status, reason, "text/plain", body).await
}

pub(crate) async fn send_http_response(
    client_write: &mut tokio::net::tcp::WriteHalf<'_>,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), ShieldError> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_code,
        reason,
        content_type,
        body.len()
    );
    with_timeout(WRITE_TIMEOUT, async {
        client_write.write_all(header.as_bytes()).await?;
        client_write.write_all(body).await?;
        client_write.shutdown().await
    })
    .await
    .map_err(ShieldError::Io)
}

/// One audit-log record's identifying fields, borrowed from the request.
pub(crate) struct AuditRecord<'a> {
    pub(crate) client_addr: &'a SocketAddr,
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) decision: &'a str,
    pub(crate) rule_id: Option<&'a str>,
    pub(crate) tool_name: Option<&'a str>,
    pub(crate) session_id: Option<&'a str>,
}

const MAX_AUDIT_FIELD_BYTES: usize = 512;
const MAX_AUDIT_PATH_BYTES: usize = 1024;
const AUDIT_REDACT_LOOKAHEAD_BYTES: usize = 256;

fn truncate_utf8(input: &str, max_bytes: usize) -> (&str, bool) {
    if input.len() <= max_bytes {
        return (input, false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (&input[..end], true)
}

fn cap_audit_string(input: String, max_bytes: usize) -> String {
    let (prefix, truncated) = truncate_utf8(&input, max_bytes);
    if !truncated {
        return input;
    }
    let suffix = "...";
    let (head, _) = truncate_utf8(prefix, max_bytes.saturating_sub(suffix.len()));
    format!("{head}{suffix}")
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_lossy(input: &str) -> std::borrow::Cow<'_, str> {
    if !input.contains('%') {
        return std::borrow::Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    std::borrow::Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn percent_decode_two_passes(input: &str) -> std::borrow::Cow<'_, str> {
    let pass1 = percent_decode_lossy(input);
    if pass1.as_ref() == input {
        return pass1;
    }
    let pass2 = percent_decode_lossy(pass1.as_ref());
    if pass2.as_ref() == pass1.as_ref() {
        pass1
    } else {
        std::borrow::Cow::Owned(pass2.into_owned())
    }
}

/// Inspect a single URL path segment (both raw and up to two percent-decoding
/// passes, including every decoded `/` subsegment so AWS 40-char value
/// boundaries are never masked by encoded path separators even when another
/// secret already matched in the same segment) and redact any detected secret.
fn sanitize_audit_segment(seg: &str) -> String {
    if seg.is_empty() {
        return String::new();
    }
    let raw_report = crate::runtime::redact_text(seg);
    let decoded = percent_decode_two_passes(seg);
    if decoded.as_ref() != seg {
        let dec_report = crate::runtime::redact_text(decoded.as_ref());
        let mut redacted_any = !dec_report.redactions.is_empty();
        let candidate = dec_report.redacted_text;
        if candidate.contains('/') {
            let mut sub_redacted = false;
            let joined = candidate
                .split('/')
                .map(|sub| {
                    if sub.is_empty() {
                        String::new()
                    } else {
                        let report = crate::runtime::redact_text(sub);
                        if !report.redactions.is_empty() {
                            sub_redacted = true;
                        }
                        report.redacted_text
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            redacted_any |= sub_redacted;
            if redacted_any {
                return joined;
            }
        } else if redacted_any {
            return candidate;
        }
    }
    raw_report.redacted_text
}

/// Redact any secret pattern embedded in a free-form audit field and bound its
/// serialized length so oversized JSON-RPC payloads cannot inflate audit memory.
fn sanitize_audit_text(raw: &str) -> String {
    let (bounded, _) = truncate_utf8(raw, MAX_AUDIT_FIELD_BYTES + AUDIT_REDACT_LOOKAHEAD_BYTES);
    let sanitized = sanitize_audit_segment(bounded);
    cap_audit_string(sanitized, MAX_AUDIT_FIELD_BYTES)
}

/// Sanitize an HTTP request-target path for audit logging: inspect and redact
/// each path segment individually (raw and percent-decoded), scrub all query
/// parameter values, and bound the final length.
pub(super) fn sanitize_audit_path(raw: &str) -> String {
    let (bounded, _) = truncate_utf8(raw, MAX_AUDIT_PATH_BYTES + AUDIT_REDACT_LOOKAHEAD_BYTES);
    let (path_part, query_opt) = match bounded.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (bounded, None),
    };
    let clean_path = path_part
        .split('/')
        .map(sanitize_audit_segment)
        .collect::<Vec<_>>()
        .join("/");
    let combined = match query_opt {
        None => clean_path,
        Some("") => format!("{clean_path}?"),
        Some(query_part) => {
            let sanitized_query = query_part
                .split('&')
                .map(|segment| match segment.split_once('=') {
                    Some((key, _)) => format!("{}=[REDACTED]", sanitize_audit_segment(key)),
                    None => "[REDACTED]".to_string(),
                })
                .collect::<Vec<_>>()
                .join("&");
            format!("{clean_path}?{sanitized_query}")
        }
    };
    cap_audit_string(combined, MAX_AUDIT_PATH_BYTES)
}

/// Append one JSONL event to the audit log, if one is configured.
///
/// Submits records to [`AuditFileHandle`]'s dedicated bounded-queue writer
/// thread (capped in both entry count and aggregate bytes) so Tokio worker
/// threads and request forwarding never block indefinitely on disk I/O.
/// Auditing never stops the proxy: failures or timeouts are counted in
/// `metrics` and reported on stderr once per outage.
pub(crate) async fn log_audit(
    audit_path: &Option<PathBuf>,
    audit_file: Option<&Arc<AuditFileHandle>>,
    metrics: &AtomicMetrics,
    record: AuditRecord<'_>,
) {
    let Some(path_buf) = audit_path else {
        return;
    };
    let event = HttpAuditEvent {
        timestamp: jiff::Timestamp::now().to_string(),
        client_addr: record.client_addr.to_string(),
        method: sanitize_audit_text(record.method),
        path: sanitize_audit_path(record.path),
        decision: record.decision.to_string(),
        rule_id: record.rule_id.map(String::from),
        tool_name: record.tool_name.map(sanitize_audit_text),
        session_id: record.session_id.map(sanitize_audit_text),
    };
    let outcome = match serde_json::to_string(&event) {
        Ok(json_line) => match audit_file {
            Some(handle) => handle.enqueue_and_wait(json_line).await,
            None => {
                let path = path_buf.clone();
                let res = match tokio::time::timeout(
                    AUDIT_WRITE_WAIT_TIMEOUT,
                    tokio::task::spawn_blocking(move || append_audit_line(&path, &json_line)),
                )
                .await
                {
                    Ok(Ok(res)) => res,
                    Ok(Err(err)) => Err(io::Error::other(err)),
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "audit write timed out; forwarding continues",
                    )),
                };
                AuditSubmitOutcome::Completed(res)
            }
        },
        Err(err) => AuditSubmitOutcome::Completed(Err(io::Error::from(err))),
    };
    if let AuditSubmitOutcome::Completed(result) = outcome
        && let Some(message) = note_audit_outcome(metrics, path_buf, result)
    {
        eprintln!("{message}");
    }
}

/// Append `line` and a newline with a single `write`, so concurrent
/// connections cannot interleave partial records.
fn append_audit_line(path: &std::path::Path, line: &str) -> io::Result<()> {
    use std::io::Write;

    let mut record = String::with_capacity(line.len() + 1);
    record.push_str(line);
    record.push('\n');
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(record.as_bytes())
}

/// Track the audit log's health. Returns the stderr message to print when the
/// state changes (first failure of an outage, or recovery), else `None`.
pub(crate) fn note_audit_outcome(
    metrics: &AtomicMetrics,
    path: &std::path::Path,
    result: io::Result<()>,
) -> Option<String> {
    match result {
        Ok(()) => metrics
            .audit_degraded
            .swap(false, Ordering::Relaxed)
            .then(|| {
                format!(
                    "agentshield: audit log {} is writable again",
                    path.display()
                )
            }),
        Err(err) => {
            metrics.audit_write_failures.fetch_add(1, Ordering::Relaxed);
            (!metrics.audit_degraded.swap(true, Ordering::Relaxed)).then(|| {
                format!(
                    "agentshield: warning: cannot write audit log {}: {err}; \
                     requests are still served and further failures are not repeated until it recovers",
                    path.display()
                )
            })
        }
    }
}

#[tokio::test]
async fn http_audit_follows_rotated_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let rotated = dir.path().join("old");
    let handle = Arc::new(AuditFileHandle::new(path.clone(), None));
    let metrics = AtomicMetrics::new();
    let peer = "127.0.0.1:1".parse().unwrap();
    for event in ["first", "second", "third"] {
        log_audit(
            &Some(path.clone()),
            Some(&handle),
            &metrics,
            AuditRecord {
                client_addr: &peer,
                method: "POST",
                path: "/mcp",
                decision: event,
                rule_id: None,
                tool_name: None,
                session_id: None,
            },
        )
        .await;
        let record = std::fs::read_to_string(&path).unwrap();
        assert!(record.contains(event));
        assert_eq!(record.lines().count(), 1);
        if event == "first" {
            std::fs::rename(&path, &rotated).unwrap();
            std::fs::write(&path, "").unwrap();
        }
        if event == "second" {
            std::fs::remove_file(&path).unwrap();
        }
    }
    assert_eq!(std::fs::read_to_string(rotated).unwrap().lines().count(), 1);
}
