use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::forward::{ForwardRequest, forward_http_request, log_audit, send_http_response};
use super::response_redaction::plan_request;
use super::types::{
    AtomicMetrics, HttpSseProxyConfig, MAX_HTTP_HEAD_BYTES, SessionRegistry, is_origin_allowed,
    is_valid_session_id,
};
use crate::error::ShieldError;
use crate::http_transport::{
    BODY_TIMEOUT, HEADER_TIMEOUT, HeadReadError, MAX_HTTP_BODY_BYTES, WRITE_TIMEOUT,
    content_length, header_field, header_values, parse_request_line, read_http_head,
    serve_connections, validate_http_destination, wants_continue, with_timeout,
};
use crate::runtime::mcp_proxy::{ProxyDecision, decide};

/// JSON-RPC 2.0 "Parse error" code.
const PARSE_ERROR_CODE: i64 = -32700;

/// Fallback byte cap drained when rejecting requests with unknown or oversized framing.
const REJECT_DRAIN_FALLBACK_BYTES: usize = 64 * 1024;

/// Bounded wait when draining unread client body bytes after half-closing the write side.
const REJECT_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

/// Run the MCP HTTP / SSE & Streamable HTTP proxy server.
pub async fn run_http_sse_proxy(config: HttpSseProxyConfig) -> Result<(), ShieldError> {
    run_http_sse_proxy_with_response_redaction(config, Vec::new()).await
}

/// Run the proxy with non-SSE HTTP response redaction for the named tools.
pub async fn run_http_sse_proxy_with_response_redaction(
    config: HttpSseProxyConfig,
    redact_tools: Vec<String>,
) -> Result<(), ShieldError> {
    validate_http_destination(&config.target_url).map_err(|err| ShieldError::Config(err.into()))?;
    let listener = TcpListener::bind(config.listen_addr)
        .await
        .map_err(ShieldError::Io)?;

    let metrics = Arc::new(AtomicMetrics::new());
    let sessions = Arc::new(SessionRegistry::new());
    let config = Arc::new(config);
    let redact_tools: Arc<[String]> = redact_tools.into();

    tracing::info!(
        "MCP HTTP/SSE & Streamable HTTP proxy listening on {} -> target {}",
        config.listen_addr,
        config.target_url
    );

    serve_connections(listener, move |stream, peer_addr| {
        let cfg = Arc::clone(&config);
        let met = Arc::clone(&metrics);
        let ses = Arc::clone(&sessions);
        let redact_tools = Arc::clone(&redact_tools);
        async move {
            if let Err(err) =
                handle_connection(stream, peer_addr, cfg, met, ses, &redact_tools).await
            {
                tracing::debug!("Connection error with {}: {}", peer_addr, err);
            }
        }
    })
    .await;
    Ok(())
}

pub(crate) async fn handle_connection(
    mut client_stream: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<HttpSseProxyConfig>,
    metrics: Arc<AtomicMetrics>,
    sessions: Arc<SessionRegistry>,
    redact_tools: &[String],
) -> Result<(), ShieldError> {
    let (client_read, mut client_write) = client_stream.split();
    let mut reader = BufReader::new(client_read);

    let head = match read_http_head(&mut reader, MAX_HTTP_HEAD_BYTES, HEADER_TIMEOUT).await {
        Ok(head) => head,
        Err(HeadReadError::Eof) => return Ok(()),
        Err(err) => {
            metrics.total_requests.fetch_add(1, Ordering::Relaxed);
            metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
            let (status, reason, response): (_, _, &[u8]) = match err {
                HeadReadError::Timeout => {
                    (408, "Request Timeout", b"HTTP request header timed out\n")
                }
                HeadReadError::TooLarge => (
                    431,
                    "Request Header Fields Too Large",
                    b"HTTP request header exceeds its byte or line limit\n",
                ),
                _ => (400, "Bad Request", b"Malformed HTTP header\n"),
            };
            let result =
                send_http_response(&mut client_write, status, reason, "text/plain", response).await;
            drain_request_body(&mut reader, REJECT_DRAIN_FALLBACK_BYTES).await;
            return result;
        }
    };
    metrics.total_requests.fetch_add(1, Ordering::Relaxed);

    let Some((method, path, _version)) =
        parse_request_line(&head.start_line).filter(|(method, path, _)| {
            path.starts_with('/') || (*method == "OPTIONS" && *path == "*")
        })
    else {
        metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
        let result = send_http_response(
            &mut client_write,
            400,
            "Bad Request",
            "text/plain",
            b"Malformed request line\n",
        )
        .await;
        drain_request_body(&mut reader, REJECT_DRAIN_FALLBACK_BYTES).await;
        return result;
    };
    let headers = &head.headers;
    let session_id = header_values(headers, "mcp-session-id").last();

    if headers.iter().any(|line| header_field(line).is_none()) {
        metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
        log_audit(
            &config.audit_log,
            &peer_addr,
            method,
            path,
            "rejected_malformed_header",
            None,
            None,
            session_id,
        );
        let res = send_http_response(
            &mut client_write,
            400,
            "Bad Request",
            "text/plain",
            b"Malformed HTTP header\n",
        )
        .await;
        drain_request_body(&mut reader, REJECT_DRAIN_FALLBACK_BYTES).await;
        return res;
    }

    if header_values(headers, "transfer-encoding").next().is_some() {
        metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
        log_audit(
            &config.audit_log,
            &peer_addr,
            method,
            path,
            "rejected_transfer_encoding",
            None,
            None,
            session_id,
        );
        let res = send_http_response(
            &mut client_write,
            400,
            "Bad Request",
            "text/plain",
            b"Transfer-Encoding is not supported; provide an explicit Content-Length\n",
        )
        .await;
        drain_request_body(&mut reader, REJECT_DRAIN_FALLBACK_BYTES).await;
        return res;
    }

    let Ok(parsed_content_length) = content_length(headers) else {
        metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
        log_audit(
            &config.audit_log,
            &peer_addr,
            method,
            path,
            "rejected_invalid_content_length",
            None,
            None,
            session_id,
        );
        let res = send_http_response(
            &mut client_write,
            400,
            "Bad Request",
            "text/plain",
            b"Invalid or conflicting Content-Length header\n",
        )
        .await;
        drain_request_body(&mut reader, REJECT_DRAIN_FALLBACK_BYTES).await;
        return res;
    };

    let raw_content_length = parsed_content_length.unwrap_or(0);
    if raw_content_length > MAX_HTTP_BODY_BYTES as u64 {
        let res = send_http_response(
            &mut client_write,
            413,
            "Payload Too Large",
            "text/plain",
            b"HTTP request body exceeds maximum allowed size (10MB)\n",
        )
        .await;
        drain_request_body(&mut reader, REJECT_DRAIN_FALLBACK_BYTES).await;
        return res;
    }
    let content_length = raw_content_length as usize;

    // Enforce MCP Streamable HTTP DNS-rebinding Origin validation when present.
    if header_values(headers, "origin")
        .any(|origin| !is_origin_allowed(origin, &config.allowed_origins))
    {
        metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
        log_audit(
            &config.audit_log,
            &peer_addr,
            method,
            path,
            "rejected_origin",
            None,
            None,
            session_id,
        );
        let res = send_http_response(
            &mut client_write,
            403,
            "Forbidden",
            "text/plain",
            b"Origin not allowed by MCP proxy policy\n",
        )
        .await;
        drain_request_body(&mut reader, content_length).await;
        return res;
    }

    // Validate Mcp-Session-Id format (non-empty visible ASCII per MCP Streamable HTTP spec).
    if let Some(sid) = session_id {
        if !is_valid_session_id(sid) {
            metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
            log_audit(
                &config.audit_log,
                &peer_addr,
                method,
                path,
                "rejected_invalid_session_id",
                None,
                None,
                Some(sid),
            );
            let res = send_http_response(
                &mut client_write,
                400,
                "Bad Request",
                "text/plain",
                b"Invalid Mcp-Session-Id header\n",
            )
            .await;
            drain_request_body(&mut reader, content_length).await;
            return res;
        }
    }

    // MCP Streamable HTTP uses GET (SSE), POST (JSON-RPC) and DELETE (session
    // termination), plus HEAD/OPTIONS. Any other method (for instance PUT or
    // PATCH) cannot pass through the JSON-RPC inspector, so reject it before
    // routing and drain any bounded request body so TCP closes with FIN, not RST.
    if method != "POST" {
        if !matches!(method, "GET" | "HEAD" | "DELETE" | "OPTIONS") {
            metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
            log_audit(
                &config.audit_log,
                &peer_addr,
                method,
                path,
                "rejected_method",
                None,
                None,
                session_id,
            );
            let res = send_http_response(
                &mut client_write,
                405,
                "Method Not Allowed",
                "text/plain",
                b"Method Not Allowed: MCP proxy only permits GET, POST, HEAD, DELETE, OPTIONS\n",
            )
            .await;
            drain_request_body(&mut reader, content_length).await;
            return res;
        }

        if content_length > 0 {
            metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
            log_audit(
                &config.audit_log,
                &peer_addr,
                method,
                path,
                "rejected_unexpected_body",
                None,
                None,
                session_id,
            );
            let res = send_http_response(
                &mut client_write,
                400,
                "Bad Request",
                "text/plain",
                b"Request body is only allowed on POST requests\n",
            )
            .await;
            drain_request_body(&mut reader, content_length).await;
            return res;
        }
    }

    // Handle health endpoint
    if method == "GET" && path == "/health" {
        let resp = json!({
            "status": "ok",
            "proxy": "agentshield-sse",
            "target": config.target_url.to_string(),
            "transports": ["http-sse", "streamable-http"]
        });
        let bytes = serde_json::to_vec_pretty(&resp).unwrap_or_default();
        return send_http_response(&mut client_write, 200, "OK", "application/json", &bytes).await;
    }

    // Handle metrics endpoint
    if method == "GET" && path == "/metrics" {
        let snapshot = metrics.endpoint_snapshot();
        let bytes = serde_json::to_vec_pretty(&snapshot).unwrap_or_default();
        return send_http_response(&mut client_write, 200, "OK", "application/json", &bytes).await;
    }

    let Ok(expect_continue) = wants_continue(headers) else {
        let result = send_http_response(
            &mut client_write,
            417,
            "Expectation Failed",
            "text/plain",
            b"Unsupported HTTP Expect header\n",
        )
        .await;
        drain_request_body(&mut reader, content_length).await;
        return result;
    };

    // Handle POST tool call requests.
    if method == "POST" {
        let mut body = Vec::new();
        if content_length > 0 {
            if expect_continue {
                with_timeout(
                    WRITE_TIMEOUT,
                    client_write.write_all(b"HTTP/1.1 100 Continue\r\n\r\n"),
                )
                .await
                .map_err(ShieldError::Io)?;
            }

            let mut body_reader = (&mut reader).take(raw_content_length);
            let body_result = with_timeout(BODY_TIMEOUT, body_reader.read_to_end(&mut body)).await;
            if !matches!(body_result, Ok(bytes) if bytes == content_length) {
                metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
                let (status, reason, response): (_, _, &[u8]) =
                    if body_result.is_err_and(|err| err.kind() == std::io::ErrorKind::TimedOut) {
                        (408, "Request Timeout", b"HTTP request body timed out\n")
                    } else {
                        (400, "Bad Request", b"Incomplete HTTP request body\n")
                    };
                return send_http_response(
                    &mut client_write,
                    status,
                    reason,
                    "text/plain",
                    response,
                )
                .await;
            }
        }

        // Fail closed: a body that is not JSON cannot be inspected, so it is
        // answered with a JSON-RPC parse error instead of being forwarded.
        let Ok(request) = serde_json::from_slice::<Value>(&body) else {
            metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
            log_audit(
                &config.audit_log,
                &peer_addr,
                method,
                path,
                "rejected_invalid_json",
                None,
                None,
                session_id,
            );
            let resp_body = serde_json::to_vec(&parse_error_response()).unwrap_or_default();
            return send_http_response(
                &mut client_write,
                400,
                "Bad Request",
                "application/json",
                &resp_body,
            )
            .await;
        };

        let decision = decide(&request, &config.policy);
        let (decision, redact_response_id) = if matches!(decision, ProxyDecision::Block(_)) {
            (decision, None)
        } else {
            match plan_request(&body, &request, redact_tools) {
                Ok(id) => (decision, id),
                Err(error) => (ProxyDecision::Block(error), None),
            }
        };
        drop(request);

        match decision {
            ProxyDecision::Block(err_val) => {
                metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
                log_audit(
                    &config.audit_log,
                    &peer_addr,
                    method,
                    path,
                    "blocked",
                    None,
                    None,
                    session_id,
                );

                // A blocked batch of notifications has no response
                // objects: acknowledge it without a body, as MCP
                // Streamable HTTP does for notifications.
                if matches!(&err_val, Value::Array(items) if items.is_empty()) {
                    return send_http_response(
                        &mut client_write,
                        202,
                        "Accepted",
                        "application/json",
                        b"",
                    )
                    .await;
                }

                let resp_body = serde_json::to_vec(&err_val).unwrap_or_default();
                return send_http_response(
                    &mut client_write,
                    200,
                    "OK",
                    "application/json",
                    &resp_body,
                )
                .await;
            }
            ProxyDecision::Forward => {
                metrics.allowed_requests.fetch_add(1, Ordering::Relaxed);
                log_audit(
                    &config.audit_log,
                    &peer_addr,
                    method,
                    path,
                    "allowed",
                    None,
                    None,
                    session_id,
                );
            }
            ProxyDecision::ForwardSuppressed { rule_id } => {
                metrics.allowed_requests.fetch_add(1, Ordering::Relaxed);
                log_audit(
                    &config.audit_log,
                    &peer_addr,
                    method,
                    path,
                    "allowed_suppressed",
                    Some(&rule_id),
                    None,
                    session_id,
                );
            }
        }

        // Forward to upstream
        return forward_http_request(
            &config.target_url,
            ForwardRequest {
                method,
                path,
                headers,
                body,
                session_id,
                redact_response_id,
            },
            &metrics,
            &sessions,
            &mut reader,
            &mut client_write,
        )
        .await;
    }

    // Forward bodyless GET/HEAD/DELETE/OPTIONS requests.
    if method == "DELETE" {
        log_audit(
            &config.audit_log,
            &peer_addr,
            method,
            path,
            "session_terminate",
            None,
            None,
            session_id,
        );
    }
    forward_http_request(
        &config.target_url,
        ForwardRequest {
            method,
            path,
            headers,
            body: Vec::new(),
            session_id,
            redact_response_id: None,
        },
        &metrics,
        &sessions,
        &mut reader,
        &mut client_write,
    )
    .await
}

/// Drain up to `max_bytes` from `reader` with a short timeout after sending an
/// error response and half-closing the write side, preventing unread client
/// body bytes in `SO_RCVBUF` from triggering a TCP `RST` (`ECONNRESET`) on close.
async fn drain_request_body<R: AsyncReadExt + Unpin>(reader: &mut R, max_bytes: usize) {
    if max_bytes == 0 {
        return;
    }
    let mut limited = reader.take(max_bytes as u64);
    let _ = tokio::time::timeout(
        REJECT_DRAIN_TIMEOUT,
        tokio::io::copy(&mut limited, &mut tokio::io::sink()),
    )
    .await;
}

/// JSON-RPC 2.0 parse error (`-32700`) returned for a POST body that is not
/// valid JSON.
fn parse_error_response() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": {
            "code": PARSE_ERROR_CODE,
            "message": "Parse error: request body is not valid JSON",
            "data": {
                "verdict": "block",
                "rule_id": "AGENTSHIELD-RUNTIME-INVALID-INPUT",
                "schema_version": "v1"
            }
        }
    })
}
