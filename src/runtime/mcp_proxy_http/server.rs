use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::audit::{AuditFacts, blocked_facts, forwarded_facts};
use super::forward::{
    AuditRecord, ForwardAudit, ForwardRequest, forward_http_request, log_audit, send_http_response,
};
use super::response_redaction::plan_request;
use super::types::{
    AtomicMetrics, AuditFileHandle, HttpSseProxyConfig, MAX_HTTP_HEAD_BYTES, SessionRegistry,
    TargetAddrCache, is_origin_allowed, is_valid_session_id,
};
use crate::error::ShieldError;
use crate::http_transport::{
    BODY_TIMEOUT, HEADER_TIMEOUT, HeadReadError, MAX_HTTP_BODY_BYTES, REJECT_DRAIN_FALLBACK_BYTES,
    WRITE_TIMEOUT, content_length, drain_request_body, header_field, header_values,
    parse_request_line, read_http_head, serve_connections, validate_http_destination,
    wants_continue, with_timeout,
};
use crate::runtime::mcp_proxy::{ProxyDecision, decide_with_audit};

/// JSON-RPC 2.0 "Parse error" code.
const PARSE_ERROR_CODE: i64 = -32700;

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
    let target_cache = Arc::new(TargetAddrCache::new());
    let audit_file = config.audit_log.as_ref().map(|path| {
        Arc::new(AuditFileHandle::new(
            path.clone(),
            Some(Arc::clone(&metrics)),
        ))
    });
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
        let target_cache = Arc::clone(&target_cache);
        let audit_file = audit_file.clone();
        let redact_tools = Arc::clone(&redact_tools);
        async move {
            if let Err(err) = handle_connection_with_state(
                stream,
                peer_addr,
                cfg,
                met,
                ses,
                &redact_tools,
                Some(&target_cache),
                audit_file.as_ref(),
                BODY_TIMEOUT,
            )
            .await
            {
                tracing::debug!("Connection error with {}: {}", peer_addr, err);
            }
        }
    })
    .await;
    Ok(())
}

#[cfg(test)]
pub(crate) async fn handle_connection(
    client_stream: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<HttpSseProxyConfig>,
    metrics: Arc<AtomicMetrics>,
    sessions: Arc<SessionRegistry>,
    redact_tools: &[String],
) -> Result<(), ShieldError> {
    handle_connection_with_state(
        client_stream,
        peer_addr,
        config,
        metrics,
        sessions,
        redact_tools,
        None,
        None,
        BODY_TIMEOUT,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_connection_with_body_timeout(
    client_stream: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<HttpSseProxyConfig>,
    metrics: Arc<AtomicMetrics>,
    sessions: Arc<SessionRegistry>,
    redact_tools: &[String],
    body_timeout: std::time::Duration,
) -> Result<(), ShieldError> {
    handle_connection_with_state(
        client_stream,
        peer_addr,
        config,
        metrics,
        sessions,
        redact_tools,
        None,
        None,
        body_timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection_with_state(
    mut client_stream: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<HttpSseProxyConfig>,
    metrics: Arc<AtomicMetrics>,
    sessions: Arc<SessionRegistry>,
    redact_tools: &[String],
    target_cache: Option<&TargetAddrCache>,
    audit_file: Option<&Arc<AuditFileHandle>>,
    body_timeout: std::time::Duration,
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
    let audit = RequestAudit {
        config: &config,
        audit_file,
        metrics: &metrics,
        peer_addr: &peer_addr,
        method,
        path,
        session_id,
    };

    if headers.iter().any(|line| header_field(line).is_none()) {
        metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
        audit.log("rejected_malformed_header").await;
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
        audit.log("rejected_transfer_encoding").await;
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
        audit.log("rejected_invalid_content_length").await;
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
        metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
        audit.log("rejected_payload_too_large").await;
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
        audit.log("rejected_origin").await;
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
            audit.log("rejected_invalid_session_id").await;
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
            audit.log("rejected_method").await;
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
            audit.log("rejected_unexpected_body").await;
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
        metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
        audit.log("rejected_expectation_failed").await;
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
            let body_result = with_timeout(body_timeout, body_reader.read_to_end(&mut body)).await;
            if !matches!(body_result, Ok(bytes) if bytes == content_length) {
                metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
                let timed_out =
                    body_result.is_err_and(|err| err.kind() == std::io::ErrorKind::TimedOut);
                audit
                    .log(if timed_out {
                        "rejected_body_timeout"
                    } else {
                        "rejected_incomplete_body"
                    })
                    .await;
                let (status, reason, response): (_, _, &[u8]) = if timed_out {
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

        // Fail closed: a body that is not valid JSON or contains duplicate
        // object keys (in routing fields or nested arguments) cannot be
        // inspected unambiguously, so reject it instead of forwarding.
        let request = match crate::runtime::mcp_proxy::parse_json_no_duplicate_keys(&body) {
            Ok(request) => request,
            Err(crate::runtime::mcp_proxy::StrictJsonError::DuplicateKey) => {
                metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
                audit.log("rejected_duplicate_json_key").await;
                let resp_body = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32600,
                        "message": "Invalid Request: duplicate JSON object key"
                    }
                }))
                .unwrap_or_default();
                return send_http_response(
                    &mut client_write,
                    400,
                    "Bad Request",
                    "application/json",
                    &resp_body,
                )
                .await;
            }
            Err(crate::runtime::mcp_proxy::StrictJsonError::Malformed) => {
                metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
                audit.log("rejected_invalid_json").await;
                let resp_body = serde_json::to_vec(&parse_error_response()).unwrap_or_default();
                return send_http_response(
                    &mut client_write,
                    400,
                    "Bad Request",
                    "application/json",
                    &resp_body,
                )
                .await;
            }
        };

        let mut audited = decide_with_audit(&request, &config.policy);
        let redact_response_id = if matches!(audited.decision, ProxyDecision::Block(_)) {
            None
        } else {
            match plan_request(&body, &request, redact_tools) {
                Ok(id) => id,
                Err(error) => {
                    audited.decision = ProxyDecision::Block(error);
                    None
                }
            }
        };
        drop(request);

        let facts = config.audit_log.is_some().then(|| match &audited.decision {
            ProxyDecision::Block(error) => blocked_facts(&audited, error),
            _ => forwarded_facts(&audited),
        });

        match audited.decision {
            ProxyDecision::Block(err_val) => {
                metrics.blocked_requests.fetch_add(1, Ordering::Relaxed);
                audit.log_facts(facts.as_ref()).await;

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
            ProxyDecision::Forward | ProxyDecision::ForwardSuppressed { .. } => {
                metrics.allowed_requests.fetch_add(1, Ordering::Relaxed);
                audit.log_facts(facts.as_ref()).await;
            }
        }

        // Forward to upstream
        let forward_audit = config.audit_log.is_some().then(|| ForwardAudit {
            audit_log: &config.audit_log,
            audit_file,
            peer_addr: &peer_addr,
            method,
            path,
            session_id,
            tool_name: facts.as_ref().and_then(|f| f.tool_name.as_deref()),
        });
        return forward_http_request(
            &config.target_url,
            ForwardRequest {
                method,
                path,
                headers,
                body,
                session_id,
                redact_response_id,
                audit: forward_audit,
                target_cache,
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
        audit.log("session_terminate").await;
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
            audit: None,
            target_cache,
        },
        &metrics,
        &sessions,
        &mut reader,
        &mut client_write,
    )
    .await
}

/// The request-scoped part of an audit record, so call sites name only the
/// decision (and, for tool calls, the facts derived from the request).
struct RequestAudit<'a> {
    config: &'a HttpSseProxyConfig,
    audit_file: Option<&'a Arc<AuditFileHandle>>,
    metrics: &'a AtomicMetrics,
    peer_addr: &'a SocketAddr,
    method: &'a str,
    path: &'a str,
    session_id: Option<&'a str>,
}

impl RequestAudit<'_> {
    /// Audit a request rejected or routed before any tool inspection.
    async fn log(&self, decision: &str) {
        self.write(decision, None, None).await;
    }

    /// Audit a request inspected by the tool policy. `facts` is `Some` exactly
    /// when an audit log is configured.
    async fn log_facts(&self, facts: Option<&AuditFacts>) {
        if let Some(facts) = facts {
            self.write(
                facts.decision,
                facts.rule_id.as_deref(),
                facts.tool_name.as_deref(),
            )
            .await;
        }
    }

    async fn write(&self, decision: &str, rule_id: Option<&str>, tool_name: Option<&str>) {
        log_audit(
            &self.config.audit_log,
            self.audit_file,
            self.metrics,
            AuditRecord {
                client_addr: self.peer_addr,
                method: self.method,
                path: self.path,
                decision,
                rule_id,
                tool_name,
                session_id: self.session_id,
            },
        )
        .await;
    }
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
