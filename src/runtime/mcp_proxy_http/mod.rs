//! HTTP / SSE MCP proxy guard mode (AGENT-21, milestone v0.9.3).
//!
//! An HTTP reverse-proxy that intercepts MCP JSON-RPC requests over HTTP/SSE,
//! inspecting tool calls (`tools/call`) against runtime policies, blocking
//! unauthorized operations, and sanitizing sensitive secrets from outgoing
//! Server-Sent Event (SSE) streams in real time.

pub(crate) mod forward;
pub(crate) mod server;
pub(crate) mod sse;
pub(crate) mod types;

pub use server::run_http_sse_proxy;
pub use types::{HttpAuditEvent, HttpSseProxyConfig, ProxyMetrics};

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use url::Url;

    use super::server::handle_connection;
    use super::types::{
        AtomicMetrics, HttpSseProxyConfig, SessionRegistry, is_origin_allowed, is_valid_session_id,
    };
    use crate::runtime::ProxyPolicy;

    fn test_config(
        listen_addr: std::net::SocketAddr,
        target_url: Url,
        audit_log: Option<std::path::PathBuf>,
        allowed_origins: Vec<String>,
    ) -> HttpSseProxyConfig {
        HttpSseProxyConfig {
            listen_addr,
            target_url,
            policy: ProxyPolicy::default(),
            audit_log,
            allowed_origins,
        }
    }

    #[test]
    fn test_metrics_snapshot() {
        let metrics = AtomicMetrics::new();
        metrics.total_requests.fetch_add(5, Ordering::Relaxed);
        metrics.blocked_requests.fetch_add(2, Ordering::Relaxed);
        metrics.redacted_events.fetch_add(1, Ordering::Relaxed);
        metrics.active_sessions.store(3, Ordering::Relaxed);

        let snap = metrics.snapshot();
        assert_eq!(snap.total_requests, 5);
        assert_eq!(snap.blocked_requests, 2);
        assert_eq!(snap.redacted_events, 1);
        assert_eq!(snap.active_sessions, 3);
    }

    #[tokio::test]
    async fn test_health_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let config = Arc::new(test_config(
            listen_addr,
            Url::parse("http://127.0.0.1:9999").unwrap(),
            None,
            Vec::new(),
        ));
        let metrics = Arc::new(AtomicMetrics::new());
        let sessions = Arc::new(SessionRegistry::new());

        let cfg_clone = Arc::clone(&config);
        let met_clone = Arc::clone(&metrics);
        let ses_clone = Arc::clone(&sessions);
        tokio::spawn(async move {
            if let Ok((stream, peer)) = listener.accept().await {
                let _ = handle_connection(stream, peer, cfg_clone, met_clone, ses_clone).await;
            }
        });

        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();

        let mut raw = Vec::new();
        let (read_half, _) = client.split();
        let mut reader = BufReader::new(read_half);
        reader.read_to_end(&mut raw).await.unwrap();
        let resp = String::from_utf8_lossy(&raw).into_owned();

        assert!(resp.contains("HTTP/1.1 200 OK"));
        assert!(resp.contains(r#""status": "ok""#));
        assert!(resp.contains(r#""proxy": "agentshield-sse""#));
        assert!(resp.contains("streamable-http"));
    }

    #[tokio::test]
    async fn test_payload_too_large() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let config = Arc::new(test_config(
            listen_addr,
            Url::parse("http://127.0.0.1:9999").unwrap(),
            None,
            Vec::new(),
        ));
        let metrics = Arc::new(AtomicMetrics::new());
        let sessions = Arc::new(SessionRegistry::new());

        let cfg_clone = Arc::clone(&config);
        let met_clone = Arc::clone(&metrics);
        let ses_clone = Arc::clone(&sessions);
        tokio::spawn(async move {
            if let Ok((stream, peer)) = listener.accept().await {
                let _ = handle_connection(stream, peer, cfg_clone, met_clone, ses_clone).await;
            }
        });

        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client
            .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20000000\r\n\r\n")
            .await
            .unwrap();

        let mut raw = Vec::new();
        let (read_half, _) = client.split();
        let mut reader = BufReader::new(read_half);
        reader.read_to_end(&mut raw).await.unwrap();
        let resp = String::from_utf8_lossy(&raw).into_owned();

        assert!(resp.contains("HTTP/1.1 413 Payload Too Large"));
    }

    /// Send one raw HTTP wire payload through a proxy whose upstream records
    /// whether it was contacted. Requires a clean TCP EOF (`FIN`), never `RST`.
    async fn send_raw_through_proxy(wire_request: &[u8]) -> (String, bool) {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let contacted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let contacted_flag = Arc::clone(&contacted);
        tokio::spawn(async move {
            if let Ok((stream, _)) = upstream.accept().await {
                contacted_flag.store(true, Ordering::SeqCst);
                let (read_half, mut write_half) = stream.into_split();
                let mut req_reader = BufReader::new(read_half);
                let mut req_content_length: usize = 0;
                loop {
                    let mut line = String::new();
                    match req_reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = trimmed.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    if let Ok(len) = v.trim().parse::<usize>() {
                                        req_content_length = len;
                                    }
                                }
                            }
                        }
                    }
                }
                if req_content_length > 0 {
                    let mut req_body = vec![0u8; req_content_length];
                    let _ = req_reader.read_exact(&mut req_body).await;
                }
                let _ = write_half
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
                let _ = write_half.flush().await;
                let _ = write_half.shutdown().await;
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let config = Arc::new(test_config(
            listen_addr,
            Url::parse(&format!("http://{upstream_addr}")).unwrap(),
            None,
            Vec::new(),
        ));
        let metrics = Arc::new(AtomicMetrics::new());
        let sessions = Arc::new(SessionRegistry::new());
        tokio::spawn(async move {
            if let Ok((stream, peer)) = listener.accept().await {
                let _ = handle_connection(stream, peer, config, metrics, sessions).await;
            }
        });

        let mut client = TcpStream::connect(listen_addr).await.unwrap();
        client.write_all(wire_request).await.unwrap();

        let mut raw = Vec::new();
        let (read_half, _) = client.split();
        let mut reader = BufReader::new(read_half);
        reader
            .read_to_end(&mut raw)
            .await
            .expect("proxy must close cleanly with TCP FIN, not ConnectionReset");
        let resp = String::from_utf8_lossy(&raw).into_owned();
        (resp, contacted.load(Ordering::SeqCst))
    }

    /// Send one HTTP request through a proxy whose upstream records whether it
    /// was contacted. Returns the raw HTTP response and the upstream flag.
    async fn send_through_proxy(method: &str, body: &[u8]) -> (String, bool) {
        let head = if body.is_empty() && method != "POST" {
            format!("{method} /mcp HTTP/1.1\r\nHost: localhost\r\n\r\n")
        } else {
            format!(
                "{method} /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
        };
        let mut wire = head.into_bytes();
        wire.extend_from_slice(body);
        send_raw_through_proxy(&wire).await
    }

    async fn post_through_proxy(body: &[u8]) -> (String, bool) {
        send_through_proxy("POST", body).await
    }

    #[tokio::test]
    async fn invalid_json_body_is_rejected_not_forwarded() {
        let (resp, contacted) = post_through_proxy(b"{not json").await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(resp.contains("-32700"), "JSON-RPC parse error: {resp}");
        assert!(!contacted, "invalid JSON must not reach the upstream");
    }

    #[tokio::test]
    async fn batch_hiding_blocked_call_is_rejected_not_forwarded() {
        let body = br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/"}}}]"#;
        let (resp, contacted) = post_through_proxy(body).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("AGENTSHIELD-RUNTIME-METADATA-SSRF"), "{resp}");
        assert!(
            resp.contains("AGENTSHIELD-RUNTIME-BATCH-REJECTED"),
            "{resp}"
        );
        assert!(!contacted, "blocked batch must not reach the upstream");
    }

    #[tokio::test]
    async fn blocked_notification_only_batch_is_accepted_without_body() {
        let body = br#"[{"jsonrpc":"2.0","method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/"}}}]"#;
        let (resp, contacted) = post_through_proxy(body).await;
        assert!(resp.starts_with("HTTP/1.1 202 Accepted"), "{resp}");
        assert!(!contacted);
    }

    #[tokio::test]
    async fn valid_benign_request_is_still_forwarded() {
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let (resp, contacted) = post_through_proxy(body).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(contacted, "benign request must reach the upstream: {resp}");
    }

    #[tokio::test]
    async fn disallowed_http_method_with_body_is_rejected_not_forwarded() {
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/"}}}"#;
        let (resp, contacted) = send_through_proxy("PUT", body).await;
        assert!(
            resp.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{resp}"
        );
        assert!(!contacted, "PUT must not bypass inspection to upstream");
    }

    #[tokio::test]
    async fn non_post_method_with_body_is_rejected_and_bodyless_delete_forwards() {
        let (resp, contacted) = send_through_proxy("DELETE", b"{}").await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(!contacted, "DELETE with body must not reach upstream");

        let (resp, contacted) = send_through_proxy("DELETE", b"").await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(contacted, "bodyless DELETE must forward to upstream");
    }

    #[tokio::test]
    async fn rejected_requests_with_large_body_close_cleanly_without_rst() {
        let large_body = vec![b'x'; 64 * 1024];
        for _ in 0..25 {
            let (resp, contacted) = send_through_proxy("PUT", &large_body).await;
            assert!(
                resp.starts_with("HTTP/1.1 405 Method Not Allowed"),
                "{resp}"
            );
            assert!(!contacted);

            let (resp, contacted) = send_through_proxy("DELETE", &large_body).await;
            assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
            assert!(!contacted);
        }
    }

    #[tokio::test]
    async fn transfer_encoding_requests_are_rejected_not_forwarded() {
        let chunked_delete = b"DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        let (resp, contacted) = send_raw_through_proxy(chunked_delete).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(!contacted, "chunked DELETE must not reach upstream");

        let chunked_post = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        let (resp, contacted) = send_raw_through_proxy(chunked_post).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(!contacted, "chunked POST must not reach upstream");
    }

    #[tokio::test]
    async fn conflicting_or_malformed_framing_headers_are_rejected() {
        let conflicting_cl = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 45\r\n\r\n{}";
        let (resp, contacted) = send_raw_through_proxy(conflicting_cl).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(
            !contacted,
            "conflicting Content-Length must not reach upstream"
        );

        let non_digit_cl = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: +2\r\n\r\n{}";
        let (resp, contacted) = send_raw_through_proxy(non_digit_cl).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(!contacted, "signed Content-Length must not reach upstream");

        let space_before_colon =
            b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length : 2\r\n\r\n{}";
        let (resp, contacted) = send_raw_through_proxy(space_before_colon).await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(
            !contacted,
            "whitespace-before-colon header smuggling must not reach upstream"
        );
    }

    async fn spawn_proxy_with_upstream<F, Fut>(
        allowed_origins: Vec<String>,
        audit_log: Option<std::path::PathBuf>,
        upstream_handler: F,
    ) -> (
        std::net::SocketAddr,
        Arc<AtomicMetrics>,
        Arc<SessionRegistry>,
    )
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _)) = upstream.accept().await {
                upstream_handler(stream).await;
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let config = Arc::new(test_config(
            listen_addr,
            Url::parse(&format!("http://{upstream_addr}")).unwrap(),
            audit_log,
            allowed_origins,
        ));
        let metrics = Arc::new(AtomicMetrics::new());
        let sessions = Arc::new(SessionRegistry::new());
        let metrics_ret = Arc::clone(&metrics);
        let sessions_ret = Arc::clone(&sessions);
        tokio::spawn(async move {
            if let Ok((stream, peer)) = listener.accept().await {
                let _ = handle_connection(stream, peer, config, metrics, sessions).await;
            }
        });
        (listen_addr, metrics_ret, sessions_ret)
    }

    async fn send_wire(addr: std::net::SocketAddr, wire_request: &[u8]) -> String {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(wire_request).await.unwrap();
        let mut raw = Vec::new();
        let (read_half, _) = client.split();
        let mut reader = BufReader::new(read_half);
        reader.read_to_end(&mut raw).await.unwrap();
        String::from_utf8_lossy(&raw).into_owned()
    }

    fn decode_chunked_http_body(raw_body: &str) -> String {
        let mut out = String::new();
        let mut rest = raw_body;
        while let Some((size_line, after_size)) = rest.split_once("\r\n") {
            let size = usize::from_str_radix(size_line.trim(), 16).unwrap();
            if size == 0 {
                return out;
            }
            let (chunk, after_chunk) = after_size.split_at(size);
            out.push_str(chunk);
            rest = after_chunk.strip_prefix("\r\n").unwrap();
        }
        panic!("missing terminal 0-length chunk in body: {raw_body:?}");
    }

    #[test]
    fn origin_and_session_validation_enforce_streamable_http_rules() {
        assert!(is_origin_allowed("http://localhost:3000", &[]));
        assert!(is_origin_allowed("http://127.0.0.1:8080", &[]));
        assert!(is_origin_allowed("http://[::1]:5173", &[]));
        assert!(!is_origin_allowed("https://evil.example", &[]));
        assert!(!is_origin_allowed("null", &[]));
        assert!(!is_origin_allowed("http://user@localhost:3000", &[]));
        assert!(!is_origin_allowed("http://localhost:3000/path", &[]));

        let allow = vec!["https://app.internal".to_string()];
        assert!(is_origin_allowed("https://app.internal", &allow));
        assert!(is_origin_allowed("https://APP.internal:443", &allow));
        assert!(!is_origin_allowed("https://evil.example", &allow));

        assert!(is_valid_session_id("sess-1234_abc"));
        assert!(!is_valid_session_id(""));
        assert!(!is_valid_session_id("bad session id"));
        assert!(!is_valid_session_id(&"a".repeat(257)));
    }

    #[tokio::test]
    async fn streamable_http_post_initialize_tracks_session_id_and_audits() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let audit_path = temp.path().to_path_buf();

        let (addr, metrics, sessions) =
            spawn_proxy_with_upstream(Vec::new(), Some(audit_path.clone()), |mut upstream| async move {
                let (read_half, mut write_half) = upstream.split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    if line.trim().is_empty() {
                        break;
                    }
                    line.clear();
                }
                let body = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-alpha-01\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                write_half.write_all(resp.as_bytes()).await.unwrap();
                let _ = write_half.shutdown().await;
            })
            .await;

        let init_req = br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
        let wire = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:3000\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            init_req.len(),
            String::from_utf8_lossy(init_req)
        );
        let resp = send_wire(addr, wire.as_bytes()).await;

        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("Mcp-Session-Id: sess-alpha-01"), "{resp}");
        assert!(sessions.contains("sess-alpha-01"));
        assert_eq!(sessions.len(), 1);
        assert_eq!(metrics.active_sessions.load(Ordering::Relaxed), 1);

        let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
        assert!(audit_contents.contains(r#""decision":"allowed""#));
    }

    #[tokio::test]
    async fn streamable_http_post_chunked_sse_redacts_secrets_with_valid_framing() {
        let synthetic_secret = ["sk-", "streamabletest1234567890abcdef"].concat();
        let secret_clone = synthetic_secret.clone();

        let (addr, metrics, _sessions) =
            spawn_proxy_with_upstream(Vec::new(), None, move |mut upstream| async move {
                let (read_half, mut write_half) = upstream.split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    if line.trim().is_empty() {
                        break;
                    }
                    line.clear();
                }
                let sse_payload = format!(
                    "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"token\":\"{secret_clone}\"}}}}\n\n"
                );
                let mid = sse_payload.len() / 2;
                let part1 = &sse_payload[..mid];
                let part2 = &sse_payload[mid..];
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nMcp-Session-Id: sess-sse-1\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    part1.len(),
                    part1,
                    part2.len(),
                    part2
                );
                write_half.write_all(resp.as_bytes()).await.unwrap();
                let _ = write_half.shutdown().await;
            })
            .await;

        let req_body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hi"}}}"#;
        let wire = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: application/json, text/event-stream\r\nMcp-Session-Id: sess-sse-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            req_body.len(),
            String::from_utf8_lossy(req_body)
        );
        let resp = send_wire(addr, wire.as_bytes()).await;

        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("Content-Type: text/event-stream"), "{resp}");
        assert!(!resp.contains(&synthetic_secret), "secret leaked: {resp}");
        let (_head, raw_body) = resp.split_once("\r\n\r\n").unwrap();
        let decoded = decode_chunked_http_body(raw_body);
        assert!(decoded.contains("event: message"), "{decoded}");
        assert!(!decoded.contains(&synthetic_secret), "{decoded}");
        assert!(metrics.redacted_events.load(Ordering::Relaxed) >= 1);
    }

    #[tokio::test]
    async fn streamable_http_get_forwards_session_and_last_event_id_headers_and_redacts_sse() {
        let synthetic_secret = ["ghp_", "0123456789abcdefghijklmnop"].concat();
        let secret_clone = synthetic_secret.clone();
        let captured_headers = Arc::new(std::sync::Mutex::new(String::new()));
        let captured_ref = Arc::clone(&captured_headers);

        let (addr, metrics, _sessions) =
            spawn_proxy_with_upstream(Vec::new(), None, move |mut upstream| async move {
                let (read_half, mut write_half) = upstream.split();
                let mut reader = BufReader::new(read_half);
                let mut raw_head = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    raw_head.push_str(&line);
                    if line.trim().is_empty() {
                        break;
                    }
                }
                *captured_ref.lock().unwrap() = raw_head;

                let sse_body = format!("data: {{\"secret\":\"{secret_clone}\"}}\n\n");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse_body}"
                );
                write_half.write_all(resp.as_bytes()).await.unwrap();
                let _ = write_half.shutdown().await;
            })
            .await;

        let wire = b"GET /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\nMcp-Session-Id: sess-get-42\r\nLast-Event-ID: evt-99\r\nMCP-Protocol-Version: 2025-03-26\r\nAuthorization: Bearer tok123\r\n\r\n";
        let resp = send_wire(addr, wire).await;

        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(!resp.contains(&synthetic_secret), "secret leaked: {resp}");
        assert!(metrics.redacted_events.load(Ordering::Relaxed) >= 1);

        let seen = captured_headers.lock().unwrap().clone();
        assert!(seen.contains("GET /mcp HTTP/1.1"), "{seen}");
        assert!(seen.contains("Mcp-Session-Id: sess-get-42"), "{seen}");
        assert!(seen.contains("Last-Event-ID: evt-99"), "{seen}");
        assert!(seen.contains("MCP-Protocol-Version: 2025-03-26"), "{seen}");
        assert!(seen.contains("Authorization: Bearer tok123"), "{seen}");
    }

    #[tokio::test]
    async fn streamable_http_delete_removes_registered_session() {
        let (addr, metrics, sessions) =
            spawn_proxy_with_upstream(Vec::new(), None, |mut upstream| async move {
                let (_r, mut write_half) = upstream.split();
                let resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                write_half.write_all(resp.as_bytes()).await.unwrap();
                let _ = write_half.shutdown().await;
            })
            .await;

        sessions.register("sess-del-7");
        metrics.active_sessions.store(1, Ordering::Relaxed);

        let wire = b"DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: sess-del-7\r\n\r\n";
        let resp = send_wire(addr, wire).await;

        assert!(resp.starts_with("HTTP/1.1 204 No Content"), "{resp}");
        assert!(!sessions.contains("sess-del-7"));
        assert_eq!(metrics.active_sessions.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn disallowed_origin_and_invalid_session_id_are_rejected_without_upstream() {
        let (resp, contacted) = send_raw_through_proxy(
            b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: 43\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "{resp}");
        assert!(!contacted, "disallowed Origin must not reach upstream");

        let (resp, contacted) = send_raw_through_proxy(
            b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: bad session\r\nContent-Type: application/json\r\nContent-Length: 43\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
        assert!(!contacted, "invalid Mcp-Session-Id must not reach upstream");
    }

    #[tokio::test]
    async fn blocked_streamable_http_tool_call_audits_session_id() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let audit_path = temp.path().to_path_buf();

        let (addr, metrics, _sessions) = spawn_proxy_with_upstream(
            vec!["https://app.internal".into()],
            Some(audit_path.clone()),
            |_upstream| async move {
                panic!("blocked request must never contact upstream");
            },
        )
        .await;

        let req_body = br#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/latest/meta-data"}}}"#;
        let wire = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.internal\r\nAccept: application/json, text/event-stream\r\nMcp-Session-Id: sess-blocked-9\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            req_body.len(),
            String::from_utf8_lossy(req_body)
        );
        let resp = send_wire(addr, wire.as_bytes()).await;

        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.contains("AGENTSHIELD-RUNTIME-METADATA-SSRF"), "{resp}");
        assert_eq!(metrics.blocked_requests.load(Ordering::Relaxed), 1);

        let audit_contents = std::fs::read_to_string(&audit_path).unwrap();
        assert!(
            audit_contents.contains(r#""session_id":"sess-blocked-9""#),
            "{audit_contents}"
        );
        assert!(
            audit_contents.contains(r#""decision":"blocked""#),
            "{audit_contents}"
        );
    }

    #[tokio::test]
    async fn streamable_http_notification_202_from_upstream_forwards_cleanly() {
        let (addr, _metrics, _sessions) =
            spawn_proxy_with_upstream(Vec::new(), None, |mut upstream| async move {
                let (read_half, mut write_half) = upstream.split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    if line.trim().is_empty() {
                        break;
                    }
                    line.clear();
                }
                write_half
                    .write_all(
                        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let _ = write_half.shutdown().await;
            })
            .await;

        let notif = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let wire = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: sess-notif-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            notif.len(),
            String::from_utf8_lossy(notif)
        );
        let resp = send_wire(addr, wire.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 202 Accepted"), "{resp}");
    }
}
