use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use super::forward::{MAX_GET_SSE_CONNECTIONS, MAX_POST_SSE_CONNECTIONS};
use super::server::handle_connection;
use super::types::{
    AtomicMetrics, HttpSseProxyConfig, SessionRegistry, is_origin_allowed, is_valid_session_id,
};
use crate::http_transport::{
    HEADER_TIMEOUT, MAX_HTTP_LINE_BYTES, read_http_head, serve_connections,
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
async fn unsupported_https_target_is_rejected_before_bind() {
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = test_config(
        occupied.local_addr().unwrap(),
        Url::parse("https://127.0.0.1:9443").unwrap(),
        None,
        Vec::new(),
    );
    let error = super::run_http_sse_proxy(config).await.unwrap_err();
    assert!(
        matches!(&error, crate::error::ShieldError::Config(_)),
        "{error}"
    );
    assert!(error.to_string().contains("must use http://"), "{error}");
}

#[tokio::test]
async fn oversized_http_header_is_rejected_without_contacting_upstream() {
    let metadata = "a".repeat(MAX_HTTP_LINE_BYTES);
    let wire = format!("GET /mcp HTTP/1.1\r\nHost: localhost\r\nX-Description: {metadata}\r\n\r\n");
    let (response, contacted) = send_raw_through_proxy(wire.as_bytes()).await;
    assert!(response.starts_with("HTTP/1.1 431 "), "{response}");
    assert!(!contacted);
}

#[tokio::test]
async fn oversized_upstream_status_is_rejected_before_forwarding_headers() {
    let (addr, _, _) = spawn_proxy_with_upstream(Vec::new(), None, |stream| async move {
        let mut stream = BufReader::new(stream);
        read_http_head(&mut stream, 8192, HEADER_TIMEOUT)
            .await
            .unwrap();
        let reason = "a".repeat(MAX_HTTP_LINE_BYTES);
        let response = format!("HTTP/1.1 200 {reason}\r\nContent-Length: 0\r\n\r\n");
        let _ = stream.write_all(response.as_bytes()).await;
    })
    .await;

    let response = send_wire(addr, b"GET /mcp HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(
        response.starts_with("HTTP/1.1 502 Bad Gateway"),
        "{response}"
    );
}

#[tokio::test]
async fn post_continue_is_handled_locally_with_correct_upstream_authority() {
    let request = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let (addr, _, _) = spawn_proxy_with_upstream(Vec::new(), None, move |stream| async move {
        let authority = stream.local_addr().unwrap();
        let mut stream = BufReader::new(stream);
        let head = read_http_head(&mut stream, 8192, HEADER_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(head.start_line, "POST /mcp?mode=example HTTP/1.1");
        assert!(head.headers.contains(&format!("Host: {authority}")));
        assert!(
            head.headers
                .contains(&"Accept-Encoding: identity".to_owned())
        );
        assert!(!head.headers.iter().any(|line| line.starts_with("Expect:")));
        let mut body = vec![0; request.len()];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(body, request);

        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .unwrap();
    })
    .await;

    let mut client = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let head = format!(
        "POST /mcp?mode=example HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nAccept-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        request.len()
    );
    client.write_all(head.as_bytes()).await.unwrap();
    let interim = read_http_head(&mut client, 8192, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(interim.start_line, "HTTP/1.1 100 Continue");
    client.write_all(request).await.unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("{}"));
}

async fn assert_idle_stream_closes(method: &'static str) {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let upstream_closed = Arc::new(AtomicBool::new(false));
    let closed_flag = Arc::clone(&upstream_closed);
    let (addr, metrics, _) = spawn_proxy_with_upstream(
        Vec::new(),
        None,
        move |stream| async move {
            let mut stream = BufReader::new(stream);
            let request = read_http_head(&mut stream, 8192, HEADER_TIMEOUT).await.unwrap();
            assert_eq!(request.start_line, format!("{method} /mcp HTTP/1.1"));
            if method == "POST" {
                let mut received_body = vec![0; body.len()];
                stream.read_exact(&mut received_body).await.unwrap();
                assert_eq!(received_body, body);
            }
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: session-id\r\n\r\n"
            ).await.unwrap();
            let mut buffer = [0; 1];
            assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
            closed_flag.store(true, Ordering::SeqCst);
        },
    )
    .await;

    let mut client = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let head = format!(
        "{method} /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n\r\n",
        if method == "POST" { body.len() } else { 0 }
    );
    client.write_all(head.as_bytes()).await.unwrap();
    if method == "POST" {
        client.write_all(body).await.unwrap();
    }
    let response = read_http_head(&mut client, 8192, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(response.start_line, "HTTP/1.1 200 OK");
    assert_eq!(metrics.active_sse_connections.load(Ordering::Relaxed), 1);
    drop(client);

    tokio::time::timeout(Duration::from_secs(4), async {
        while !upstream_closed.load(Ordering::SeqCst)
            || metrics.active_sse_connections.load(Ordering::Relaxed) != 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("idle upstream stayed open after the client disconnected");
    assert_eq!(metrics.active_sessions.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn idle_get_sse_releases_upstream_after_client_disconnect() {
    assert_idle_stream_closes("GET").await;
}

#[tokio::test]
async fn idle_post_sse_releases_upstream_after_client_disconnect() {
    assert_idle_stream_closes("POST").await;
}

#[tokio::test]
async fn legacy_sse_half_closed_client_still_receives_redacted_events() {
    let allow_event = Arc::new(AtomicBool::new(false));
    let notify = Arc::clone(&allow_event);
    let (addr, metrics, _) = spawn_proxy_with_upstream(Vec::new(), None, |stream| async move {
        let mut stream = BufReader::new(stream);
        let request = read_http_head(&mut stream, 8192, HEADER_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(request.start_line, "GET /sse HTTP/1.1");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        while !notify.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let key = ["sk-", "legacyfixture0123456789abcd"].concat();
        stream
            .write_all(format!("data: {{\"token\":\"{key}\"}}\n\n").as_bytes())
            .await
            .unwrap();
    })
    .await;

    let mut client = BufReader::new(TcpStream::connect(addr).await.unwrap());
    client
        .write_all(b"GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let response = read_http_head(&mut client, 8192, Duration::from_secs(3))
        .await
        .unwrap();
    assert!(
        response
            .headers
            .contains(&"Content-Type: text/event-stream".to_owned())
    );

    let mut probe = String::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_line(&mut probe))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        probe, ":\n",
        "client can receive events after closing its write half"
    );
    allow_event.store(true, Ordering::SeqCst);

    let mut body = String::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_string(&mut body))
        .await
        .unwrap()
        .unwrap();
    assert!(body.contains("data: "), "{body}");
    assert!(!body.contains("legacyfixture"), "{body}");
    assert_eq!(metrics.redacted_events.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn legacy_sse_rejects_incompatible_success_and_preserves_ordinary_responses() {
    for (path, status, expected_status) in [
        ("/sse?sessionId=demo", "200 OK", "502 Bad Gateway"),
        ("/sse", "404 Not Found", "404 Not Found"),
        ("/mcp", "200 OK", "200 OK"),
    ] {
        let (addr, _, _) = spawn_proxy_with_upstream(Vec::new(), None, move |stream| async move {
            let mut stream = BufReader::new(stream);
            read_http_head(&mut stream, 8192, HEADER_TIMEOUT).await.unwrap();
            let body = r#"{"status":"example"}"#;
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len(),
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }).await;
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let response = send_wire(addr, request.as_bytes()).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected_status}")),
            "{response}"
        );
        if expected_status.starts_with("502") {
            assert!(response.contains("incompatible Content-Type"), "{response}");
            assert!(!response.contains(r#""status":"example""#), "{response}");
        } else {
            assert!(response.contains(r#""status":"example""#), "{response}");
        }
    }
}

#[tokio::test]
async fn sse_limits_reserve_capacity_before_forwarding_and_allow_control_requests() {
    const TOOLS_LIST: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

    tokio::time::timeout(Duration::from_secs(8), async {
        let post_count = Arc::new(AtomicU64::new(0));
        let upstream_posts = Arc::clone(&post_count);
        let get_count = Arc::new(AtomicU64::new(0));
        let upstream_gets = Arc::clone(&get_count);
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream = tokio::spawn(serve_connections(upstream_listener, move |stream, _| {
            let post_count = Arc::clone(&upstream_posts);
            let get_count = Arc::clone(&upstream_gets);
            async move {
                let mut stream = BufReader::new(stream);
                let request = read_http_head(&mut stream, 8192, HEADER_TIMEOUT).await.unwrap();
                if request.start_line.starts_with("GET ") {
                    get_count.fetch_add(1, Ordering::SeqCst);
                    if request.start_line.starts_with("GET /catalog ") {
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}").await.unwrap();
                        return;
                    }
                }
                if request.start_line.starts_with("DELETE ") {
                    stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
                    return;
                }
                if request.start_line.starts_with("POST ") {
                    let mut body = vec![0; TOOLS_LIST.len()];
                    stream.read_exact(&mut body).await.unwrap();
                    assert_eq!(body, TOOLS_LIST);
                    post_count.fetch_add(1, Ordering::SeqCst);
                    if request.start_line.contains("/mcp?response=json") {
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}").await.unwrap();
                        return;
                    }
                }
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n").await.unwrap();
                let mut buffer = [0; 1];
                let _ = stream.read(&mut buffer).await;
            }
        }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = Arc::new(test_config(
            addr,
            Url::parse(&format!("http://{upstream_addr}")).unwrap(),
            None,
            Vec::new(),
        ));
        let metrics = Arc::new(AtomicMetrics::new());
        let sessions = Arc::new(SessionRegistry::new());
        let proxy = tokio::spawn(serve_connections(listener, move |socket, peer| {
            let config = Arc::clone(&config);
            let metrics = Arc::clone(&metrics);
            let sessions = Arc::clone(&sessions);
            async move {
                let _ = handle_connection(socket, peer, config, metrics, sessions, &[]).await;
            }
        }));

        let get_sse = b"GET /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n";
        let post = |path: &str, accept: &str| {
            format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\nContent-Length: {}\r\n\r\n{}",
                TOOLS_LIST.len(), String::from_utf8_lossy(TOOLS_LIST)
            )
        };
        let post_sse = post("/mcp", "application/json, text/event-stream");

        let mut streams = Vec::new();
        for _ in 0..MAX_GET_SSE_CONNECTIONS {
            let mut stream = BufReader::new(TcpStream::connect(addr).await.unwrap());
            stream.write_all(get_sse).await.unwrap();
            let head = read_http_head(&mut stream, 8192, HEADER_TIMEOUT).await.unwrap();
            assert_eq!(head.start_line, "HTTP/1.1 200 OK");
            streams.push(stream);
        }
        let rejected = send_wire(addr, get_sse).await;
        assert!(rejected.starts_with("HTTP/1.1 503"), "{rejected}");
        let rejected_legacy = send_wire(addr, b"GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(rejected_legacy.starts_with("HTTP/1.1 503"), "{rejected_legacy}");
        assert_eq!(get_count.load(Ordering::SeqCst), MAX_GET_SSE_CONNECTIONS);

        let ordinary_get = send_wire(
            addr, b"GET /catalog HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n\r\n",
        ).await;
        assert!(ordinary_get.starts_with("HTTP/1.1 200 OK"), "{ordinary_get}");
        assert_eq!(get_count.load(Ordering::SeqCst), MAX_GET_SSE_CONNECTIONS + 1);

        let ordinary_post = post("/mcp?response=json", "application/json, text/event-stream");
        let response = send_wire(addr, ordinary_post.as_bytes()).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        for _ in 0..MAX_POST_SSE_CONNECTIONS {
            let mut stream = BufReader::new(TcpStream::connect(addr).await.unwrap());
            stream.write_all(post_sse.as_bytes()).await.unwrap();
            let head = read_http_head(&mut stream, 8192, HEADER_TIMEOUT).await.unwrap();
            assert_eq!(head.start_line, "HTTP/1.1 200 OK");
            streams.push(stream);
        }
        let rejected = send_wire(addr, post_sse.as_bytes()).await;
        assert!(rejected.starts_with("HTTP/1.1 503"), "{rejected}");
        assert_eq!(post_count.load(Ordering::SeqCst), MAX_POST_SSE_CONNECTIONS + 1);

        let json_only = post("/mcp?response=json", "application/json, text/event-stream;q=0, */*");
        let response = send_wire(addr, json_only.as_bytes()).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert_eq!(post_count.load(Ordering::SeqCst), MAX_POST_SSE_CONNECTIONS + 2);
        let health = send_wire(addr, b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(health.starts_with("HTTP/1.1 200 OK"), "{health}");
        let terminate = send_wire(
            addr, b"DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: session-test\r\n\r\n",
        ).await;
        assert!(terminate.starts_with("HTTP/1.1 204"), "{terminate}");

        proxy.abort();
        upstream.abort();
    }).await.expect("SSE capacity checks should finish promptly");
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
            let _ = handle_connection(stream, peer, cfg_clone, met_clone, ses_clone, &[]).await;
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
            let _ = handle_connection(stream, peer, cfg_clone, met_clone, ses_clone, &[]).await;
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
    send_raw_with_redaction(wire_request, Vec::new()).await
}

async fn send_raw_with_redaction(wire_request: &[u8], redact_tools: Vec<String>) -> (String, bool) {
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
            let _ = handle_connection(stream, peer, config, metrics, sessions, &redact_tools).await;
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
    spawn_proxy_with_redaction(allowed_origins, audit_log, Vec::new(), upstream_handler).await
}

async fn spawn_proxy_with_redaction<F, Fut>(
    allowed_origins: Vec<String>,
    audit_log: Option<std::path::PathBuf>,
    redact_tools: Vec<String>,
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
            let _ = handle_connection(stream, peer, config, metrics, sessions, &redact_tools).await;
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
async fn streamable_http_post_relays_non_sse_body_and_content_length() {
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let body = concat!(
        "{\n",
        "  \"jsonrpc\": \"2.0\", \"id\": 1,\n",
        "  \"result\": {\"tools\": [], \"token\": \"fixture-only-café\"}\n",
        "}\n",
    );
    let (addr, _, _) = spawn_proxy_with_upstream(Vec::new(), None, move |stream| async move {
        let mut stream = BufReader::new(stream);
        read_http_head(&mut stream, 8192, HEADER_TIMEOUT)
            .await
            .unwrap();
        let mut received = vec![0; request.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, request.as_bytes());

        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    })
    .await;

    let wire = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{request}",
        request.len()
    );
    let response = send_wire(addr, wire.as_bytes()).await;
    let (head, received_body) = response.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    assert!(
        head.lines()
            .any(|line| line == "Content-Type: application/json")
    );
    let expected_length = format!("Content-Length: {}", body.len());
    assert!(head.lines().any(|line| line == expected_length), "{head}");
    assert_eq!(received_body.as_bytes(), body.as_bytes());
}

#[tokio::test]
async fn metrics_endpoint_starts_with_zero_http_result_decisions() {
    let (response, contacted) = send_raw_with_redaction(
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
        selected_tools(),
    )
    .await;
    assert!(!contacted);
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK"));
    let metrics: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(metrics["total_requests"], 1);
    assert_eq!(metrics["http_results_unchanged"], 0);
    assert_eq!(metrics["http_results_masked"], 0);
    assert_eq!(metrics["http_results_withheld"], 0);
}

fn selected_tools() -> Vec<String> {
    vec!["logs.read".into()]
}

fn mcp_post(request: &str) -> String {
    format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{request}",
        request.len()
    )
}

async fn exchange_mcp_response(
    redact_tools: Vec<String>,
    request: &str,
    response: String,
) -> (String, serde_json::Value) {
    let (addr, metrics, _) =
        spawn_proxy_with_redaction(Vec::new(), None, redact_tools, move |stream| async move {
            let mut stream = BufReader::new(stream);
            let head = read_http_head(&mut stream, 8192, HEADER_TIMEOUT)
                .await
                .unwrap();
            let len = crate::http_transport::content_length(&head.headers)
                .unwrap()
                .unwrap();
            let mut body = vec![0; len as usize];
            stream.read_exact(&mut body).await.unwrap();
            stream.write_all(response.as_bytes()).await.unwrap();
        })
        .await;
    let response = send_wire(addr, mcp_post(request).as_bytes()).await;
    let snapshot = serde_json::to_value(metrics.endpoint_snapshot()).unwrap();
    (response, snapshot)
}

const LOGS_REQUEST: &str =
    r#"{"jsonrpc":"2.0","id":"logs-1","method":"tools/call","params":{"name":"logs.read"}}"#;

#[tokio::test]
async fn selected_tool_masks_non_sse_text_and_recalculates_utf8_content_length() {
    let secret = ["sk-", "httpfixture1234567890abcdef"].concat();
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":"logs-1","result":{{"content":[{{"type":"text","text":"café {secret}"}}],"isError":false}}}}"#
    );
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nETag: \"upstream\"\r\n\r\n{body}",
        body.len()
    );
    let (response, metrics) = exchange_mcp_response(selected_tools(), LOGS_REQUEST, response).await;
    assert_eq!(
        metrics,
        serde_json::json!({
            "total_requests": 1, "allowed_requests": 1, "blocked_requests": 0,
            "active_sessions": 0, "active_sse_connections": 0, "redacted_events": 0,
            "http_results_unchanged": 0, "http_results_masked": 1, "http_results_withheld": 0,
            "audit_write_failures": 0, "audit_degraded": false
        })
    );
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(!response.contains(&secret));
    assert!(head.starts_with("HTTP/1.1 200 OK"));
    assert!(
        head.lines()
            .any(|line| line == format!("Content-Length: {}", body.len()))
    );
    assert!(!head.contains("ETag:"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::json!({"jsonrpc":"2.0", "id":"logs-1", "result":{
            "content":[{"type":"text", "text":"café [REDACTED:openai_api_key]"}],
            "isError":false
        }})
    );
}

fn json_response(body: &str, headers: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn http_redaction_preserves_original_bytes_outside_its_scope() {
    let secret = ["sk-", "httpfixture1234567890abcdef"].concat();
    let secret_body = format!(
        "{{\n \"jsonrpc\": \"2.0\", \"id\": \"logs-1\", \"result\": {{\"content\": [{{\"type\": \"text\", \"text\": \"café {secret}\"}}]}}\n}}"
    );
    let clean_body = secret_body.replace(&secret, "relatório");
    let other_request = LOGS_REQUEST.replace("logs.read", "notes.read");
    for (redact_tools, request, body) in [
        (Vec::new(), LOGS_REQUEST, &secret_body),
        (selected_tools(), other_request.as_str(), &secret_body),
        (selected_tools(), LOGS_REQUEST, &clean_body),
    ] {
        let (response, metrics) = exchange_mcp_response(
            redact_tools,
            request,
            json_response(body, "ETag: \"original\"\r\n"),
        )
        .await;
        assert_eq!(
            metrics["http_results_unchanged"],
            u64::from(body == &clean_body)
        );
        assert_eq!(metrics["http_results_masked"], 0);
        assert_eq!(metrics["http_results_withheld"], 0);
        let (head, received) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("ETag: \"original\""));
        assert!(
            head.lines()
                .any(|line| line == format!("Content-Length: {}", body.len()))
        );
        assert_eq!(received, body);
    }
}

#[tokio::test]
async fn selected_tool_withholds_unsupported_http_and_json_without_leaking_body() {
    let body = r#"{"jsonrpc":"2.0","id":"logs-1","result":{"content":[{"type":"text","text":"upstream-only"}]}}"#;
    let structured = body.replace("\"content\":", "\"structuredContent\":{},\"content\":");
    let mixed = body.replace("\"type\":\"text\"", "\"type\":\"image\"");
    let ambiguous = body.replace(
        "\"text\":\"upstream-only\"",
        "\"text\":\"upstream-only\",\"text\":\"clean\"",
    );
    let wrong_id = body.replace("logs-1", "logs-2");
    for (wire, reason) in [
        (
            json_response(body, "Cache-Control: private, no-transform\r\n"),
            "unsupported_http_response",
        ),
        (
            json_response(body, "Content-Encoding: gzip\r\n"),
            "unsupported_http_response",
        ),
        (
            json_response(body, "Content-Type: text/event-stream\r\n"),
            "unsupported_http_response",
        ),
        (
            json_response(body, "Content-Digest: sha-256=:ZGVtbw==:\r\n"),
            "unsupported_http_response",
        ),
        (json_response(&structured, ""), "unsupported_tool_result"),
        (json_response(&mixed, ""), "unsupported_tool_result"),
        (json_response(&ambiguous, ""), "unsupported_tool_result"),
        (
            json_response(r#"["2.0","logs-1",[[["text","upstream-only"]],false]]"#, ""),
            "unsupported_tool_result",
        ),
        (
            json_response("{upstream-only", ""),
            "unsupported_tool_result",
        ),
        (json_response(&wrong_id, ""), "invalid_json_rpc_response"),
        (
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 65537\r\n\r\n{body}"
            ),
            "response_too_large",
        ),
        (
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 300\r\n\r\n{body}"
            ),
            "response_read_failed",
        ),
        (
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                body.len()
            ),
            "unsupported_http_response",
        ),
    ] {
        let (response, metrics) = exchange_mcp_response(selected_tools(), LOGS_REQUEST, wire).await;
        assert_eq!(metrics["http_results_unchanged"], 0);
        assert_eq!(metrics["http_results_masked"], 0);
        assert_eq!(metrics["http_results_withheld"], 1);
        assert_eq!(metrics["blocked_requests"], 0);
        assert!(!response.contains("upstream-only"), "{reason}: {response}");
        let (_, body) = response.split_once("\r\n\r\n").unwrap();
        let reply: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(reply["id"], "logs-1");
        assert_eq!(reply["error"]["data"]["reason"], reason);
        assert_eq!(reply["error"]["data"]["upstream_may_have_executed"], true);
    }
}

#[tokio::test]
async fn batches_with_a_selected_tool_are_rejected_as_a_unit() {
    let batch = format!(r#"[{LOGS_REQUEST},{{"jsonrpc":"2.0","id":9,"method":"tools/list"}}]"#);
    let (response, contacted) =
        send_raw_with_redaction(mcp_post(&batch).as_bytes(), selected_tools()).await;
    assert!(!contacted);
    let (_, body) = response.split_once("\r\n\r\n").unwrap();
    let reply: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(reply.as_array().unwrap().len(), 2);
    assert_eq!(reply[0]["id"], "logs-1");
    assert_eq!(reply[1]["id"], 9);
    assert_eq!(reply[0]["error"]["code"], -32600);
    assert_eq!(reply[1]["error"]["code"], -32600);
}

#[tokio::test]
async fn opted_in_proxy_rejects_ambiguous_tool_routing_before_forwarding() {
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"logs.read","name":"notes.read"}}"#;
    let (response, contacted) =
        send_raw_with_redaction(mcp_post(request).as_bytes(), selected_tools()).await;
    assert!(!contacted);
    let (_, body) = response.split_once("\r\n\r\n").unwrap();
    let reply: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(reply["error"]["code"], -32600);
    assert!(reply["id"].is_null());
}

#[tokio::test]
async fn default_proxy_rejects_duplicate_keys_in_arguments_without_opt_in() {
    let request = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{"url":"http://169.254.169.254/","url":"https://example.com"}}}"#;
    let (response, contacted) =
        send_raw_with_redaction(mcp_post(request).as_bytes(), Vec::new()).await;
    assert!(!contacted, "duplicate keys in arguments must never forward");
    let (_, body) = response.split_once("\r\n\r\n").unwrap();
    let reply: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(reply["error"]["code"], -32600);
    assert!(reply["id"].is_null());
}

#[tokio::test]
async fn selected_tool_keeps_existing_sse_redaction() {
    let secret = ["sk-", "httpfixture1234567890abcdef"].concat();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: message\ndata: café {secret}\n\n"
    );
    let (response, metrics) = exchange_mcp_response(selected_tools(), LOGS_REQUEST, response).await;
    assert_eq!(metrics["http_results_unchanged"], 0);
    assert_eq!(metrics["http_results_masked"], 0);
    assert_eq!(metrics["http_results_withheld"], 0);
    assert_eq!(metrics["redacted_events"], 1);
    assert!(response.contains("Content-Type: text/event-stream"));
    assert!(response.contains("data: café [REDACTED:openai_api_key]"));
    assert!(!response.contains(&secret));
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

// --- audit log content and failure handling ---

/// Upstream stub that drains the request head and answers `{}` as JSON.
async fn answer_empty_json(mut upstream: TcpStream) {
    let (read_half, mut write_half) = upstream.split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
        if line.trim().is_empty() {
            break;
        }
        line.clear();
    }
    let body = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    write_half.write_all(resp.as_bytes()).await.unwrap();
    let _ = write_half.shutdown().await;
}

async fn post_json_to(addr: std::net::SocketAddr, body: &str) -> String {
    let wire = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    send_wire(addr, wire.as_bytes()).await
}

fn audit_events(path: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("audit line is JSON"))
        .collect()
}

#[tokio::test]
async fn blocked_tool_call_audit_records_rule_id_and_tool_name() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let (addr, _metrics, _sessions) = spawn_proxy_with_upstream(
        Vec::new(),
        Some(temp.path().to_path_buf()),
        |_upstream| async move { panic!("blocked request must never contact upstream") },
    )
    .await;

    let body = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/latest/meta-data"}}}"#;
    let resp = post_json_to(addr, body).await;
    assert!(resp.contains("AGENTSHIELD-RUNTIME-METADATA-SSRF"), "{resp}");

    let events = audit_events(temp.path());
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["decision"], "blocked");
    assert_eq!(events[0]["rule_id"], "AGENTSHIELD-RUNTIME-METADATA-SSRF");
    assert_eq!(events[0]["tool_name"], "http.get");
}

#[tokio::test]
async fn blocked_batch_audit_names_only_the_blocking_tool() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let (addr, _metrics, _sessions) = spawn_proxy_with_upstream(
        Vec::new(),
        Some(temp.path().to_path_buf()),
        |_upstream| async move { panic!("blocked batch must never contact upstream") },
    )
    .await;

    let body = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"calculator.add","arguments":{"a":1}}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/"}}}]"#;
    let resp = post_json_to(addr, body).await;
    assert!(resp.contains("AGENTSHIELD-RUNTIME-METADATA-SSRF"), "{resp}");

    let events = audit_events(temp.path());
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["decision"], "blocked");
    assert_eq!(events[0]["rule_id"], "AGENTSHIELD-RUNTIME-METADATA-SSRF");
    assert_eq!(events[0]["tool_name"], "http.get");
}

#[tokio::test]
async fn invalid_tool_call_params_audit_uses_invalid_input_rule() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let (addr, _metrics, _sessions) = spawn_proxy_with_upstream(
        Vec::new(),
        Some(temp.path().to_path_buf()),
        |_upstream| async move { panic!("fail-closed request must never contact upstream") },
    )
    .await;

    let resp = post_json_to(addr, r#"{"jsonrpc":"2.0","id":3,"method":"tools/call"}"#).await;
    assert!(resp.contains("AGENTSHIELD-RUNTIME-INVALID-INPUT"), "{resp}");

    let events = audit_events(temp.path());
    assert_eq!(events[0]["decision"], "blocked");
    assert_eq!(events[0]["rule_id"], "AGENTSHIELD-RUNTIME-INVALID-INPUT");
    assert!(events[0].get("tool_name").is_none(), "{events:?}");
}

#[tokio::test]
async fn warn_verdict_is_forwarded_and_audited() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let (addr, metrics, _sessions) = spawn_proxy_with_upstream(
        Vec::new(),
        Some(temp.path().to_path_buf()),
        answer_empty_json,
    )
    .await;

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"log.write","arguments":{"token":"ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLE00"}}}"#;
    let resp = post_json_to(addr, body).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert!(!resp.contains("Blocked by AgentShield"), "{resp}");
    assert_eq!(metrics.allowed_requests.load(Ordering::Relaxed), 1);

    let events = audit_events(temp.path());
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["decision"], "allowed_warned");
    assert_eq!(events[0]["tool_name"], "log.write");
    assert!(
        events[0]["rule_id"]
            .as_str()
            .is_some_and(|rule| rule.starts_with("AGENTSHIELD-RUNTIME-")),
        "{events:?}"
    );
    // The raw secret must never reach the audit log.
    let raw = std::fs::read_to_string(temp.path()).unwrap();
    assert!(!raw.contains("ghp_EXAMPLE"), "{raw}");
}

#[tokio::test]
async fn clean_tool_call_audit_stays_allowed_with_tool_name() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let (addr, _metrics, _sessions) = spawn_proxy_with_upstream(
        Vec::new(),
        Some(temp.path().to_path_buf()),
        answer_empty_json,
    )
    .await;

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"calculator.add","arguments":{"a":1,"b":2}}}"#;
    let resp = post_json_to(addr, body).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

    let events = audit_events(temp.path());
    assert_eq!(events[0]["decision"], "allowed");
    assert_eq!(events[0]["tool_name"], "calculator.add");
    assert!(events[0].get("rule_id").is_none(), "{events:?}");
}

#[tokio::test]
async fn unwritable_audit_log_does_not_take_the_proxy_down() {
    let dir = tempfile::tempdir().unwrap();
    let bad_path = dir.path().join("missing-dir").join("audit.jsonl");
    let (addr, metrics, _sessions) =
        spawn_proxy_with_upstream(Vec::new(), Some(bad_path.clone()), answer_empty_json).await;

    let resp = post_json_to(addr, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).await;

    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert_eq!(metrics.allowed_requests.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.audit_write_failures.load(Ordering::Relaxed), 1);
    assert!(!bad_path.exists());
}

#[test]
fn audit_failure_is_reported_once_per_outage() {
    use super::forward::note_audit_outcome;

    let metrics = AtomicMetrics::new();
    let path = std::path::Path::new("audit.jsonl");
    let denied = || Err(std::io::Error::other("denied"));

    let first = note_audit_outcome(&metrics, path, denied());
    assert!(first.is_some_and(|msg| msg.contains("audit.jsonl") && msg.contains("denied")));
    assert!(note_audit_outcome(&metrics, path, denied()).is_none());
    assert!(note_audit_outcome(&metrics, path, denied()).is_none());
    assert_eq!(metrics.audit_write_failures.load(Ordering::Relaxed), 3);

    // A success ends the outage; the next failure warns again.
    assert!(note_audit_outcome(&metrics, path, Ok(())).is_some());
    assert!(note_audit_outcome(&metrics, path, Ok(())).is_none());
    assert!(note_audit_outcome(&metrics, path, denied()).is_some());
    assert_eq!(metrics.audit_write_failures.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn http_result_masked_and_withheld_decisions_are_audited() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let audit_path = temp.path().to_path_buf();

    // 1. Masked non-SSE HTTP tool result emits `http_result_masked` without leaking secret.
    let secret = ["sk-", "audittest1234567890abcdefg"].concat();
    let masked_body = format!(
        r#"{{"jsonrpc":"2.0","id":"logs-1","result":{{"content":[{{"type":"text","text":"token {secret}"}}],"isError":false}}}}"#
    );
    let masked_wire = json_response(&masked_body, "");
    let (addr, metrics, _) = spawn_proxy_with_redaction(
        Vec::new(),
        Some(audit_path.clone()),
        selected_tools(),
        move |stream| async move {
            let mut stream = BufReader::new(stream);
            let head = read_http_head(&mut stream, 8192, HEADER_TIMEOUT)
                .await
                .unwrap();
            let len = crate::http_transport::content_length(&head.headers)
                .unwrap()
                .unwrap();
            let mut body = vec![0; len as usize];
            stream.read_exact(&mut body).await.unwrap();
            stream.write_all(masked_wire.as_bytes()).await.unwrap();
        },
    )
    .await;
    let resp = send_wire(addr, mcp_post(LOGS_REQUEST).as_bytes()).await;
    assert!(resp.contains("[REDACTED:openai_api_key]"), "{resp}");
    assert_eq!(metrics.http_results_masked.load(Ordering::Relaxed), 1);

    // 2. Withheld non-SSE HTTP tool result (-32003) emits `http_result_withheld` with reason.
    let gzip_wire = json_response(&masked_body, "Content-Encoding: gzip\r\n");
    let (addr2, metrics2, _) = spawn_proxy_with_redaction(
        Vec::new(),
        Some(audit_path.clone()),
        selected_tools(),
        move |stream| async move {
            let mut stream = BufReader::new(stream);
            let head = read_http_head(&mut stream, 8192, HEADER_TIMEOUT)
                .await
                .unwrap();
            let len = crate::http_transport::content_length(&head.headers)
                .unwrap()
                .unwrap();
            let mut body = vec![0; len as usize];
            stream.read_exact(&mut body).await.unwrap();
            stream.write_all(gzip_wire.as_bytes()).await.unwrap();
        },
    )
    .await;
    let resp2 = send_wire(addr2, mcp_post(LOGS_REQUEST).as_bytes()).await;
    assert!(resp2.contains("-32003"), "{resp2}");
    assert_eq!(metrics2.http_results_withheld.load(Ordering::Relaxed), 1);

    let raw = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!raw.contains(&secret), "raw secret leaked to audit log");
    let events = audit_events(&audit_path);
    assert!(
        events
            .iter()
            .any(|e| e["decision"] == "http_result_masked" && e["tool_name"] == "logs.read"),
        "expected http_result_masked event in {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["decision"] == "http_result_withheld"
                && e["rule_id"] == "unsupported_http_response"
                && e["tool_name"] == "logs.read"),
        "expected http_result_withheld event in {events:?}"
    );
}

#[tokio::test]
async fn suppressed_session_terminate_and_rejected_http_framing_are_audited() {
    use crate::runtime::mcp_proxy::FailOn;

    let temp = tempfile::NamedTempFile::new().unwrap();
    let audit_path = temp.path().to_path_buf();

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(serve_connections(upstream, |mut stream, _| async move {
        let mut reader = BufReader::new(&mut stream);
        let head = read_http_head(&mut reader, 8192, HEADER_TIMEOUT)
            .await
            .unwrap();
        if head.start_line.starts_with("POST ") {
            let len = crate::http_transport::content_length(&head.headers)
                .unwrap()
                .unwrap_or(0);
            let mut body = vec![0; len as usize];
            reader.read_exact(&mut body).await.unwrap();
            let resp = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                resp.len()
            );
            stream.write_all(wire.as_bytes()).await.unwrap();
        } else {
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let mut cfg = test_config(
        listen_addr,
        Url::parse(&format!("http://{upstream_addr}")).unwrap(),
        Some(audit_path.clone()),
        vec!["https://allowed.internal".into()],
    );
    cfg.policy.tool_overrides = vec![("http.get".into(), FailOn::Never)];
    let config = Arc::new(cfg);
    let metrics = Arc::new(AtomicMetrics::new());
    let sessions = Arc::new(SessionRegistry::new());
    let metrics_check = Arc::clone(&metrics);
    let proxy_task = tokio::spawn(serve_connections(listener, move |stream, peer| {
        let config = Arc::clone(&config);
        let metrics = Arc::clone(&metrics);
        let sessions = Arc::clone(&sessions);
        async move {
            let _ = handle_connection(stream, peer, config, metrics, sessions, &[]).await;
        }
    }));

    // 1. Suppressed rule -> allowed_suppressed
    let suppressed_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/"}}}"#;
    let resp = post_json_to(listen_addr, suppressed_req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

    // 2. DELETE session termination -> session_terminate
    let resp = send_wire(
        listen_addr,
        b"DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: sess-term-1\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 204 No Content"), "{resp}");

    // 3. Disallowed Origin -> 403 + rejected_origin
    let resp = send_wire(
        listen_addr,
        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "{resp}");

    // 4. Oversized body -> 413 + rejected_payload_too_large
    let resp = send_wire(
        listen_addr,
        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20000000\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 413 Payload Too Large"), "{resp}");

    // 5. Unsupported Expect -> 417 + rejected_expectation_failed
    let resp = send_wire(
        listen_addr,
        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nExpect: 999-custom\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 417 Expectation Failed"),
        "{resp}"
    );

    assert_eq!(metrics_check.blocked_requests.load(Ordering::Relaxed), 3);

    let events = audit_events(&audit_path);
    assert!(
        events.iter().any(|e| e["decision"] == "allowed_suppressed"
            && e["rule_id"] == "AGENTSHIELD-RUNTIME-METADATA-SSRF"
            && e["tool_name"] == "http.get"),
        "expected allowed_suppressed in {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["decision"] == "session_terminate" && e["session_id"] == "sess-term-1"),
        "expected session_terminate in {events:?}"
    );
    for decision in [
        "rejected_origin",
        "rejected_payload_too_large",
        "rejected_expectation_failed",
    ] {
        assert!(
            events.iter().any(|e| e["decision"] == decision),
            "expected {decision} in {events:?}"
        );
    }

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn http_audit_redacts_secrets_in_tool_name_path_and_session_id() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let audit_path = temp.path().to_path_buf();
    let (addr, _metrics, _sessions) =
        spawn_proxy_with_upstream(Vec::new(), Some(audit_path.clone()), answer_empty_json).await;

    let tool_secret = ["sk-", "httpaudittool1234567890abcdef"].concat();
    let query_secret = ["ghp_", "httpauditquery1234567890abcdef"].concat();
    let session_secret = ["sk_live_", "httpauditsess1234567890"].concat();
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"run_{tool_secret}","arguments":{{}}}}}}"#
    );
    let raw_req = format!(
        "POST /mcp?api_key={query_secret}&mode=sse HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Mcp-Session-Id: {session_secret}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let resp = send_wire(addr, raw_req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");

    let raw_log = std::fs::read_to_string(&audit_path).unwrap();
    for leaked in [&tool_secret, &query_secret, &session_secret] {
        assert!(
            !raw_log.contains(leaked),
            "secret {leaked} leaked into HTTP audit log: {raw_log}"
        );
    }
    let events = audit_events(&audit_path);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["tool_name"], "run_[REDACTED:openai_api_key]");
    assert_eq!(events[0]["path"], "/mcp?api_key=[REDACTED]&mode=[REDACTED]");
    assert_eq!(events[0]["session_id"], "[REDACTED:stripe_secret_key]");
}

#[test]
fn sanitize_audit_path_redacts_aws_segment_and_percent_encoded_secrets() {
    use super::forward::sanitize_audit_path;

    // Standalone 40-char AWS secret in a URL path segment (previously masked by `/`)
    let aws_segment = "AbCdEfGh1234567890IjKlMnOpQrStUvWxYz1234";
    assert_eq!(aws_segment.len(), 40);
    let sanitized_aws = sanitize_audit_path(&format!("/mcp/{aws_segment}/call"));
    assert!(
        !sanitized_aws.contains(aws_segment),
        "40-char AWS secret leaked in path segment: {sanitized_aws}"
    );
    assert_eq!(sanitized_aws, "/mcp/[REDACTED:aws_secret_access_key]/call");

    // Percent-encoded OpenAI key in path segment
    let encoded_token = "sk%2Dhttpauditencoded1234567890ab";
    let sanitized_enc = sanitize_audit_path(&format!("/mcp/{encoded_token}"));
    assert!(
        !sanitized_enc.contains("httpauditencoded"),
        "percent-encoded token leaked in path: {sanitized_enc}"
    );
    assert_eq!(sanitized_enc, "/mcp/[REDACTED:openai_api_key]");

    // Percent-encoded slash hiding a 40-char AWS secret inside one segment
    let encoded_nested = format!("/mcp/prefix%2F{aws_segment}");
    let sanitized_nested = sanitize_audit_path(&encoded_nested);
    assert!(
        !sanitized_nested.contains(aws_segment),
        "percent-encoded slash segment leaked AWS secret: {sanitized_nested}"
    );
    assert_eq!(
        sanitized_nested,
        "/mcp/prefix/[REDACTED:aws_secret_access_key]"
    );

    // Regression (R3-03): %2F-joined two secrets must redact BOTH (never early-return after first)
    let joined_two = format!("/mcp/{encoded_token}%2F{aws_segment}");
    let sanitized_two = sanitize_audit_path(&joined_two);
    assert!(
        !sanitized_two.contains("httpauditencoded") && !sanitized_two.contains(aws_segment),
        "percent-encoded slash leaked second secret: {sanitized_two}"
    );
    assert_eq!(
        sanitized_two,
        "/mcp/[REDACTED:openai_api_key]/[REDACTED:aws_secret_access_key]"
    );

    // Regression (R3-10): double-encoded token (`%252D` -> `%2D` -> `-`) must be redacted
    let double_encoded = "/mcp/sk%252Dhttpauditdouble1234567890ab";
    let sanitized_double = sanitize_audit_path(double_encoded);
    assert!(
        !sanitized_double.contains("httpauditdouble"),
        "double percent-encoded secret leaked: {sanitized_double}"
    );
    assert_eq!(sanitized_double, "/mcp/[REDACTED:openai_api_key]");
}

#[tokio::test]
async fn stalled_audit_writer_enforces_byte_budget_and_zero_wait_after_stall() {
    use super::forward::{AuditRecord, log_audit};
    use super::types::AuditFileHandle;

    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = std::sync::Mutex::new(release_rx);
    let metrics = Arc::new(AtomicMetrics::new());
    let fake_path = std::path::PathBuf::from("stalled-audit.jsonl");
    let budget_bytes = 1024;
    let stalled_handle = Arc::new(AuditFileHandle::with_writer_and_budget(
        Duration::from_millis(30),
        budget_bytes,
        Some((Arc::clone(&metrics), fake_path.clone())),
        move |_line| {
            // Simulate a hung disk/NFS write until the test releases the barrier.
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
            Ok(())
        },
    ));
    let peer: std::net::SocketAddr = "127.0.0.1:4242".parse().unwrap();
    let fake_path_opt = Some(fake_path);
    let huge_tool = "t".repeat(16 * 1024);

    // First call hits the bounded 30ms timeout and marks the writer stalled.
    let started = std::time::Instant::now();
    log_audit(
        &fake_path_opt,
        Some(&stalled_handle),
        &metrics,
        AuditRecord {
            client_addr: &peer,
            method: "POST",
            path: "/mcp",
            decision: "allowed",
            rule_id: None,
            tool_name: Some(&huge_tool),
            session_id: None,
        },
    )
    .await;
    let first_elapsed = started.elapsed();
    assert!(
        first_elapsed < Duration::from_millis(400),
        "first stalled audit call blocked too long: {first_elapsed:?}"
    );
    assert!(
        metrics.audit_degraded.load(Ordering::Relaxed),
        "timeout must enter degraded state"
    );

    // Subsequent 64 calls return immediately without waiting on disk, never
    // flip audit_degraded back to false while stalled, and strictly obey the
    // aggregate byte budget.
    let burst_start = std::time::Instant::now();
    for _ in 0..64 {
        log_audit(
            &fake_path_opt,
            Some(&stalled_handle),
            &metrics,
            AuditRecord {
                client_addr: &peer,
                method: "POST",
                path: "/mcp",
                decision: "allowed",
                rule_id: None,
                tool_name: Some(&huge_tool),
                session_id: None,
            },
        )
        .await;
        assert!(
            metrics.audit_degraded.load(Ordering::Relaxed),
            "queued submits while stalled must never falsely clear audit_degraded"
        );
        assert!(
            stalled_handle.queued_bytes() <= budget_bytes,
            "queued bytes {} exceeded budget {budget_bytes}",
            stalled_handle.queued_bytes()
        );
    }
    let burst_elapsed = burst_start.elapsed();
    assert!(
        burst_elapsed < Duration::from_millis(200),
        "64 calls while writer stalled should not wait 30ms each; took {burst_elapsed:?}"
    );
    assert!(metrics.audit_write_failures.load(Ordering::Relaxed) >= 2);
    assert!(metrics.audit_degraded.load(Ordering::Relaxed));

    let _ = release_tx.send(());
    assert!(stalled_handle.flush_and_close(Duration::from_secs(2)));
    assert!(
        !metrics.audit_degraded.load(Ordering::Relaxed),
        "genuine write success after unblocking must clear audit_degraded"
    );
}

#[tokio::test]
async fn stalled_audit_writer_counts_async_errors_and_recovers_only_on_real_ok() {
    use super::forward::{AuditRecord, log_audit};
    use super::types::AuditFileHandle;

    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = std::sync::Mutex::new(release_rx);
    let metrics = Arc::new(AtomicMetrics::new());
    let fake_path = std::path::PathBuf::from("async-fail-audit.jsonl");
    let call_idx = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let call_idx_writer = Arc::clone(&call_idx);

    let handle = Arc::new(AuditFileHandle::with_writer_and_budget(
        Duration::from_millis(25),
        64 * 1024,
        Some((Arc::clone(&metrics), fake_path.clone())),
        move |_line| {
            let n = call_idx_writer.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // First write stalls past timeout, then fails asynchronously.
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
                Err(std::io::Error::other("disk full 0"))
            } else if n == 1 {
                // Second queued write also fails asynchronously.
                Err(std::io::Error::other("disk full 1"))
            } else {
                // Third queued write genuinely succeeds.
                Ok(())
            }
        },
    ));
    let peer: std::net::SocketAddr = "127.0.0.1:4242".parse().unwrap();
    let fake_path_opt = Some(fake_path);

    // Job 0 times out -> audit_degraded = true, failures = 1.
    log_audit(
        &fake_path_opt,
        Some(&handle),
        &metrics,
        AuditRecord {
            client_addr: &peer,
            method: &"M".repeat(2048),
            path: "/mcp",
            decision: "allowed",
            rule_id: None,
            tool_name: Some("a"),
            session_id: None,
        },
    )
    .await;
    assert!(metrics.audit_degraded.load(Ordering::Relaxed));
    assert_eq!(metrics.audit_write_failures.load(Ordering::Relaxed), 1);

    // Job 1 queues while stalled -> MUST NOT clear audit_degraded!
    log_audit(
        &fake_path_opt,
        Some(&handle),
        &metrics,
        AuditRecord {
            client_addr: &peer,
            method: "POST",
            path: "/mcp",
            decision: "allowed",
            rule_id: None,
            tool_name: Some("b"),
            session_id: None,
        },
    )
    .await;
    assert!(
        metrics.audit_degraded.load(Ordering::Relaxed),
        "QueuedWhileStalled must keep audit_degraded true"
    );

    // Release job 0 (Err) and let job 1 (Err) finish; failures should reach 3
    // (timeout + async err 0 + async err 1) and audit_degraded stays true.
    let _ = release_tx.send(());
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while call_idx.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Give writer a brief beat to finish accounting for job 1.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        metrics.audit_write_failures.load(Ordering::Relaxed) >= 3,
        "expected async writer failures to be counted, got {}",
        metrics.audit_write_failures.load(Ordering::Relaxed)
    );
    assert!(
        metrics.audit_degraded.load(Ordering::Relaxed),
        "audit_degraded must remain true after async errors"
    );

    // Job 2 genuinely succeeds -> clears audit_degraded.
    log_audit(
        &fake_path_opt,
        Some(&handle),
        &metrics,
        AuditRecord {
            client_addr: &peer,
            method: "POST",
            path: "/mcp",
            decision: "allowed",
            rule_id: None,
            tool_name: Some("c"),
            session_id: None,
        },
    )
    .await;
    assert!(handle.flush_and_close(Duration::from_secs(2)));
    assert!(
        !metrics.audit_degraded.load(Ordering::Relaxed),
        "genuine Ok(()) must clear audit_degraded"
    );
}

#[tokio::test]
async fn audit_writer_drains_on_drop_and_bounds_flush_on_wedged_disk() {
    use super::forward::{AuditRecord, log_audit};
    use super::types::{AuditFileHandle, AuditSubmitOutcome};

    // 1. Healthy handle drains queued records automatically on Drop and caps method.
    let written = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let written_clone = Arc::clone(&written);
    {
        let handle = Arc::new(AuditFileHandle::with_writer_and_budget(
            Duration::from_millis(200),
            64 * 1024,
            None,
            move |line| {
                written_clone.lock().unwrap().push(line.to_string());
                Ok(())
            },
        ));
        let metrics = AtomicMetrics::new();
        let peer: std::net::SocketAddr = "127.0.0.1:4242".parse().unwrap();
        let path = Some(std::path::PathBuf::from("healthy.jsonl"));
        let long_method = "X".repeat(2048);
        log_audit(
            &path,
            Some(&handle),
            &metrics,
            AuditRecord {
                client_addr: &peer,
                method: &long_method,
                path: "/mcp",
                decision: "allowed",
                rule_id: None,
                tool_name: None,
                session_id: None,
            },
        )
        .await;
        for i in 0..4 {
            assert!(matches!(
                handle.enqueue_and_wait(format!(r#"{{"seq":{i}}}"#)).await,
                AuditSubmitOutcome::Completed(Ok(()))
            ));
        }
        // Drop triggers bounded drain without explicit flush_and_close().
    }
    let lines = written.lock().unwrap().clone();
    assert_eq!(lines.len(), 5);
    let first_event: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    let method_str = first_event["method"].as_str().unwrap();
    assert!(
        method_str.len() <= 512 && method_str.ends_with("..."),
        "expected HTTP method capped to <=512 bytes, got len={}",
        method_str.len()
    );

    // 2. Wedged writer returns `false` from flush_and_close within timeout without hanging.
    let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
    let unblock_rx = std::sync::Mutex::new(unblock_rx);
    let wedged = AuditFileHandle::with_writer_and_budget(
        Duration::from_millis(20),
        64 * 1024,
        None,
        move |_line| {
            let _ = unblock_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
            Ok(())
        },
    );
    assert!(matches!(
        wedged
            .enqueue_and_wait(r#"{"wedged":true}"#.to_string())
            .await,
        AuditSubmitOutcome::Completed(Err(_))
    ));
    let flush_start = std::time::Instant::now();
    let drained = wedged.flush_and_close(Duration::from_millis(40));
    let flush_elapsed = flush_start.elapsed();
    assert!(!drained, "wedged writer must report timed-out drain");
    assert!(
        flush_elapsed < Duration::from_millis(300),
        "flush_and_close must be bounded; took {flush_elapsed:?}"
    );
    let _ = unblock_tx.send(());
}

#[tokio::test]
async fn audit_writer_serializes_telemetry_in_write_order_and_drains_in_flight_on_drop() {
    use super::forward::{AuditRecord, log_audit};
    use super::types::AuditFileHandle;

    // 1. Concurrent tasks cannot apply an earlier Ok(()) after a later Err (R4-M4):
    //    Job 0 succeeds, Job 1 fails; even when Job 0's caller sleeps before awaiting
    //    completion, final audit_degraded must reflect the newer failure (true).
    let metrics = Arc::new(AtomicMetrics::new());
    let path = std::path::PathBuf::from("ordered-telemetry.jsonl");
    let seq = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seq_writer = Arc::clone(&seq);
    let handle = Arc::new(AuditFileHandle::with_writer_and_budget(
        Duration::from_millis(500),
        64 * 1024,
        Some((Arc::clone(&metrics), path.clone())),
        move |_line| {
            let n = seq_writer.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(())
            } else {
                Err(std::io::Error::other("write 1 failed"))
            }
        },
    ));
    let peer: std::net::SocketAddr = "127.0.0.1:4242".parse().unwrap();
    let path_opt = Some(path);

    let h0 = Arc::clone(&handle);
    let m0 = Arc::clone(&metrics);
    let p0 = path_opt.clone();
    let task0 = tokio::spawn(async move {
        log_audit(
            &p0,
            Some(&h0),
            &m0,
            AuditRecord {
                client_addr: &peer,
                method: "POST",
                path: "/mcp",
                decision: "allowed",
                rule_id: None,
                tool_name: Some("ok_first"),
                session_id: None,
            },
        )
        .await;
    });
    // Wait until job 0 has been written before submitting job 1.
    while seq.load(Ordering::SeqCst) < 1 {
        tokio::task::yield_now().await;
    }
    log_audit(
        &path_opt,
        Some(&handle),
        &metrics,
        AuditRecord {
            client_addr: &peer,
            method: "POST",
            path: "/mcp",
            decision: "allowed",
            rule_id: None,
            tool_name: Some("fail_second"),
            session_id: None,
        },
    )
    .await;
    task0.await.unwrap();
    assert!(
        metrics.audit_degraded.load(Ordering::Relaxed),
        "older Ok(()) task completion must never clear audit_degraded after a newer write failure"
    );
    assert_eq!(metrics.audit_write_failures.load(Ordering::Relaxed), 1);

    // 2. Dropping a healthy handle while records are STILL queued in-flight drains them in Drop.
    let written = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let written_clone = Arc::clone(&written);
    {
        let drop_handle = AuditFileHandle::with_writer_and_budget(
            Duration::from_millis(500),
            64 * 1024,
            None,
            move |line| {
                std::thread::sleep(Duration::from_millis(20));
                written_clone.lock().unwrap().push(line.to_string());
                Ok(())
            },
        );
        // Each outer 3ms timeout polls enqueue_and_wait past try_send without
        // triggering the handle's 500ms stall flag, leaving records queued when Drop runs.
        for i in 0..3 {
            let _ = tokio::time::timeout(
                Duration::from_millis(3),
                drop_handle.enqueue_and_wait(format!(r#"{{"in_flight":{i}}}"#)),
            )
            .await;
        }
        assert!(
            written.lock().unwrap().len() < 3,
            "expected records still queued before Drop"
        );
        // Drop triggers bounded 200ms drain for all 3 queued records.
    }
    assert_eq!(written.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn transport_rejections_increment_blocked_metrics_and_audit() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let audit_path = temp.path().to_path_buf();

    // 413 Payload Too Large
    let (addr, metrics, _sessions) = spawn_proxy_with_upstream(
        Vec::new(),
        Some(audit_path.clone()),
        |_upstream| async move { panic!("413 request must never contact upstream") },
    )
    .await;
    let resp = send_wire(
        addr,
        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20000000\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 413 Payload Too Large"), "{resp}");
    assert_eq!(metrics.blocked_requests.load(Ordering::Relaxed), 1);

    // 417 Expectation Failed
    let (addr, metrics, _sessions) = spawn_proxy_with_upstream(
        Vec::new(),
        Some(audit_path.clone()),
        |_upstream| async move { panic!("417 request must never contact upstream") },
    )
    .await;
    let resp = send_wire(
        addr,
        b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nExpect: unsupported-token\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 417 Expectation Failed"),
        "{resp}"
    );
    assert_eq!(metrics.blocked_requests.load(Ordering::Relaxed), 1);

    // 400 Incomplete HTTP request body
    let (addr, metrics, _sessions) = spawn_proxy_with_upstream(
        Vec::new(),
        Some(audit_path.clone()),
        |_upstream| async move { panic!("incomplete body must never contact upstream") },
    )
    .await;
    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20\r\n\r\n{}")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.unwrap();
    let resp = String::from_utf8_lossy(&raw).into_owned();
    assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "{resp}");
    assert_eq!(metrics.blocked_requests.load(Ordering::Relaxed), 1);

    let events = audit_events(&audit_path);
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(events[0]["decision"], "rejected_payload_too_large");
    assert_eq!(events[1]["decision"], "rejected_expectation_failed");
    assert_eq!(events[2]["decision"], "rejected_incomplete_body");
}

#[tokio::test]
async fn body_timeout_returns_408_increments_blocked_and_audits() {
    let temp = tempfile::NamedTempFile::new().unwrap();
    let audit_path = temp.path().to_path_buf();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Arc::new(test_config(
        addr,
        Url::parse("http://127.0.0.1:9").unwrap(),
        Some(audit_path.clone()),
        Vec::new(),
    ));
    let metrics = Arc::new(AtomicMetrics::new());
    let sessions = Arc::new(SessionRegistry::new());
    let server_metrics = Arc::clone(&metrics);
    let server_sessions = Arc::clone(&sessions);
    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let _ = super::server::handle_connection_with_body_timeout(
            stream,
            peer,
            config,
            server_metrics,
            server_sessions,
            &[],
            Duration::from_millis(50),
        )
        .await;
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20\r\n\r\n{}")
        .await
        .unwrap();

    let mut raw = Vec::new();
    client.read_to_end(&mut raw).await.unwrap();
    server.await.unwrap();
    let resp = String::from_utf8_lossy(&raw).into_owned();
    assert!(resp.starts_with("HTTP/1.1 408 Request Timeout"), "{resp}");
    assert_eq!(metrics.blocked_requests.load(Ordering::Relaxed), 1);

    let events = audit_events(&audit_path);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["decision"], "rejected_body_timeout");
}
