#![cfg(all(feature = "runtime-guard", feature = "runtime"))]

use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentshield::error::ShieldError;
use agentshield::runtime::ProxyPolicy;
use agentshield::runtime::mcp_proxy_http::{HttpSseProxyConfig, run_http_sse_proxy};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Url;

#[cfg(windows)]
fn python_command() -> &'static str {
    "python"
}

#[cfg(not(windows))]
fn python_command() -> &'static str {
    "python3"
}

fn fixture_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

async fn read_http_request(stream: &mut TcpStream) -> (String, Vec<(String, String)>, Vec<u8>) {
    let (read_half, _) = stream.split();
    let mut reader = BufReader::new(read_half);

    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await.unwrap();
    assert!(n > 0, "unexpected EOF reading upstream request line");

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).await.unwrap();
    }

    (request_line, headers, body)
}

/// Ports tried before giving up on starting a live proxy.
const LIVE_PROXY_PORT_ATTEMPTS: usize = 5;

/// Pick a loopback port for a proxy that binds its own listener.
fn free_loopback_addr() -> SocketAddr {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free loopback port");
    probe.local_addr().expect("probe local_addr")
}

/// True once the listener on `addr` answers `/health` as the AgentShield proxy.
async fn proxy_is_healthy(addr: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect(addr).await else {
        return false;
    };
    if stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .is_err()
    {
        return false;
    }
    let mut raw = Vec::new();
    let read = tokio::time::timeout(Duration::from_millis(250), stream.read_to_end(&mut raw)).await;
    matches!(read, Ok(Ok(_))) && String::from_utf8_lossy(&raw).contains("agentshield-sse")
}

/// Task running a live proxy. It only finishes when the proxy stops.
type ProxyTask = JoinHandle<Result<(), ShieldError>>;

/// Start the proxy on `listen_addr` and wait until it answers `/health`.
/// Returns `None` when the proxy could not bind because another socket still
/// holds the port. Any other startup failure panics, with the proxy's own error
/// when the proxy reported one.
async fn try_spawn_live_proxy(
    listen_addr: SocketAddr,
    target_addr: SocketAddr,
    audit_log: Option<PathBuf>,
    allowed_origins: Vec<String>,
) -> Option<ProxyTask> {
    let config = HttpSseProxyConfig {
        listen_addr,
        target_url: Url::parse(&format!("http://{target_addr}")).expect("valid target URL"),
        policy: ProxyPolicy::default(),
        audit_log,
        allowed_origins,
    };
    let handle = tokio::spawn(run_http_sse_proxy(config));

    for _ in 0..50 {
        // Let the proxy task reach its bind before looking at the port.
        tokio::task::yield_now().await;
        if handle.is_finished() {
            return match handle.await {
                Ok(Err(ShieldError::Io(err))) if err.kind() == ErrorKind::AddrInUse => None,
                Ok(Err(err)) => panic!("proxy exited during startup on {listen_addr}: {err}"),
                Ok(Ok(())) => panic!("proxy on {listen_addr} stopped during startup"),
                Err(err) => panic!("proxy task on {listen_addr} failed during startup: {err}"),
            };
        }
        if proxy_is_healthy(listen_addr).await {
            return Some(handle);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    handle.abort();
    panic!("proxy on {listen_addr} never answered /health");
}

/// `run_http_sse_proxy` binds its own listener, so the port is chosen with a
/// probe socket that is closed first. A child process forked by a parallel test
/// keeps a copy of that probe open until its `exec`: the proxy then fails with
/// `AddrInUse` while the stale probe still accepts connections and resets them
/// when it goes away. Take a new port when the proxy reports the port as taken.
async fn spawn_live_proxy(
    target_addr: SocketAddr,
    audit_log: Option<PathBuf>,
    allowed_origins: Vec<String>,
) -> (SocketAddr, ProxyTask) {
    spawn_live_proxy_on(free_loopback_addr, target_addr, audit_log, allowed_origins).await
}

/// `spawn_live_proxy` with the port choice supplied by the caller.
async fn spawn_live_proxy_on(
    mut next_addr: impl FnMut() -> SocketAddr,
    target_addr: SocketAddr,
    audit_log: Option<PathBuf>,
    allowed_origins: Vec<String>,
) -> (SocketAddr, ProxyTask) {
    for _ in 0..LIVE_PROXY_PORT_ATTEMPTS {
        let listen_addr = next_addr();
        let started = try_spawn_live_proxy(
            listen_addr,
            target_addr,
            audit_log.clone(),
            allowed_origins.clone(),
        )
        .await;
        if let Some(handle) = started {
            return (listen_addr, handle);
        }
    }
    panic!(
        "another socket held every port tried for the proxy ({LIVE_PROXY_PORT_ATTEMPTS} attempts)"
    );
}

async fn send_raw_http(addr: SocketAddr, wire_request: &[u8]) -> (String, String, String) {
    let mut client = TcpStream::connect(addr).await.expect("connect to proxy");
    client
        .write_all(wire_request)
        .await
        .expect("write HTTP request");
    client.flush().await.expect("flush HTTP request");

    let mut raw = Vec::new();
    let (read_half, _) = client.split();
    let mut reader = BufReader::new(read_half);
    reader
        .read_to_end(&mut raw)
        .await
        .expect("read proxy HTTP response to EOF");

    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.to_string(), body.to_string(), text)
}

async fn get_metrics(addr: SocketAddr) -> Value {
    let (head, body, raw) =
        send_raw_http(addr, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "metrics head: {raw}");
    serde_json::from_str(&body).expect("valid /metrics JSON")
}

fn decode_chunked_http_body(raw_body: &str) -> String {
    let mut out = String::new();
    let mut rest = raw_body;
    while let Some((size_line, after_size)) = rest.split_once("\r\n") {
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).expect("valid chunk size hex");
        if size == 0 {
            return out;
        }
        let (chunk, after_chunk) = after_size.split_at(size);
        out.push_str(chunk);
        rest = after_chunk
            .strip_prefix("\r\n")
            .expect("chunk followed by CRLF");
    }
    panic!("missing terminal 0-length chunk in body: {raw_body:?}");
}

#[tokio::test]
async fn claude_code_streamable_http_lifecycle() {
    let secret_post = ["sk-", "claudecompat1234567890abcdef"].concat();
    let secret_get = ["sk-", "claudeguest1234567890abcdef"].concat();
    let secret_post_clone = secret_post.clone();
    let secret_get_clone = secret_get.clone();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_saw_ssrf = Arc::new(AtomicBool::new(false));
    let get_headers = Arc::new(Mutex::new(Vec::<(String, String)>::new()));

    let hits_ref = Arc::clone(&upstream_hits);
    let ssrf_ref = Arc::clone(&upstream_saw_ssrf);
    let get_hdrs_ref = Arc::clone(&get_headers);

    let upstream_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = upstream_listener.accept().await {
            hits_ref.fetch_add(1, Ordering::SeqCst);
            let (req_line, headers, body) = read_http_request(&mut stream).await;
            let body_str = String::from_utf8_lossy(&body);
            if body_str.contains("169.254.169.254") {
                ssrf_ref.store(true, Ordering::SeqCst);
            }

            let resp = if req_line.starts_with("POST /mcp ") {
                let json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                match json.get("method").and_then(Value::as_str) {
                    Some("initialize") => {
                        let resp_body = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"claude-mock","version":"1.0"}}}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: claude-sess-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        )
                    }
                    Some("notifications/initialized") => {
                        "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                    Some("tools/call") => {
                        let sse_payload = format!(
                            "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]}}}}\n\n",
                            secret_post_clone
                        );
                        let mid = sse_payload.len() / 2;
                        let part1 = &sse_payload[..mid];
                        let part2 = &sse_payload[mid..];
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nMcp-Session-Id: claude-sess-1\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                            part1.len(),
                            part1,
                            part2.len(),
                            part2
                        )
                    }
                    _ => {
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                }
            } else if req_line.starts_with("GET /mcp ") {
                *get_hdrs_ref.lock().unwrap() = headers;
                let sse_body = format!(
                    "id: evt-43\nevent: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/token\",\"params\":{{\"key\":\"{}\"}}}}\n\n",
                    secret_get_clone
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse_body}"
                )
            } else if req_line.starts_with("DELETE /mcp ") {
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string()
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            };

            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
        }
    });

    let audit_file = tempfile::NamedTempFile::new().expect("create temp audit log");
    let audit_path = audit_file.path().to_path_buf();
    let (proxy_addr, proxy_task) =
        spawn_live_proxy(upstream_addr, Some(audit_path.clone()), Vec::new()).await;

    // Step 1: POST /mcp initialize (no Origin, Claude Code headers) -> 200 OK + Mcp-Session-Id
    let init_body = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"claude-code","version":"1.0.0"}}}"#;
    let init_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-03-26\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        init_body.len(),
        String::from_utf8_lossy(init_body)
    );
    let (head, body, raw) = send_raw_http(proxy_addr, init_req.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "step 1: {raw}");
    assert!(
        head.to_ascii_lowercase()
            .contains("mcp-session-id: claude-sess-1"),
        "step 1 session header: {head}"
    );
    assert!(body.contains("claude-mock"), "step 1 body: {body}");

    let metrics = get_metrics(proxy_addr).await;
    assert_eq!(
        metrics["active_sessions"], 1,
        "metrics after init: {metrics}"
    );

    // Step 2: POST /mcp notifications/initialized -> 202 Accepted
    let notif_body = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let notif_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: application/json, text/event-stream\r\nMcp-Session-Id: claude-sess-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        notif_body.len(),
        String::from_utf8_lossy(notif_body)
    );
    let (head, _, raw) = send_raw_http(proxy_addr, notif_req.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 202 Accepted"), "step 2: {raw}");

    // Step 3: POST /mcp benign tools/call -> chunked SSE with redacted secret
    let call_body = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"notes.read","arguments":{"topic":"compat"}}}"#;
    let call_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: application/json, text/event-stream\r\nMcp-Session-Id: claude-sess-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        call_body.len(),
        String::from_utf8_lossy(call_body)
    );
    let (head, body, raw) = send_raw_http(proxy_addr, call_req.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "step 3: {raw}");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: text/event-stream"),
        "step 3 content-type: {head}"
    );
    let decoded = decode_chunked_http_body(&body);
    assert!(decoded.contains("event: message"), "step 3 SSE: {decoded}");
    assert!(
        !decoded.contains(&secret_post),
        "secret must be redacted from chunked POST SSE: {decoded}"
    );

    let metrics = get_metrics(proxy_addr).await;
    assert!(
        metrics["redacted_events"].as_u64().unwrap_or(0) >= 1,
        "expected redacted_events >= 1: {metrics}"
    );

    // Step 4: POST /mcp SSRF tools/call -> -32001, upstream NOT contacted, audit logged
    let hits_before_ssrf = upstream_hits.load(Ordering::SeqCst);
    let ssrf_body = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/latest/meta-data"}}}"#;
    let ssrf_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: application/json, text/event-stream\r\nMcp-Session-Id: claude-sess-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        ssrf_body.len(),
        String::from_utf8_lossy(ssrf_body)
    );
    let (head, body, raw) = send_raw_http(proxy_addr, ssrf_req.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "step 4: {raw}");
    let err_json: Value = serde_json::from_str(&body).expect("step 4 JSON-RPC error");
    assert_eq!(err_json["id"], 3);
    assert_eq!(err_json["error"]["code"], -32001);
    assert_eq!(
        err_json["error"]["data"]["rule_id"],
        "AGENTSHIELD-RUNTIME-METADATA-SSRF"
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        hits_before_ssrf,
        "blocked SSRF request must not contact upstream"
    );
    assert!(!upstream_saw_ssrf.load(Ordering::SeqCst));

    let audit_contents = std::fs::read_to_string(&audit_path).expect("read audit log");
    assert!(
        audit_contents.contains(r#""session_id":"claude-sess-1""#),
        "audit log missing session_id: {audit_contents}"
    );
    assert!(
        audit_contents.contains(r#""decision":"blocked""#),
        "audit log missing blocked decision: {audit_contents}"
    );

    // Step 5: GET /mcp with Mcp-Session-Id and Last-Event-ID -> headers forwarded & SSE redacted
    let get_req = b"GET /mcp HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\nMcp-Session-Id: claude-sess-1\r\nLast-Event-ID: evt-42\r\n\r\n";
    let (head, body, raw) = send_raw_http(proxy_addr, get_req).await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "step 5: {raw}");
    assert!(
        !body.contains(&secret_get),
        "secret must be redacted from GET /mcp SSE: {body}"
    );
    let seen_headers = get_headers.lock().unwrap().clone();
    assert!(
        seen_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("mcp-session-id") && v == "claude-sess-1"),
        "upstream missing Mcp-Session-Id: {seen_headers:?}"
    );
    assert!(
        seen_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("last-event-id") && v == "evt-42"),
        "upstream missing Last-Event-ID: {seen_headers:?}"
    );

    // Step 6: DELETE /mcp -> 204 No Content, active_sessions == 0
    let del_req =
        b"DELETE /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: claude-sess-1\r\n\r\n";
    let (head, _, raw) = send_raw_http(proxy_addr, del_req).await;
    assert!(head.starts_with("HTTP/1.1 204 No Content"), "step 6: {raw}");

    let metrics = get_metrics(proxy_addr).await;
    assert_eq!(
        metrics["active_sessions"], 0,
        "metrics after DELETE: {metrics}"
    );

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn cursor_legacy_http_sse_and_origin_guard() {
    let secret = ["ghp_", "cursorcompat1234567890abcdef"].concat();
    let secret_clone = secret.clone();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_saw_forbidden = Arc::new(AtomicBool::new(false));

    let hits_ref = Arc::clone(&upstream_hits);
    let forbidden_ref = Arc::clone(&upstream_saw_forbidden);

    let upstream_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = upstream_listener.accept().await {
            hits_ref.fetch_add(1, Ordering::SeqCst);
            let (req_line, headers, body) = read_http_request(&mut stream).await;
            let body_str = String::from_utf8_lossy(&body);
            if body_str.contains("169.254.169.254")
                || headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("origin") && v.contains("evil.example"))
            {
                forbidden_ref.store(true, Ordering::SeqCst);
            }

            let resp = if req_line.starts_with("GET /sse ") {
                let sse_body = format!(
                    "event: endpoint\ndata: /message?sessionId=cursor-1\n\nevent: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/log\",\"params\":{{\"token\":\"{secret_clone}\"}}}}\n\n"
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse_body}"
                )
            } else if req_line.starts_with("POST /message?sessionId=cursor-1 ") {
                let resp_body = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            };

            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
        }
    });

    let (proxy_addr, proxy_task) = spawn_live_proxy(upstream_addr, None, Vec::new()).await;

    // 1. GET /sse with loopback Origin: http://localhost:5173
    let sse_req = b"GET /sse HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\nOrigin: http://localhost:5173\r\n\r\n";
    let (head, body, raw) = send_raw_http(proxy_addr, sse_req).await;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "cursor GET /sse: {raw}"
    );
    assert!(
        body.contains("event: endpoint\ndata: /message?sessionId=cursor-1"),
        "endpoint event must remain intact: {body}"
    );
    assert!(
        !body.contains(&secret),
        "secret must be redacted from /sse stream: {body}"
    );

    // 2. POST /message?sessionId=cursor-1 benign tools/list with Origin: http://127.0.0.1:5173 -> 200 OK
    let list_body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let list_req = format!(
        "POST /message?sessionId=cursor-1 HTTP/1.1\r\nHost: localhost\r\nOrigin: http://127.0.0.1:5173\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        list_body.len(),
        String::from_utf8_lossy(list_body)
    );
    let (head, body, raw) = send_raw_http(proxy_addr, list_req.as_bytes()).await;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "cursor tools/list: {raw}"
    );
    assert!(body.contains(r#""tools":[]"#), "{body}");

    // 3. POST /message?sessionId=cursor-1 with Origin: https://evil.example -> 403 Forbidden, upstream not contacted
    let hits_before_evil = upstream_hits.load(Ordering::SeqCst);
    let evil_req = format!(
        "POST /message?sessionId=cursor-1 HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        list_body.len(),
        String::from_utf8_lossy(list_body)
    );
    let (head, _, raw) = send_raw_http(proxy_addr, evil_req.as_bytes()).await;
    assert!(
        head.starts_with("HTTP/1.1 403 Forbidden"),
        "evil origin must be rejected: {raw}"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before_evil);

    // 4. POST /message?sessionId=cursor-1 with blocked SSRF tools/call -> -32001, upstream not contacted
    let ssrf_body = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}"#;
    let ssrf_req = format!(
        "POST /message?sessionId=cursor-1 HTTP/1.1\r\nHost: localhost\r\nOrigin: http://127.0.0.1:5173\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        ssrf_body.len(),
        String::from_utf8_lossy(ssrf_body)
    );
    let (head, body, raw) = send_raw_http(proxy_addr, ssrf_req.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "cursor SSRF: {raw}");
    let err_json: Value = serde_json::from_str(&body).expect("JSON-RPC error");
    assert_eq!(err_json["id"], 2);
    assert_eq!(err_json["error"]["code"], -32001);
    assert_eq!(
        err_json["error"]["data"]["rule_id"],
        "AGENTSHIELD-RUNTIME-METADATA-SSRF"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), hits_before_evil);
    assert!(!upstream_saw_forbidden.load(Ordering::SeqCst));

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn vscode_stdio_bridge_and_custom_allowed_origin() {
    // Part A: VS Code stdio bridge via `agentshield guard --mcp-proxy -- python3 -u tests/fixtures/fake_mcp_server.py`
    let server = fixture_path("tests/fixtures/fake_mcp_server.py");
    let stdio_input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"vscode","version":"1.99.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"calc.add","arguments":{"a":1,"b":2}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}"#,
        "\n"
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .arg("guard")
        .arg("--mcp-proxy")
        .arg("--")
        .arg(python_command())
        .arg("-u")
        .arg(&server)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentshield guard --mcp-proxy server");
    child
        .stdin
        .as_mut()
        .expect("child stdin")
        .write_all(stdio_input.as_bytes())
        .expect("write VS Code stdio requests");
    let output = child.wait_with_output().expect("wait for stdio proxy");
    let stdout = String::from_utf8_lossy(&output.stdout);

    let responses: Vec<Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("valid JSON response line"))
        .collect();

    let served: Vec<i64> = responses
        .iter()
        .filter(|resp| resp.get("result").and_then(|r| r.get("served")).is_some())
        .filter_map(|resp| resp["id"].as_i64())
        .collect();
    assert!(
        served.contains(&1),
        "initialize must reach upstream: {stdout}"
    );
    assert!(
        served.contains(&2),
        "tools/list must reach upstream: {stdout}"
    );
    assert!(
        served.contains(&3),
        "allowed tools/call must reach upstream: {stdout}"
    );
    assert!(
        !served.contains(&4),
        "blocked SSRF call must NOT reach upstream: {stdout}"
    );

    let blocked: Vec<&Value> = responses
        .iter()
        .filter(|resp| resp.get("error").is_some())
        .collect();
    assert_eq!(
        blocked.len(),
        1,
        "expected exactly 1 blocked response: {stdout}"
    );
    assert_eq!(blocked[0]["id"], 4);
    assert_eq!(blocked[0]["error"]["code"], -32001);
    assert_eq!(
        blocked[0]["error"]["data"]["rule_id"],
        "AGENTSHIELD-RUNTIME-METADATA-SSRF"
    );
    assert_eq!(output.status.code(), Some(3));

    // Part B: Custom allowed_origins (`https://vscode.dev`) on live Streamable HTTP proxy
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&upstream_hits);

    let upstream_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = upstream_listener.accept().await {
            hits_ref.fetch_add(1, Ordering::SeqCst);
            let (_req_line, _headers, _body) = read_http_request(&mut stream).await;
            let resp_body = r#"{"jsonrpc":"2.0","id":10,"result":{"tools":[]}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
        }
    });

    let (proxy_addr, proxy_task) =
        spawn_live_proxy(upstream_addr, None, vec!["https://vscode.dev".into()]).await;

    let req_body = br#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#;
    let allowed_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://vscode.dev\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        req_body.len(),
        String::from_utf8_lossy(req_body)
    );
    let (head, body, raw) = send_raw_http(proxy_addr, allowed_req.as_bytes()).await;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "https://vscode.dev Origin must be allowed: {raw}"
    );
    assert!(body.contains(r#""tools":[]"#), "{body}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    let evil_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        req_body.len(),
        String::from_utf8_lossy(req_body)
    );
    let (head, _, raw) = send_raw_http(proxy_addr, evil_req.as_bytes()).await;
    assert!(
        head.starts_with("HTTP/1.1 403 Forbidden"),
        "https://evil.example Origin must be blocked: {raw}"
    );
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        1,
        "blocked Origin must not contact upstream"
    );

    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn live_proxy_helper_rejects_a_port_held_by_another_listener() {
    // Stands in for a probe socket that a forked child process keeps open.
    let stale = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stale listener");
    let stale_addr = stale.local_addr().expect("stale local_addr");
    // A valid target that is never contacted: the proxy must fail on its own port.
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("bind upstream listener");
    let upstream_addr = upstream.local_addr().expect("upstream local_addr");

    let started = try_spawn_live_proxy(stale_addr, upstream_addr, None, Vec::new()).await;
    assert!(
        started.is_none(),
        "a listener that is not the proxy must not be reported as a ready proxy"
    );
    drop(stale);
}

#[tokio::test]
async fn live_proxy_health_check_rejects_a_listener_that_is_not_the_proxy() {
    // Completes the TCP handshake from its backlog but never answers, like a stale probe.
    let stale = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stale listener");
    let stale_addr = stale.local_addr().expect("stale local_addr");

    assert!(
        !proxy_is_healthy(stale_addr).await,
        "only an AgentShield /health answer counts as ready"
    );
    drop(stale);
}

#[tokio::test]
async fn live_proxy_helper_moves_to_a_new_port_when_the_first_is_held() {
    // Stands in for a probe socket that a forked child process keeps open.
    let stale = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stale listener");
    let stale_addr = stale.local_addr().expect("stale local_addr");
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("bind upstream listener");
    let upstream_addr = upstream.local_addr().expect("upstream local_addr");

    let mut first_choice = Some(stale_addr);
    let (proxy_addr, proxy_task) = spawn_live_proxy_on(
        move || first_choice.take().unwrap_or_else(free_loopback_addr),
        upstream_addr,
        None,
        Vec::new(),
    )
    .await;

    assert_ne!(
        proxy_addr, stale_addr,
        "the proxy must not be reported on the held port"
    );
    // The helper already saw this port answer; a slow runner gets a few more tries.
    let mut probes = 0;
    while !proxy_is_healthy(proxy_addr).await {
        probes += 1;
        assert!(
            probes < 10,
            "the proxy must answer on the port the helper returns"
        );
    }
    proxy_task.abort();
    drop(stale);
}

#[tokio::test]
#[should_panic(expected = "Configuration error")]
async fn live_proxy_helper_reports_a_startup_failure_that_is_not_a_held_port() {
    // Port 0 is rejected as an upstream target before the proxy binds anything.
    let rejected_target = SocketAddr::from(([127, 0, 0, 1], 0));
    let _ = try_spawn_live_proxy(free_loopback_addr(), rejected_target, None, Vec::new()).await;
}
