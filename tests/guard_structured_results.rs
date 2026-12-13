#![cfg(all(feature = "runtime-guard", feature = "runtime"))]

//! Characterize the current text-only boundary over the public HTTP proxy.
use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use agentshield::error::ShieldError;
use agentshield::runtime::mcp_proxy_http::{
    HttpSseProxyConfig, run_http_sse_proxy_with_response_redaction,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// Ports tried before giving up on starting the Guard.
const GUARD_PORT_ATTEMPTS: usize = 5;

/// How long one Guard may take to answer `/health`.
const GUARD_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// The Guard as a test drives it: it accepts connections only while it is polled.
type Guard = Pin<Box<dyn Future<Output = Result<(), ShieldError>>>>;

// Whitespace, escaped Unicode and numeric spelling expose accidental reserialization.
const STRUCTURED: &str = r#"{
 "jsonrpc":"2.0", "id":"call-1", "result":{
  "content":[{"type":"text","text":"{\"rows\":[{\"label\":\"café\",\"value\":\"password=TEST-ONLY-123\",\"count\":1.00}]}"}],
  "structuredContent":{"rows":[{"label":"caf\u00e9","value":"password=TEST-ONLY-123","count":1.00}]},
  "isError":false
 }
}
"#;

const MIXED: &str = r#"{
 "jsonrpc":"2.0", "id":"call-1", "result":{"content":[
  {"type":"text","text":"password=TEST-ONLY-123"},
  {"type":"image","mimeType":"image/png","data":"iVBORw0KGgo="}
 ]}
}
"#;

/// Pick a loopback port for the Guard, which binds its own listener.
fn free_loopback_addr() -> SocketAddr {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free loopback port");
    probe.local_addr().expect("probe local_addr")
}

/// True when the Guard ended because its listen port was already bound.
fn found_port_taken(exit: &Result<(), ShieldError>) -> bool {
    matches!(exit, Err(ShieldError::Io(error)) if error.kind() == ErrorKind::AddrInUse)
}

/// True once the listener on `addr` answers `/health` as the Guard for `target`.
async fn guard_is_healthy(addr: SocketAddr, target: SocketAddr) -> bool {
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
    let answer = String::from_utf8_lossy(&raw);
    matches!(read, Ok(Ok(_)))
        && answer.contains("agentshield-sse")
        && answer.contains(&format!("http://{target}/"))
}

/// Start the Guard on `listen`. Returns `None` when it finds the port taken.
/// Any other exit at startup fails the test.
async fn try_start_guard(listen: SocketAddr, target: SocketAddr) -> Option<Guard> {
    let config = HttpSseProxyConfig {
        listen_addr: listen,
        target_url: format!("http://{target}").parse().unwrap(),
        policy: Default::default(),
        audit_log: None,
        allowed_origins: vec![],
    };
    let mut guard: Guard = Box::pin(run_http_sse_proxy_with_response_redaction(
        config,
        vec!["read".into()],
    ));
    let healthy = async {
        while !guard_is_healthy(listen, target).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let exit = tokio::time::timeout(GUARD_READY_TIMEOUT, async {
        tokio::select! {
            // The Guard goes first: a port it finds taken on its first poll is
            // never contacted, so whoever holds it sees no stray connection.
            biased;
            exit = &mut guard => Some(exit),
            () = healthy => None,
        }
    })
    .await
    .unwrap_or_else(|_| panic!("Guard did not answer /health on {listen}"));
    match exit {
        None => Some(guard),
        Some(exit) if found_port_taken(&exit) => None,
        Some(exit) => panic!("Guard exited: {exit:?}"),
    }
}

/// Start the Guard on the first candidate port that it does not find taken.
///
/// The Guard binds its own listener, so its port is chosen with a probe socket
/// that is closed first. Until the Guard has bound that port, anything else
/// can take it, such as the bind on port 0 of a parallel test. The Guard then
/// reports the port as taken and the next candidate is tried.
async fn start_guard_on(
    candidates: impl IntoIterator<Item = SocketAddr>,
    target: SocketAddr,
) -> (SocketAddr, Guard) {
    for listen in candidates.into_iter().take(GUARD_PORT_ATTEMPTS) {
        if let Some(guard) = try_start_guard(listen, target).await {
            return (listen, guard);
        }
    }
    panic!("Guard found its port taken on {GUARD_PORT_ATTEMPTS} loopback ports");
}

async fn exchange(body: &str, tool: &str) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = upstream.local_addr().unwrap();
    let ports = std::iter::repeat_with(free_loopback_addr);
    let (addr, mut guard) = start_guard_on(ports, target).await;
    let request = json!({"jsonrpc":"2.0","id":"call-1","method":"tools/call","params":{"name":tool,"arguments":{}}}).to_string();
    let client = async {
        let mut stream = loop {
            if let Ok(stream) = TcpStream::connect(addr).await {
                break stream;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let wire = format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n\r\n{request}",
            request.len()
        );
        stream.write_all(wire.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    };
    let server = async {
        let (stream, _) = upstream.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        let mut received = vec![0; request.len()];
        reader.read_exact(&mut received).await.unwrap();
        assert_eq!(received, request.as_bytes());
        let wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nETag: \"original\"\r\n\r\n{body}",
            body.len()
        );
        reader.get_mut().write_all(wire.as_bytes()).await.unwrap();
    };
    let response = tokio::select! {
        result = &mut guard => panic!("Guard exited: {result:?}"),
        (response, ()) = async { tokio::join!(client, server) } => response,
    };
    let (head, actual) = response.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "));
    assert!(
        head.lines()
            .any(|line| line == format!("Content-Length: {}", actual.len()))
    );
    if tool == "read" {
        assert!(!response.contains("TEST-ONLY"));
        assert!(!head.contains("original"));
        assert_eq!(
            serde_json::from_str::<Value>(actual).unwrap(),
            json!({
                "jsonrpc":"2.0","id":"call-1","error":{
                    "code":-32003,
                    "message":"AgentShield withheld the result. The upstream tool may already have executed.",
                    "data":{"reason":"unsupported_tool_result","upstream_may_have_executed":true}
                }
            })
        );
    } else {
        assert_eq!(actual.as_bytes(), body.as_bytes());
        assert!(head.contains("ETag: \"original\""));
    }
}

async fn check_selection(body: &str) {
    serde_json::from_str::<Value>(body).unwrap();
    for tool in ["read", "read_more"] {
        tokio::time::timeout(Duration::from_secs(10), exchange(body, tool))
            .await
            .expect("HTTP exchange timed out");
    }
}

#[tokio::test]
async fn structured_result_with_text_mirror_is_withheld_only_when_selected() {
    check_selection(STRUCTURED).await;
}

#[tokio::test]
async fn mixed_text_and_image_result_is_withheld_only_when_selected() {
    check_selection(MIXED).await;
}

#[tokio::test]
async fn guard_health_check_rejects_a_listener_that_is_not_the_guard() {
    // Completes the TCP handshake from its backlog but never answers.
    let stale = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stale listener");
    let stale_addr = stale.local_addr().expect("stale local_addr");
    let target = free_loopback_addr();

    assert!(
        !guard_is_healthy(stale_addr, target).await,
        "only the Guard's own /health answer counts as ready"
    );
    drop(stale);
}

#[tokio::test]
async fn guard_startup_takes_a_new_port_when_the_first_one_is_held() {
    // Stands in for a port that another listener got after the probe was closed.
    let stale = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stale listener");
    let stale_addr = stale.local_addr().expect("stale local_addr");
    // A valid target that is never contacted: `/health` is answered by the Guard itself.
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("bind upstream listener");
    let target = upstream.local_addr().expect("upstream local_addr");

    let ports = std::iter::once(stale_addr).chain(std::iter::repeat_with(free_loopback_addr));
    // Returns only once the Guard has answered `/health` on `addr`.
    let (addr, _guard) = start_guard_on(ports, target).await;

    assert_ne!(
        addr, stale_addr,
        "a port that the Guard found taken must not be reported as its port"
    );
    stale.set_nonblocking(true).expect("stale set_nonblocking");
    let contacted = stale.accept();
    assert!(
        matches!(&contacted, Err(error) if error.kind() == ErrorKind::WouldBlock),
        "the listener that held the port must not be contacted: {contacted:?}"
    );
}

#[test]
fn only_a_taken_port_sends_the_guard_to_another_port() {
    let taken = Err(ShieldError::Io(ErrorKind::AddrInUse.into()));
    let reset = Err(ShieldError::Io(ErrorKind::ConnectionReset.into()));
    let denied = Err(ShieldError::Io(ErrorKind::PermissionDenied.into()));

    assert!(found_port_taken(&taken));
    assert!(
        !found_port_taken(&reset),
        "a connection reset is a failure, not a taken port"
    );
    assert!(!found_port_taken(&denied));
    assert!(
        !found_port_taken(&Ok(())),
        "a Guard that stopped serving did not find its port taken"
    );
}
