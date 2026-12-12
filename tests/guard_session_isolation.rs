#![cfg(all(feature = "runtime-guard", feature = "runtime"))]

//! Exercise pre-existing MCP sessions through one live Guard process.
use std::net::SocketAddr;
use std::process::{Child, Command};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn read_http(stream: &mut TcpStream, start: &str, sid: Option<&str>) -> Value {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with(start), "{line}");
    let mut length = None;
    let mut sessions = Vec::new();
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().unwrap());
        } else if name.eq_ignore_ascii_case("mcp-session-id") {
            sessions.push(value.trim().to_owned());
        }
    }
    assert_eq!(sessions, sid.into_iter().collect::<Vec<_>>());
    let mut bytes = vec![0; length.unwrap()];
    reader.read_exact(&mut bytes).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// Return both ends with the request already at the upstream and no reply yet.
async fn pending(
    addr: SocketAddr,
    listener: &TcpListener,
    session: &str,
    tool: &str,
) -> (TcpStream, TcpStream) {
    let mut client = TcpStream::connect(addr).await.unwrap();
    let request = json!({"jsonrpc":"2.0","id":"shared","method":"tools/call",
                         "params":{"name":tool,"arguments":{}}});
    let wire = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nMcp-Session-Id: {session}\r\n\
         MCP-Protocol-Version: 2025-11-25\r\nAccept: application/json, text/event-stream\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{request}",
        request.to_string().len()
    );
    client.write_all(wire.as_bytes()).await.unwrap();
    let (mut upstream, _) = listener.accept().await.unwrap();
    assert_eq!(
        read_http(&mut upstream, "POST /mcp HTTP/1.1\r\n", Some(session)).await,
        request
    );
    (client, upstream)
}

fn result(text: &str) -> Value {
    json!({"jsonrpc":"2.0","id":"shared",
           "result":{"content":[{"type":"text","text":text}]}})
}

async fn complete(
    (mut client, mut upstream): (TcpStream, TcpStream),
    body: Value,
    expected: Value,
) {
    let wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.to_string().len()
    );
    upstream.write_all(wire.as_bytes()).await.unwrap();
    assert_eq!(
        read_http(&mut client, "HTTP/1.1 200 ", None).await,
        expected
    );
}

#[tokio::test]
async fn withholding_one_session_does_not_affect_other_calls_with_the_same_string_id() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("guard.toml"),
        "[runtime.proxy]\nredact_http_response_tools = ['read_sample']\n",
    )
    .unwrap();
    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let mut guard = Guard(
        Command::new(env!("CARGO_BIN_EXE_agentshield"))
            .current_dir(dir.path())
            .args([
                "guard",
                "--listen",
                &addr.to_string(),
                "--target",
                &format!("http://{target}"),
                "--config",
                "guard.toml",
            ])
            .spawn()
            .unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(15), async {
        while TcpStream::connect(addr).await.is_err() {
            assert_eq!(guard.0.try_wait().unwrap(), None, "Guard exited at startup");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Force overlap, then observe each completion before releasing the next.
        let masked = pending(addr, &listener, "alpha", "read_sample").await;
        let withheld = pending(addr, &listener, "bravo", "read_sample").await;
        let untouched = pending(addr, &listener, "charlie", "read_other").await;

        let mut unsupported = result("bravo password=TEST-ONLY-BRAVO");
        unsupported["result"]["structuredContent"] = json!({"marker":"bravo"});
        complete(withheld, unsupported, json!({
            "jsonrpc":"2.0","id":"shared","error":{
                "code":-32003,
                "message":"AgentShield withheld the result. The upstream tool may already have executed.",
                "data":{"reason":"unsupported_tool_result","upstream_may_have_executed":true}
            }
        })).await;
        let original = result("charlie\npassword=TEST-ONLY-CHARLIE\n");
        complete(untouched, original.clone(), original).await;
        complete(masked, result("alpha\npassword=TEST-ONLY-ALPHA\n"),
                 result("alpha\npassword=[REDACTED:generic_secret]\n")).await;
    }).await.expect("concurrent Guard sessions timed out");
}
