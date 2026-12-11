#![cfg(all(feature = "runtime-guard", feature = "runtime"))]

//! Exercise the CLI, its TOML policy and a real HTTP hop in both directions.
use std::net::SocketAddr;
use std::process::{Child, Command};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const VERSION: &str = "2025-11-25";

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn read_message(stream: &mut TcpStream) -> (String, Option<String>, Value) {
    let mut reader = BufReader::new(stream);
    let mut start = String::new();
    reader.read_line(&mut start).await.unwrap();
    let mut length = None;
    let mut session = None;
    let mut json_type = false;
    loop {
        let mut line = String::new();
        assert_ne!(reader.read_line(&mut line).await.unwrap(), 0, "{start}");
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = Some(value.trim().parse::<usize>().unwrap()),
            "mcp-session-id" => session = Some(value.trim().to_owned()),
            "content-type" => json_type = value.trim().starts_with("application/json"),
            _ => {}
        }
    }
    let mut bytes = vec![0; length.expect("Content-Length")];
    reader.read_exact(&mut bytes).await.unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        assert!(json_type, "expected non-SSE JSON");
        serde_json::from_slice(&bytes).unwrap()
    };
    (start, session, body)
}

async fn post(addr: SocketAddr, session: Option<&str>, request: Value) -> (Option<String>, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let headers = session.map_or_else(String::new, |id| {
        format!("Mcp-Session-Id: {id}\r\nMCP-Protocol-Version: {VERSION}\r\n")
    });
    let body = request.to_string();
    let wire = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json, text/event-stream\r\n\
         Content-Type: application/json\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(wire.as_bytes()).await.unwrap();
    let (status, sid, response) = read_message(&mut stream).await;
    if let Some(id) = request.get("id") {
        assert!(status.starts_with("HTTP/1.1 200 "), "{status} {response}");
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(&response["id"], id);
        assert!(response.get("error").is_none(), "{response}");
    } else {
        assert!(status.starts_with("HTTP/1.1 202 "), "{status}");
        assert!(response.is_null());
    }
    (sid, response["result"].clone())
}

fn sample(session: &str, masked: bool) -> String {
    let value = if masked {
        "[REDACTED:generic_secret]".to_owned()
    } else {
        format!("TEST-ONLY-{session}")
    };
    format!("café {session}\npassword={value}\n")
}

async fn chain(addr: SocketAddr, tool: &str, masked: bool) {
    let (session, init) = post(addr, None, json!({
        "jsonrpc":"2.0", "id":1, "method":"initialize",
        "params":{"protocolVersion":VERSION,"capabilities":{},"clientInfo":{"name":tool,"version":"1"}}
    })).await;
    assert_eq!(init["protocolVersion"], VERSION);
    let session = session.expect("initialize must return the session ID");
    assert_eq!(session, format!("session-{tool}"));
    let sid = Some(session.as_str());
    post(
        addr,
        sid,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;

    let (_, first) = post(
        addr,
        sid,
        json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":tool,"arguments":{}}
        }),
    )
    .await;
    let text = first["content"][0]["text"].as_str().unwrap();
    assert_eq!(text, sample(&session, masked));

    // Pass the actual client-visible text, including Unicode and trailing newline.
    let (_, second) = post(
        addr,
        sid,
        json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"verify_echo","arguments":{"text":text}}
        }),
    )
    .await;
    assert_eq!(second["content"][0]["text"], "VERIFIED");
}

fn content(text: &str) -> Value {
    json!({"content":[{"type":"text","text":text}]})
}

async fn upstream(listener: TcpListener, enabled: bool) {
    // Both clients reuse the same JSON-RPC IDs. Hold both requests at each
    // step before responding in reverse arrival order to force overlap.
    for step in 0..4 {
        let mut replies = Vec::new();
        let mut pending =
            std::collections::HashSet::from(["session-read_sample", "session-read_other"]);
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (start, sid, request) = read_message(&mut stream).await;
            assert_eq!(start, "POST /mcp HTTP/1.1\r\n");
            assert_eq!(request["jsonrpc"], "2.0");
            if step != 0 {
                let session = sid.as_deref().expect("missing MCP session");
                assert!(
                    pending.remove(session),
                    "duplicate or unknown session: {session}"
                );
            }
            let params = &request["params"];
            let mut headers = String::new();
            let result = match step {
                0 => {
                    assert_eq!(request["method"], "initialize");
                    assert!(sid.is_none());
                    let tool = params["clientInfo"]["name"].as_str().unwrap();
                    headers = format!("Mcp-Session-Id: session-{tool}\r\n");
                    json!({"protocolVersion":VERSION,"capabilities":{"tools":{}},"serverInfo":{"name":"pilot","version":"1"}})
                }
                1 => {
                    assert_eq!(request["method"], "notifications/initialized");
                    assert!(request.get("id").is_none());
                    Value::Null
                }
                2 => {
                    assert_eq!(request["method"], "tools/call");
                    let tool = params["name"].as_str().unwrap();
                    let session = sid.unwrap();
                    assert_eq!(session, format!("session-{tool}"));
                    content(&sample(&session, false))
                }
                _ => {
                    assert_eq!(request["method"], "tools/call");
                    assert_eq!(params["name"], "verify_echo");
                    let session = sid.unwrap();
                    let masked = enabled && session == "session-read_sample";
                    assert_eq!(params["arguments"]["text"], sample(&session, masked));
                    content("VERIFIED")
                }
            };
            let wire = if step == 1 {
                "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n".to_owned()
            } else {
                let body = json!({"jsonrpc":"2.0","id":request["id"],"result":result}).to_string();
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            };
            replies.push((stream, wire));
        }
        while let Some((mut stream, wire)) = replies.pop() {
            stream.write_all(wire.as_bytes()).await.unwrap();
        }
    }
}

async fn run_pilot(enabled: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("guard.toml");
    let policy = if enabled {
        "[runtime.proxy]\nredact_http_response_tools = ['read_sample']\n"
    } else {
        "[runtime.proxy]\n"
    };
    std::fs::write(&config, policy).unwrap();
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
            ])
            .arg(config)
            .spawn()
            .unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(15), async {
        while TcpStream::connect(addr).await.is_err() {
            assert_eq!(guard.0.try_wait().unwrap(), None, "Guard exited at startup");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::join!(
            upstream(listener, enabled),
            chain(addr, "read_sample", enabled),
            chain(addr, "read_other", false)
        );
    })
    .await
    .expect("Guard startup or concurrent MCP chains timed out");
}

#[tokio::test]
async fn streamable_http_chains_original_text_by_default() {
    run_pilot(false).await;
}

#[tokio::test]
async fn streamable_http_isolates_selected_and_unselected_chains() {
    run_pilot(true).await;
}
