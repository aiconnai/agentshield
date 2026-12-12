#![cfg(all(feature = "runtime-guard", feature = "runtime"))]

//! Characterize the current text-only boundary over the public HTTP proxy.
use std::time::Duration;

use agentshield::runtime::mcp_proxy_http::{
    HttpSseProxyConfig, run_http_sse_proxy_with_response_redaction,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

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

async fn exchange(body: &str, tool: &str) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let config = HttpSseProxyConfig {
        listen_addr: addr,
        target_url: format!("http://{}", upstream.local_addr().unwrap())
            .parse()
            .unwrap(),
        policy: Default::default(),
        audit_log: None,
        allowed_origins: vec![],
    };
    let guard = run_http_sse_proxy_with_response_redaction(config, vec!["read".into()]);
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
        result = guard => panic!("Guard exited: {result:?}"),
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
