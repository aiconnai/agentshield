#![cfg(all(feature = "runtime-guard", feature = "runtime"))]

//! Exercise the CLI, its TOML policy and a real HTTP hop in both directions.
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const VERSION: &str = "2025-11-25";

/// Ports tried before giving up on starting the Guard.
const GUARD_PORT_ATTEMPTS: usize = 5;

/// How long one Guard process may take to answer `/health`.
const GUARD_READY_TIMEOUT: Duration = Duration::from_secs(15);

/// True while one test of this binary holds a [`Startup`] turn.
static STARTING: AtomicBool = AtomicBool::new(false);

/// The turn of one test to bind listeners and spawn its Guard.
///
/// The Guard binds its own listener, so its port is chosen with a probe socket
/// that is closed first. Until the Guard has bound that port, a parallel test
/// can be handed the same port by its own bind on port 0, and a child process
/// it forks keeps a copy of the probe open until its `exec`. Tests therefore
/// take turns from their first bind until their Guard answers.
struct Startup;

impl Startup {
    async fn begin() -> Self {
        while STARTING.swap(true, Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        Self
    }
}

impl Drop for Startup {
    fn drop(&mut self) {
        STARTING.store(false, Ordering::Release);
    }
}

struct Guard(Child);

impl Guard {
    /// What the process wrote to stderr. Blocks until the process has exited.
    fn stderr(&mut self) -> String {
        let mut raw = Vec::new();
        if let Some(mut pipe) = self.0.stderr.take() {
            let _ = pipe.read_to_end(&mut raw);
        }
        String::from_utf8_lossy(&raw).into_owned()
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        // Stderr is piped to explain a startup exit: show the rest with a failing test.
        eprint!("{}", self.stderr());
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

/// Pick a loopback port for a Guard process, which binds its own listener.
fn free_loopback_addr() -> SocketAddr {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free loopback port");
    probe.local_addr().expect("probe local_addr")
}

/// How this platform words a bind on a taken port, as the Guard reports it.
fn addr_in_use_text() -> String {
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("bind held loopback port");
    let taken = held.local_addr().expect("held local_addr");
    std::net::TcpListener::bind(taken)
        .expect_err("a held port must not bind twice")
        .to_string()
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

/// Start `agentshield guard` on `listen`. Returns `None` when the process finds
/// the port taken. Any other exit at startup fails the test.
async fn try_spawn_guard(
    listen: SocketAddr,
    target: SocketAddr,
    dir: &Path,
    config: &Path,
) -> Option<Guard> {
    let mut guard = Guard(
        Command::new(env!("CARGO_BIN_EXE_agentshield"))
            .current_dir(dir)
            .args([
                "guard",
                "--listen",
                &listen.to_string(),
                "--target",
                &format!("http://{target}"),
                "--config",
            ])
            .arg(config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let ready = tokio::time::timeout(GUARD_READY_TIMEOUT, async {
        loop {
            if let Some(status) = guard.0.try_wait().unwrap() {
                let stderr = guard.stderr();
                assert!(
                    stderr.contains(&addr_in_use_text()),
                    "Guard exited at startup ({status}): {stderr}"
                );
                return false;
            }
            if guard_is_healthy(listen, target).await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("Guard did not answer /health on {listen}"));
    ready.then_some(guard)
}

/// Start the Guard on the first candidate port that it does not find taken.
/// Call it while holding a [`Startup`] turn. The turn keeps the other tests of
/// this binary away from the port; trying the next candidate covers a port
/// that something else took after the probe socket was closed.
async fn spawn_guard_on(
    candidates: impl IntoIterator<Item = SocketAddr>,
    target: SocketAddr,
    dir: &Path,
    config: &Path,
) -> (SocketAddr, Guard) {
    for listen in candidates.into_iter().take(GUARD_PORT_ATTEMPTS) {
        if let Some(guard) = try_spawn_guard(listen, target, dir, config).await {
            return (listen, guard);
        }
    }
    panic!("Guard found its port taken on {GUARD_PORT_ATTEMPTS} loopback ports");
}

async fn run_pilot(enabled: bool) {
    let turn = Startup::begin().await;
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
    tokio::time::timeout(Duration::from_secs(15), async {
        let ports = std::iter::repeat_with(free_loopback_addr);
        let (addr, _guard) = spawn_guard_on(ports, target, dir.path(), &config).await;
        drop(turn);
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

#[tokio::test]
async fn startup_turns_do_not_overlap() {
    let first = Startup::begin().await;
    let second = tokio::time::timeout(Duration::from_millis(50), Startup::begin()).await;
    assert!(
        second.is_err(),
        "a second test must wait while one is starting its Guard"
    );

    drop(first);
    tokio::time::timeout(GUARD_READY_TIMEOUT, Startup::begin())
        .await
        .expect("a finished turn must let the next test start");
}

#[tokio::test]
async fn guard_health_check_rejects_a_listener_that_is_not_the_guard() {
    let turn = Startup::begin().await;
    // Completes the TCP handshake from its backlog but never answers, like a
    // probe socket that a forked child process keeps open.
    let stale = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stale listener");
    let stale_addr = stale.local_addr().expect("stale local_addr");
    let target = free_loopback_addr();
    drop(turn);

    assert!(
        !guard_is_healthy(stale_addr, target).await,
        "only the Guard's own /health answer counts as ready"
    );
    drop(stale);
}

#[tokio::test]
async fn guard_startup_takes_a_new_port_when_the_first_one_is_held() {
    let turn = Startup::begin().await;
    // Stands in for a port that another listener got after the probe was closed.
    let stale = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stale listener");
    let stale_addr = stale.local_addr().expect("stale local_addr");
    // A valid target that is never contacted: `/health` is answered by the Guard itself.
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("bind upstream listener");
    let target = upstream.local_addr().expect("upstream local_addr");
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("guard.toml");
    std::fs::write(&config, "[runtime.proxy]\n").unwrap();

    let ports = std::iter::once(stale_addr).chain(std::iter::repeat_with(free_loopback_addr));
    // Returns only once the Guard has answered `/health` on `addr`.
    let (addr, _guard) = spawn_guard_on(ports, target, dir.path(), &config).await;
    drop(turn);

    assert_ne!(
        addr, stale_addr,
        "a listener that is not the Guard must not be reported as a ready Guard"
    );
    drop(stale);
}

#[tokio::test]
#[should_panic(expected = "Guard exited at startup")]
async fn guard_startup_still_fails_when_the_exit_is_not_about_the_port() {
    let _turn = Startup::begin().await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("guard.toml");
    std::fs::write(&config, "not a table [[\n").unwrap();

    let ports = std::iter::repeat_with(free_loopback_addr);
    spawn_guard_on(ports, free_loopback_addr(), dir.path(), &config).await;
}
