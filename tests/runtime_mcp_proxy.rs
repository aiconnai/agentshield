#![cfg(feature = "runtime-guard")]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn run_mcp_proxy(input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .args(["guard", "--mcp-proxy"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentshield guard --mcp-proxy");
    child
        .stdin
        .as_mut()
        .expect("child stdin")
        .write_all(input)
        .expect("write proxy stdin");
    child.wait_with_output().expect("wait for proxy output")
}

fn run_mcp_proxy_transport(input: &[u8]) -> Output {
    run_mcp_proxy_transport_with_server(input, &fixture_path("tests/fixtures/fake_mcp_server.py"))
}

fn fixture_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn run_mcp_proxy_transport_with_server(input: &[u8], server: &Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .arg("guard")
        .arg("--mcp-proxy")
        .arg("--")
        .arg(python_command())
        .arg("-u")
        .arg(server)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentshield guard --mcp-proxy server");
    child
        .stdin
        .as_mut()
        .expect("child stdin")
        .write_all(input)
        .expect("write proxy stdin");
    child.wait_with_output().expect("wait for proxy output")
}

#[cfg(windows)]
fn python_command() -> &'static str {
    "python"
}

#[cfg(not(windows))]
fn python_command() -> &'static str {
    "python3"
}

#[test]
fn mcp_proxy_forwards_pass_through_and_benign_blocks_ssrf() {
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"calc.add","arguments":{"a":1}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}"#,
        "\n"
    );
    let output = run_mcp_proxy(input.as_bytes());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "one response per request: {stdout}");

    let l1: serde_json::Value = serde_json::from_str(lines[0]).expect("line 1 is JSON");
    assert!(l1.get("forward").is_some(), "tools/list should forward");

    let l2: serde_json::Value = serde_json::from_str(lines[1]).expect("line 2 is JSON");
    assert!(
        l2.get("forward").is_some(),
        "benign tool call should forward"
    );

    let l3: serde_json::Value = serde_json::from_str(lines[2]).expect("line 3 is JSON");
    assert_eq!(l3["error"]["code"], -32001, "ssrf call should block");
    assert_eq!(l3["id"], 3);
    assert_eq!(
        l3["error"]["data"]["rule_id"],
        "AGENTSHIELD-RUNTIME-METADATA-SSRF"
    );
    assert!(!lines[2].contains("169.254.169.254"));
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn mcp_proxy_fails_closed_on_malformed_line() {
    let output = run_mcp_proxy(b"not json{\n");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line: serde_json::Value =
        serde_json::from_str(stdout.lines().next().expect("one line")).expect("line is JSON");
    assert_eq!(line["error"]["code"], -32001);
    assert_eq!(
        line["error"]["data"]["rule_id"],
        "AGENTSHIELD-RUNTIME-INVALID-INPUT"
    );
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn mcp_proxy_transport_forwards_allowed_and_blocks_ssrf_at_the_server() {
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"calc.add","arguments":{"a":1}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}"#,
        "\n"
    );
    let output = run_mcp_proxy_transport(input.as_bytes());
    let stdout = String::from_utf8_lossy(&output.stdout);

    let responses: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("each line is JSON"))
        .collect();

    let served: Vec<i64> = responses
        .iter()
        .filter(|response| {
            response
                .get("result")
                .and_then(|result| result.get("served"))
                .is_some()
        })
        .filter_map(|response| response["id"].as_i64())
        .collect();
    assert!(
        served.contains(&1),
        "tools/list should reach the server: {stdout}"
    );
    assert!(
        served.contains(&2),
        "allowed tool call should reach the server: {stdout}"
    );

    let blocked: Vec<&serde_json::Value> = responses
        .iter()
        .filter(|response| response.get("error").is_some())
        .collect();
    assert_eq!(blocked.len(), 1, "exactly one block expected: {stdout}");
    assert_eq!(blocked[0]["id"], 3);
    assert_eq!(blocked[0]["error"]["code"], -32001);
    assert!(
        !served.contains(&3),
        "blocked call must NOT reach the server"
    );
    assert!(!stdout.contains("169.254.169.254"));
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn mcp_proxy_transport_propagates_downstream_exit_code_when_no_call_blocked() {
    let input = concat!(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, "\n");

    let output = run_mcp_proxy_transport_with_server(
        input.as_bytes(),
        &fixture_path("tests/fixtures/fake_mcp_exit_server.py"),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let response: serde_json::Value =
        serde_json::from_str(stdout.lines().next().expect("one response")).expect("valid JSON");

    assert_eq!(response["result"]["served"], "tools/list");
    assert_eq!(output.status.code(), Some(7));
}

fn run_transport_with_stdin_held_open(server_script: &str) -> Output {
    let input = concat!(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, "\n");
    run_with_open_stdin_and_request(server_script, input.as_bytes())
}

fn run_with_open_stdin_and_request(server_script: &str, input: &[u8]) -> Output {
    use std::time::{Duration, Instant};

    let mut child = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .current_dir(fixture_path("tests/fixtures"))
        .args([
            "guard",
            "--mcp-proxy",
            "--",
            python_command(),
            "-c",
            server_script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn MCP proxy");
    let mut client_stdin = child.stdin.take().unwrap();
    client_stdin.write_all(input).unwrap();

    let deadline = Instant::now() + Duration::from_secs(4);
    while child.try_wait().expect("poll proxy exit").is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("MCP proxy did not exit with client stdin still open");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().expect("read final proxy output");
    drop(client_stdin);
    output
}

#[test]
fn bridge_masks_multiline_json_without_changing_the_response_envelope() {
    let output = run_with_open_stdin_and_request(
        r#"
import json, sys
req = json.loads(sys.stdin.readline())
sample = "café 🧪\npassword=TEST-ONLY-stdio\nfin\r\n"
content = [{"type": "text", "text": sample}, {"type": "text", "text": "unchanged"}]
print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"content": content}}))
"#,
        b"{\"jsonrpc\":\"2.0\",\"id\":\"run-42\",\"method\":\"tools/call\",\"params\":{\"name\":\"read_sample\",\"arguments\":{}}}\n",
    );
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1);
    assert!(stdout.ends_with('\n'));
    assert!(!stdout.contains("TEST-ONLY"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("TEST-ONLY"));
    let reply: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        reply,
        serde_json::json!({
            "jsonrpc": "2.0", "id": "run-42",
            "result": {"content": [
                {"type":"text", "text":"café 🧪\npassword=[REDACTED:generic_secret]\nfin\r\n"},
                {"type":"text", "text":"unchanged"}
            ]}
        })
    );
}

#[test]
fn downstream_exit_reaches_client_without_waiting_for_stdin() {
    let output = run_transport_with_stdin_held_open(
        r#"
import json, sys
request = json.loads(sys.stdin.readline())
print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": {}}), flush=True)
sys.exit(7)
"#,
    );
    assert_eq!(output.status.code(), Some(7), "{:?}", output);
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["id"], 1);
}

#[test]
fn request_in_progress_gets_a_downstream_unavailable_response_when_child_exits() {
    let input = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{{\"description\":\"{}\"}}}}\n",
        "x".repeat(900_000)
    );
    let output = run_with_open_stdin_and_request(
        "import sys, time; time.sleep(1.0); sys.exit(7)",
        input.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(7), "{:?}", output);
    let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["id"], 1);
    assert_eq!(reply["error"]["code"], -32002);
}

#[test]
fn downstream_stdout_eof_closes_child_stdin_and_reaches_client() {
    let output = run_transport_with_stdin_held_open(
        r#"
import os, sys, time
sys.stdin.readline()
fd = sys.stdout.fileno()
sys.stdout = None
os.close(fd)
sys.stdin.read()
time.sleep(0.75)
sys.exit(7)
"#,
    );
    assert_eq!(output.status.code(), Some(7), "{:?}", output);
    assert!(output.stdout.is_empty());
}

#[test]
fn final_output_backpressure_is_reported_as_incomplete() {
    let output = run_transport_with_stdin_held_open(
        r#"
import json, sys
request = json.loads(sys.stdin.readline())
# Emit one bounded (< 1 MiB) line large enough to fill the OS stdout pipe buffer
# after the child finishes writing and exits, exercising STDOUT_DRAIN_TIMEOUT.
print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": "x" * 900_000}), flush=True)
"#,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("downstream MCP output was incomplete"),
        "{stderr}"
    );
}

#[test]
fn oversized_downstream_stdout_line_is_rejected_fail_closed() {
    let output = run_transport_with_stdin_held_open(
        r#"
import json, sys
request = json.loads(sys.stdin.readline())
print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": "x" * 1_200_000}), flush=True)
"#,
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("exceeded 1048576 byte"),
        "expected per-line cap error, got: {stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "oversized unredacted line must not be forwarded to stdout"
    );
}

#[test]
fn mcp_proxy_transport_fails_closed_when_downstream_does_not_exit_after_eof() {
    let input = concat!(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, "\n");

    let output = run_mcp_proxy_transport_with_server(
        input.as_bytes(),
        &fixture_path("tests/fixtures/fake_mcp_hanging_server.py"),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(3));
    assert!(
        stderr.contains("downstream MCP server did not exit before timeout"),
        "stderr: {stderr}"
    );
}

#[test]
fn mcp_proxy_transport_fails_closed_when_server_missing() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .args([
            "guard",
            "--mcp-proxy",
            "--",
            "definitely-not-a-real-binary-xyz",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .ok();
    let output = child.wait_with_output().expect("wait");
    assert_eq!(output.status.code(), Some(3), "missing server fails closed");
}

#[test]
fn mcp_proxy_rejects_batch_hiding_a_blocked_tool_call() {
    let input = concat!(
        r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}]"#,
        "\n"
    );
    let output = run_mcp_proxy(input.as_bytes());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "one batch response: {stdout}");
    let response: serde_json::Value = serde_json::from_str(lines[0]).expect("JSON");
    let responses = response.as_array().expect("batch response array");
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(
        responses[0]["error"]["data"]["rule_id"],
        "AGENTSHIELD-RUNTIME-BATCH-REJECTED"
    );
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(
        responses[1]["error"]["data"]["rule_id"],
        "AGENTSHIELD-RUNTIME-METADATA-SSRF"
    );
    assert!(!stdout.contains("169.254.169.254"));
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn mcp_proxy_transport_never_forwards_a_batch_with_a_blocked_member() {
    let input = concat!(
        r#"[{"jsonrpc":"2.0","id":10,"method":"tools/list"},{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"http.get","arguments":{"url":"http://169.254.169.254/"}}}]"#,
        "\n",
        r#"[{"jsonrpc":"2.0","id":20,"method":"tools/list"},{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"calc.add","arguments":{"a":1}}}]"#,
        "\n"
    );
    let output = run_mcp_proxy_transport(input.as_bytes());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let batches: Vec<Vec<serde_json::Value>> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line)
                .expect("each line is JSON")
                .as_array()
                .expect("batch response")
                .clone()
        })
        .collect();
    assert_eq!(batches.len(), 2, "{stdout}");

    let served: Vec<i64> = batches
        .iter()
        .flatten()
        .filter(|response| response.get("result").is_some())
        .filter_map(|response| response["id"].as_i64())
        .collect();
    assert_eq!(served.len(), 2, "only the benign batch is served: {stdout}");
    assert!(served.contains(&20) && served.contains(&21));

    let rejected: Vec<i64> = batches
        .iter()
        .flatten()
        .filter(|response| response.get("error").is_some())
        .filter_map(|response| response["id"].as_i64())
        .collect();
    assert_eq!(rejected.len(), 2, "{stdout}");
    assert!(rejected.contains(&10) && rejected.contains(&11));
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn mcp_proxy_stdio_audit_log_records_decisions_without_leaking_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("stdio-audit.jsonl");

    let secret = ["ghp_", "STDIOAUDITTEST01234567890000"].concat();
    let input = format!(
        concat!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"calc.add","arguments":{{"a":1}}}}}}"#,
            "\n",
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"log.write","arguments":{{"token":"{}"}}}}}}"#,
            "\n",
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"http.get","arguments":{{"url":"http://169.254.169.254/"}}}}}}"#,
            "\n",
        ),
        secret
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .args(["guard", "--mcp-proxy", "--audit-log"])
        .arg(&audit_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentshield guard --mcp-proxy --audit-log");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(3));

    let raw = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!raw.contains(&secret), "secret leaked to stdio audit log");
    let events: Vec<serde_json::Value> = raw
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(events[0]["transport"], "stdio");
    assert_eq!(events[0]["decision"], "allowed");
    assert_eq!(events[0]["tool_name"], "calc.add");
    assert_eq!(events[1]["decision"], "allowed_warned");
    assert_eq!(events[1]["tool_name"], "log.write");
    assert_eq!(events[2]["decision"], "blocked");
    assert_eq!(events[2]["rule_id"], "AGENTSHIELD-RUNTIME-METADATA-SSRF");
    assert_eq!(events[2]["tool_name"], "http.get");
}

#[test]
fn guard_stdio_subcommand_runs_line_mode_with_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("stdio-subcommand-audit.jsonl");

    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"calc.add","arguments":{"a":1}}}"#,
        "\n",
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .args(["guard", "stdio", "--audit-log"])
        .arg(&audit_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentshield guard stdio");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let line: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert!(line.get("forward").is_some(), "{line}");
    let audit: serde_json::Value =
        serde_json::from_str(std::fs::read_to_string(&audit_path).unwrap().trim()).unwrap();
    assert_eq!(audit["transport"], "stdio");
    assert_eq!(audit["decision"], "allowed");
}

#[test]
fn mcp_proxy_stdio_audit_log_redacts_secrets_in_tool_names() {
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("stdio-toolname-audit.jsonl");

    let secret = ["sk-", "TOOLNAMESECRET0123456789abcdef"].concat();
    let oversized_tool = format!("long_{}", "a".repeat(1200));
    let input = format!(
        concat!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"fetch_{s}","arguments":{{}}}}}}"#,
            "\n",
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"ssrf_{s}","arguments":{{"url":"http://169.254.169.254/"}}}}}}"#,
            "\n",
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"{big}","arguments":{{}}}}}}"#,
            "\n",
        ),
        s = secret,
        big = oversized_tool
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .args(["guard", "stdio", "--audit-log"])
        .arg(&audit_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentshield guard stdio --audit-log");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(3));

    let raw = std::fs::read_to_string(&audit_path).unwrap();
    assert!(
        !raw.contains(&secret),
        "secret in tool_name leaked to stdio audit log: {raw}"
    );
    let events: Vec<serde_json::Value> = raw
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(events[0]["decision"], "allowed_warned");
    assert_eq!(events[0]["tool_name"], "fetch_[REDACTED:openai_api_key]");
    assert_eq!(events[1]["decision"], "blocked");
    assert_eq!(events[1]["tool_name"], "ssrf_[REDACTED:openai_api_key]");
    let capped_name = events[2]["tool_name"].as_str().unwrap();
    assert!(
        capped_name.len() <= 512 && capped_name.ends_with("..."),
        "expected stdio tool_name capped to <=512 bytes, got len={}",
        capped_name.len()
    );
}
