use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

use crate::runtime::ProxyPolicy;
use crate::runtime::audit_sink::AuditSink;
use crate::runtime::mcp_proxy::{self, AuditedDecision, ProxyDecision, decide_with_audit};

const DOWNSTREAM_UNAVAILABLE_ERROR_CODE: i64 = -32002;
const DOWNSTREAM_EXIT_TIMEOUT: Duration = Duration::from_secs(10);
const STDOUT_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(200);
const SHUTDOWN_POLL_MIN: Duration = Duration::from_millis(5);
const SHUTDOWN_POLL_MAX: Duration = Duration::from_millis(50);

const MAX_STDIO_AUDIT_TOOL_BYTES: usize = 512;
const MAX_SERVER_LINE_BYTES: usize = 1024 * 1024;

fn cap_stdio_audit_field(input: String) -> String {
    if input.len() <= MAX_STDIO_AUDIT_TOOL_BYTES {
        return input;
    }
    let suffix = "...";
    let mut end = MAX_STDIO_AUDIT_TOOL_BYTES.saturating_sub(suffix.len());
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &input[..end])
}

#[derive(Serialize)]
struct StdioAuditEvent<'a> {
    timestamp: String,
    transport: &'static str,
    decision: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_name: Option<&'a str>,
}

fn log_stdio_decision(sink: Option<&AuditSink>, audited: &AuditedDecision) {
    let Some(sink) = sink else {
        return;
    };
    let (decision, rule_id, tool_name): (&str, Option<String>, Option<String>) =
        match &audited.decision {
            ProxyDecision::Block(err) => {
                let mut rule_ids = Vec::new();
                match err {
                    Value::Array(items) => {
                        for item in items {
                            if let Some(id) = item["error"]["data"]["rule_id"].as_str()
                                && id != mcp_proxy::BATCH_REJECTED_RULE_ID
                                && !rule_ids.iter().any(|existing| existing == id)
                            {
                                rule_ids.push(id.to_string());
                            }
                        }
                    }
                    single => {
                        if let Some(id) = single["error"]["data"]["rule_id"].as_str() {
                            rule_ids.push(id.to_string());
                        }
                    }
                }
                let tools = if audited.blocked_tools.is_empty() {
                    &audited.tool_names
                } else {
                    &audited.blocked_tools
                };
                (
                    "blocked",
                    (!rule_ids.is_empty()).then(|| rule_ids.join(",")),
                    (!tools.is_empty()).then(|| tools.join(",")),
                )
            }
            ProxyDecision::ForwardSuppressed { rule_id } => (
                "allowed_suppressed",
                Some(rule_id.clone()),
                (!audited.suppressed_tools.is_empty()).then(|| audited.suppressed_tools.join(",")),
            ),
            ProxyDecision::Forward if !audited.warned_rule_ids.is_empty() => (
                "allowed_warned",
                Some(audited.warned_rule_ids.join(",")),
                (!audited.warned_tools.is_empty()).then(|| audited.warned_tools.join(",")),
            ),
            ProxyDecision::Forward => (
                "allowed",
                None,
                (!audited.tool_names.is_empty()).then(|| audited.tool_names.join(",")),
            ),
        };
    let tool_name = tool_name.map(cap_stdio_audit_field);
    let event = StdioAuditEvent {
        timestamp: jiff::Timestamp::now().to_string(),
        transport: "stdio",
        decision,
        rule_id: rule_id.as_deref(),
        tool_name: tool_name.as_deref(),
    };
    if let Ok(line) = serde_json::to_string(&event) {
        sink.write_json_line(&line);
    }
}

fn log_stdio_invalid_input(sink: Option<&AuditSink>) {
    let Some(sink) = sink else {
        return;
    };
    let event = StdioAuditEvent {
        timestamp: jiff::Timestamp::now().to_string(),
        transport: "stdio",
        decision: "blocked",
        rule_id: Some("AGENTSHIELD-RUNTIME-INVALID-INPUT"),
        tool_name: None,
    };
    if let Ok(line) = serde_json::to_string(&event) {
        sink.write_json_line(&line);
    }
}

enum ReadLine {
    Eof,
    Complete,
    TooLong,
}

impl ReadLine {
    fn parse(self, raw: &[u8]) -> Option<Result<Value, ()>> {
        match self {
            Self::Eof => None,
            Self::TooLong => Some(Err(())),
            Self::Complete => {
                let line = String::from_utf8_lossy(raw);
                let line = line.trim_end_matches(['\n', '\r']);
                if line.trim().is_empty() {
                    return None;
                }
                Some(mcp_proxy::parse_json_no_duplicate_keys(line.as_bytes()).map_err(|_| ()))
            }
        }
    }
}

pub fn run_line_mode(
    policy: &ProxyPolicy,
    max_line_bytes: usize,
    block_exit_code: i32,
) -> std::io::Result<i32> {
    run_line_mode_with_audit(policy, max_line_bytes, block_exit_code, None)
}

/// Like [`run_line_mode`], additionally writing JSONL audit entries to
/// `audit_log` when configured.
pub fn run_line_mode_with_audit(
    policy: &ProxyPolicy,
    max_line_bytes: usize,
    block_exit_code: i32,
    audit_log: Option<&Path>,
) -> std::io::Result<i32> {
    let sink = audit_log.map(|path| AuditSink::new(path.to_path_buf()));
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut blocked_any = false;
    let mut raw = Vec::new();

    loop {
        raw.clear();
        let line = read_input_line(&mut reader, &mut raw, max_line_bytes)?;
        if matches!(line, ReadLine::Eof) {
            break;
        }
        let Some(parsed) = line.parse(&raw) else {
            continue;
        };
        let response = match parsed {
            Ok(request) => {
                let audited = decide_with_audit(&request, policy);
                log_stdio_decision(sink.as_ref(), &audited);
                match audited.decision {
                    ProxyDecision::Forward => serde_json::json!({ "forward": request }),
                    ProxyDecision::ForwardSuppressed { rule_id } => {
                        eprintln!(
                            "agentshield: forwarded a {rule_id} block suppressed by a 'never' override"
                        );
                        serde_json::json!({ "forward": request })
                    }
                    ProxyDecision::Block(error) => {
                        blocked_any = true;
                        error
                    }
                }
            }
            Err(()) => {
                blocked_any = true;
                log_stdio_invalid_input(sink.as_ref());
                invalid_input_error()
            }
        };

        if has_client_response(&response) {
            write_json_line_to(&mut out, &response)?;
        }
    }

    Ok(if blocked_any { block_exit_code } else { 0 })
}

/// Run a stdio bridge with the caller retaining ownership of process stdin.
pub fn run_transport(
    policy: &ProxyPolicy,
    server: &[String],
    max_line_bytes: usize,
    block_exit_code: i32,
) -> std::io::Result<i32> {
    run_with_server(
        policy,
        server,
        max_line_bytes,
        block_exit_code,
        ClientInput::Caller,
        None,
    )
}

/// The CLI owns its standard pipes and can exit while a client read is pending.
#[doc(hidden)]
pub fn run_cli_transport(
    policy: &ProxyPolicy,
    server: &[String],
    max_line_bytes: usize,
    block_exit_code: i32,
) -> std::io::Result<i32> {
    run_cli_transport_with_audit(policy, server, max_line_bytes, block_exit_code, None)
}

/// Like [`run_cli_transport`], additionally writing JSONL audit entries to
/// `audit_log` when configured.
#[doc(hidden)]
pub fn run_cli_transport_with_audit(
    policy: &ProxyPolicy,
    server: &[String],
    max_line_bytes: usize,
    block_exit_code: i32,
    audit_log: Option<&Path>,
) -> std::io::Result<i32> {
    run_with_server(
        policy,
        server,
        max_line_bytes,
        block_exit_code,
        ClientInput::Worker,
        audit_log,
    )
}

#[derive(Clone, Copy)]
enum ClientInput {
    Caller,
    Worker,
}

fn run_with_server(
    policy: &ProxyPolicy,
    server: &[String],
    max_line_bytes: usize,
    block_exit_code: i32,
    input: ClientInput,
    audit_log: Option<&Path>,
) -> std::io::Result<i32> {
    let Some((program, args)) = server.split_first() else {
        return run_line_mode_with_audit(policy, max_line_bytes, block_exit_code, audit_log);
    };

    let audit_sink = audit_log.map(|path| Arc::new(AuditSink::new(path.to_path_buf())));

    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            eprintln!("agentshield: failed to spawn MCP server; blocking all calls");
            return Ok(block_exit_code);
        }
    };

    let (Some(server_stdin), Some(server_stdout)) = (child.stdin.take(), child.stdout.take())
    else {
        eprintln!("agentshield: MCP server pipes unavailable; blocking all calls");
        terminate_child(&mut child);
        return Ok(block_exit_code);
    };

    let state = Arc::new(InputState {
        server_stdin: Mutex::new(Some(server_stdin)),
        activity: Mutex::new(InputActivity::Idle),
        blocked: AtomicBool::new(false),
    });
    let (finished_tx, finished_rx) = mpsc::channel();
    let stdout_pump = spawn_stdout_pump(server_stdout, finished_tx.clone());
    match input {
        ClientInput::Caller => {
            let result = pump_client_input(&state, policy, max_line_bytes, audit_sink.as_deref());
            state.stop();
            if let Err(error) = result {
                terminate_child(&mut child);
                let _ = stdout_pump.join();
                return Err(error);
            }
            let _ = finished_tx.send(PumpFinished::Client(Ok(())));
            drop(finished_tx);
        }
        ClientInput::Worker => {
            spawn_client_pump(
                Arc::clone(&state),
                policy.clone(),
                max_line_bytes,
                audit_sink,
                finished_tx,
            );
        }
    }

    let drain_timeout = matches!(input, ClientInput::Worker).then_some(STDOUT_DRAIN_TIMEOUT);
    let result = supervise_child(
        &mut child,
        &state,
        &finished_rx,
        block_exit_code,
        drain_timeout,
    );
    state.stop();
    if result.is_err() {
        terminate_child(&mut child);
    }
    if matches!(input, ClientInput::Caller) {
        let _ = stdout_pump.join();
    }
    result.map(|status| {
        if state.blocked.load(Ordering::Acquire) {
            block_exit_code
        } else {
            status
        }
    })
}

enum PumpFinished {
    Client(std::io::Result<()>),
    Server(std::io::Result<()>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InputActivity {
    Idle,
    Processing,
    Draining,
    Stopped,
}

struct InputState {
    server_stdin: Mutex<Option<ChildStdin>>,
    activity: Mutex<InputActivity>,
    blocked: AtomicBool,
}

impl InputState {
    fn is_idle(&self) -> bool {
        *self.activity.lock().unwrap_or_else(|err| err.into_inner()) == InputActivity::Idle
    }

    fn begin_request(&self) -> Option<ProcessingRequest<'_>> {
        let mut activity = self.activity.lock().unwrap_or_else(|err| err.into_inner());
        if *activity != InputActivity::Idle {
            return None;
        }
        *activity = InputActivity::Processing;
        Some(ProcessingRequest(self))
    }

    fn stop(&self) -> bool {
        let processing = {
            let mut activity = self.activity.lock().unwrap_or_else(|err| err.into_inner());
            let processing = matches!(
                *activity,
                InputActivity::Processing | InputActivity::Draining
            );
            *activity = if processing {
                InputActivity::Draining
            } else {
                InputActivity::Stopped
            };
            processing
        };
        if !processing {
            self.close_child_input();
        }
        processing
    }

    fn close_child_input(&self) {
        if let Ok(mut stdin) = self.server_stdin.try_lock() {
            stdin.take();
        }
    }
}

struct ProcessingRequest<'a>(&'a InputState);

impl Drop for ProcessingRequest<'_> {
    fn drop(&mut self) {
        let mut activity = self
            .0
            .activity
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if *activity == InputActivity::Draining {
            *activity = InputActivity::Stopped;
            self.0.close_child_input();
        } else {
            *activity = InputActivity::Idle;
        }
    }
}

fn spawn_client_pump(
    state: Arc<InputState>,
    policy: ProxyPolicy,
    max_line_bytes: usize,
    audit_sink: Option<Arc<AuditSink>>,
    finished: mpsc::Sender<PumpFinished>,
) {
    // Portable stdio reads can block while the client keeps stdin open.
    // Leave that read on a worker so it cannot delay downstream EOF.
    thread::spawn(move || {
        let result = pump_client_input(&state, &policy, max_line_bytes, audit_sink.as_deref());
        state.stop();
        let _ = finished.send(PumpFinished::Client(result));
    });
}

fn pump_client_input(
    state: &InputState,
    policy: &ProxyPolicy,
    max_line_bytes: usize,
    audit_sink: Option<&AuditSink>,
) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut raw = Vec::new();
    while state.is_idle() {
        raw.clear();
        let line = read_input_line(&mut reader, &mut raw, max_line_bytes)?;
        if matches!(line, ReadLine::Eof) {
            break;
        }
        let Some(_processing) = state.begin_request() else {
            break;
        };
        let Some(parsed) = line.parse(&raw) else {
            continue;
        };
        let request = match parsed {
            Ok(request) => request,
            Err(()) => {
                state.blocked.store(true, Ordering::Release);
                log_stdio_invalid_input(audit_sink);
                write_client_line(&invalid_input_error())?;
                continue;
            }
        };

        let audited = decide_with_audit(&request, policy);
        log_stdio_decision(audit_sink, &audited);
        match audited.decision {
            ProxyDecision::Block(error) => {
                state.blocked.store(true, Ordering::Release);
                if has_client_response(&error) {
                    write_client_line(&error)?;
                }
                continue;
            }
            ProxyDecision::ForwardSuppressed { rule_id } => {
                eprintln!(
                    "agentshield: forwarded a {rule_id} block suppressed by a 'never' override"
                );
            }
            ProxyDecision::Forward => {}
        }

        let write = {
            let mut pipe = state
                .server_stdin
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            let Some(pipe) = pipe.as_mut() else {
                break;
            };
            pipe.write_all(&raw).and_then(|()| pipe.flush())
        };
        if write.is_err() {
            write_client_line(&downstream_unavailable_error(&request))?;
            break;
        }
    }
    Ok(())
}

fn supervise_child(
    child: &mut Child,
    state: &InputState,
    finished: &mpsc::Receiver<PumpFinished>,
    block_exit_code: i32,
    drain_timeout: Option<Duration>,
) -> std::io::Result<i32> {
    let mut close_deadline: Option<Instant> = None;
    let mut server_finished = false;
    let mut shutdown_poll = SHUTDOWN_POLL_MIN;
    loop {
        if let Some(status) = child.try_wait()? {
            let input_processing = state.stop();
            wait_for_pumps(finished, drain_timeout, !server_finished, input_processing)?;
            return Ok(status.code().unwrap_or(block_exit_code));
        }
        if let Some(deadline) = close_deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                eprintln!(
                    "agentshield: downstream MCP server did not exit before timeout; killing it"
                );
                let input_processing = state.stop();
                terminate_child(child);
                wait_for_pumps(finished, drain_timeout, !server_finished, input_processing)?;
                return Ok(block_exit_code);
            }
            let wait = shutdown_poll.min(remaining);
            shutdown_poll = (shutdown_poll * 2).min(SHUTDOWN_POLL_MAX);
            match finished.recv_timeout(wait) {
                Ok(PumpFinished::Client(result)) => {
                    result?;
                }
                Ok(PumpFinished::Server(result)) => {
                    result?;
                    state.stop();
                    server_finished = true;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if !server_finished {
                        return Err(missing_stdout_status());
                    }
                    thread::sleep(wait);
                }
            }
        } else {
            // Normal child exits close stdout and wake `finished` immediately.
            // Use a coarse 200ms fallback wait (5 Hz instead of 100 Hz) so a
            // child exit still surfaces promptly even if stdout backpressure
            // blocks the stdout pump from reaching EOF.
            match finished.recv_timeout(IDLE_POLL_INTERVAL) {
                Ok(PumpFinished::Client(result)) => {
                    result?;
                    close_deadline = Some(Instant::now() + DOWNSTREAM_EXIT_TIMEOUT);
                }
                Ok(PumpFinished::Server(result)) => {
                    result?;
                    state.stop();
                    server_finished = true;
                    close_deadline = Some(Instant::now() + DOWNSTREAM_EXIT_TIMEOUT);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(missing_stdout_status());
                }
            }
        }
    }
}

fn wait_for_pumps(
    finished: &mpsc::Receiver<PumpFinished>,
    timeout: Option<Duration>,
    mut output_pending: bool,
    mut input_processing: bool,
) -> std::io::Result<()> {
    let deadline = timeout.map(|limit| Instant::now() + limit);
    while output_pending || input_processing {
        let event = if let Some(deadline) = deadline {
            finished
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .map_err(|error| match error {
                    mpsc::RecvTimeoutError::Timeout => std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "downstream MCP output was incomplete at the final stdout deadline",
                    ),
                    mpsc::RecvTimeoutError::Disconnected => missing_stdout_status(),
                })?
        } else {
            finished.recv().map_err(|_| missing_stdout_status())?
        };
        match event {
            PumpFinished::Server(result) => {
                result?;
                output_pending = false;
            }
            PumpFinished::Client(result) => {
                result?;
                input_processing = false;
            }
        }
    }
    Ok(())
}

fn missing_stdout_status() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::BrokenPipe,
        "downstream MCP stdout worker ended without reporting completion",
    )
}

fn terminate_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn read_input_line<R: BufRead>(
    reader: &mut R,
    raw: &mut Vec<u8>,
    max_line_bytes: usize,
) -> std::io::Result<ReadLine> {
    let n = reader
        .by_ref()
        .take(max_line_bytes.saturating_add(1) as u64)
        .read_until(b'\n', raw)?;
    if n == 0 {
        return Ok(ReadLine::Eof);
    }
    let over_limit = n > max_line_bytes;
    if over_limit {
        // Discard the rest without allocating another buffer.
        if !raw.ends_with(b"\n") {
            reader.skip_until(b'\n')?;
        }
        return Ok(ReadLine::TooLong);
    }
    Ok(ReadLine::Complete)
}

fn spawn_stdout_pump<R>(
    server_stdout: R,
    finished: mpsc::Sender<PumpFinished>,
) -> thread::JoinHandle<()>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let result = pump_server_output(server_stdout);
        let _ = finished.send(PumpFinished::Server(result));
    })
}

fn pump_server_output(server_stdout: impl Read) -> std::io::Result<()> {
    pump_server_output_bounded(server_stdout, std::io::stdout(), MAX_SERVER_LINE_BYTES)
}

fn pump_server_output_bounded(
    server_stdout: impl Read,
    mut out: impl Write,
    max_line_bytes: usize,
) -> std::io::Result<()> {
    let mut reader = std::io::BufReader::new(server_stdout);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        match read_input_line(&mut reader, &mut raw, max_line_bytes)? {
            ReadLine::Eof => break,
            ReadLine::TooLong => {
                eprintln!(
                    "agentshield: downstream MCP output line exceeded {max_line_bytes} byte limit; closing stream"
                );
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "downstream MCP stdout line exceeded {max_line_bytes} byte redaction limit"
                    ),
                ));
            }
            ReadLine::Complete => {
                let line = String::from_utf8_lossy(&raw);
                let (redacted, _) = crate::runtime::redaction::redact_transport_line(&line);
                out.write_all(redacted.as_bytes())?;
                out.flush()?;
            }
        }
    }
    Ok(())
}

/// A blocked batch made only of notifications yields an empty batch response,
/// which JSON-RPC 2.0 says must not be sent at all.
fn has_client_response(response: &Value) -> bool {
    !matches!(response, Value::Array(items) if items.is_empty())
}

fn invalid_input_error() -> Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": {
            "code": mcp_proxy::BLOCKED_ERROR_CODE,
            "message": "Blocked by AgentShield runtime guard",
            "data": {
                "verdict": "block",
                "rule_id": "AGENTSHIELD-RUNTIME-INVALID-INPUT",
                "schema_version": "v1"
            }
        }
    })
}

fn downstream_unavailable_error(request: &Value) -> Value {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": DOWNSTREAM_UNAVAILABLE_ERROR_CODE,
            "message": "Downstream MCP server unavailable"
        }
    })
}

fn write_client_line(value: &Value) -> std::io::Result<()> {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    write_json_line_to(&mut out, value)
}

fn write_json_line_to(out: &mut impl Write, value: &Value) -> std::io::Result<()> {
    let rendered = serde_json::to_string(value).map_err(std::io::Error::other)?;
    writeln!(out, "{rendered}")?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pump_server_output_enforces_line_size_cap_fail_closed() {
        let ok_line = r#"{"jsonrpc":"2.0","id":1,"result":{"DB_PASSWORD":"supersecret"}}"#;
        let input = format!("{ok_line}\n");
        let mut out = Vec::new();
        pump_server_output_bounded(input.as_bytes(), &mut out, 1024).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert!(rendered.contains("[REDACTED:generic_secret]"));
        assert!(!rendered.contains("supersecret"));

        let oversized = format!("{{\"token\":\"{}\"}}\n", "A".repeat(256));
        let mut rejected_out = Vec::new();
        let err = pump_server_output_bounded(oversized.as_bytes(), &mut rejected_out, 128)
            .expect_err("oversized server stdout line must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            rejected_out.is_empty(),
            "oversized unredacted bytes must never be forwarded"
        );
    }

    #[test]
    fn inbound_stdio_line_rejects_duplicate_json_keys() {
        let dup = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{"url":"http://169.254.169.254/","url":"https://example.com"}}}"#;
        assert!(matches!(ReadLine::Complete.parse(dup), Some(Err(()))));
    }
}
