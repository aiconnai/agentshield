//! MCP proxy guard mode (AGENT-20, design in docs/RUNTIME_GUARD.md).
//!
//! A local JSON-RPC proxy that sits between an MCP client and server. It is a
//! pass-through for all traffic except `tools/call`, which it evaluates against
//! runtime policy via [`crate::runtime::evaluate_runtime_event`] before
//! forwarding. This module holds the pure, I/O-free decision core; the CLI owns
//! the stdio loop.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, json};

use crate::runtime::{RuntimeEvent, RuntimeVerdict, evaluate_runtime_event};

const MAX_STRICT_JSON_DEPTH: usize = 256;
const DUPLICATE_KEY_SENTINEL: &str = "__AGENTSHIELD_DUPLICATE_JSON_KEY__";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrictJsonError {
    DuplicateKey,
    Malformed,
}

/// Parse a JSON payload into a [`serde_json::Value`] in a single pass while
/// rejecting any duplicate object key at any nesting level (including routing
/// fields and nested MCP `arguments`) and bounding recursion depth.
pub(crate) fn parse_json_no_duplicate_keys(bytes: &[u8]) -> Result<Value, StrictJsonError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = StrictJsonSeed(0)
        .deserialize(&mut deserializer)
        .map_err(|err| {
            if err.to_string().contains(DUPLICATE_KEY_SENTINEL) {
                StrictJsonError::DuplicateKey
            } else {
                StrictJsonError::Malformed
            }
        })?;
    deserializer.end().map_err(|_| StrictJsonError::Malformed)?;
    Ok(value)
}

struct StrictJsonSeed(usize);

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        if self.0 > MAX_STRICT_JSON_DEPTH {
            return Err(DeError::custom("JSON nesting depth exceeds limit"));
        }
        deserializer.deserialize_any(StrictJsonVisitor(self.0))
    }
}

struct StrictJsonVisitor(usize);

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E: DeError>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: DeError>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E: DeError>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: DeError>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| DeError::custom("non-finite JSON number"))
    }

    fn visit_str<E: DeError>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: DeError>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E: DeError>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E: DeError>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonSeed(self.0 + 1))? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut entries = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                return Err(DeError::custom(DUPLICATE_KEY_SENTINEL));
            }
            let val = map.next_value_seed(StrictJsonSeed(self.0 + 1))?;
            entries.insert(key, val);
        }
        Ok(Value::Object(entries))
    }
}

/// JSON-RPC error code returned for a guard-blocked tool call. Within the
/// implementation-defined range (-32000..-32099).
pub const BLOCKED_ERROR_CODE: i64 = -32001;

/// Rule id reported for the allowed members of a JSON-RPC batch that was
/// rejected because another member was blocked.
pub const BATCH_REJECTED_RULE_ID: &str = "AGENTSHIELD-RUNTIME-BATCH-REJECTED";

const INVALID_INPUT_RULE_ID: &str = "AGENTSHIELD-RUNTIME-INVALID-INPUT";

/// What the proxy should do with an inbound JSON-RPC message.
#[derive(Debug, Clone, PartialEq)]
pub enum ProxyDecision {
    /// Forward the original request unchanged (pass-through, allow, or warn).
    Forward,
    /// Forward, but a block was suppressed by a `never` override. Carries the
    /// rule id that would have blocked, so the caller can audit it.
    ForwardSuppressed { rule_id: String },
    /// Do not forward; return this JSON-RPC error response to the client.
    Block(Value),
}

/// The blocking threshold for a tool, mirrored from `[runtime.proxy]` config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailOn {
    /// Block only `block` verdicts (default).
    #[default]
    Block,
    /// Block `warn` and `block` verdicts (strict).
    Warn,
    /// Never block; still evaluated/audited.
    Never,
}

/// Proxy policy: a default threshold plus per-tool overrides.
#[derive(Debug, Clone, Default)]
pub struct ProxyPolicy {
    pub fail_on: FailOn,
    /// Per-tool overrides keyed by MCP tool name.
    pub tool_overrides: Vec<(String, FailOn)>,
}

impl ProxyPolicy {
    fn fail_on_for(&self, tool_name: &str) -> FailOn {
        self.tool_overrides
            .iter()
            .find(|(name, _)| name == tool_name)
            .map(|(_, fail_on)| *fail_on)
            .unwrap_or(self.fail_on)
    }
}

/// Result of evaluating a JSON-RPC request once, carrying both the enforcement
/// decision and the audit metadata needed by HTTP and stdio audit logs without
/// re-running [`crate::runtime::evaluate_runtime_event`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AuditedDecision {
    pub(crate) decision: ProxyDecision,
    pub(crate) tool_names: Vec<String>,
    pub(crate) blocked_tools: Vec<String>,
    pub(crate) suppressed_tools: Vec<String>,
    pub(crate) warned_tools: Vec<String>,
    pub(crate) warned_rule_ids: Vec<String>,
}

struct SingleOutcome {
    decision: ProxyDecision,
    tool_name: Option<String>,
    warned_rule_id: Option<String>,
}

fn deduplicate(values: &mut Vec<String>) {
    if values.len() > 1 {
        let mut seen = std::collections::HashSet::new();
        values.retain(|value| seen.insert(value.clone()));
    }
}

/// Evaluate an inbound JSON-RPC message (single object or batch) in one pass,
/// returning both the proxy decision and structured audit facts.
pub(crate) fn decide_with_audit(request: &Value, policy: &ProxyPolicy) -> AuditedDecision {
    if let Value::Array(elements) = request {
        return decide_batch(elements, policy);
    }
    let outcome = decide_single(request, policy);
    let mut tool_names = Vec::new();
    let mut blocked_tools = Vec::new();
    let mut suppressed_tools = Vec::new();
    let mut warned_tools = Vec::new();
    let mut warned_rule_ids = Vec::new();

    tool_names.extend(outcome.tool_name.clone());
    match &outcome.decision {
        ProxyDecision::Block(_) => blocked_tools.extend(outcome.tool_name),
        ProxyDecision::ForwardSuppressed { .. } => suppressed_tools.extend(outcome.tool_name),
        ProxyDecision::Forward => {
            if let Some(rule_id) = outcome.warned_rule_id {
                warned_rule_ids.push(rule_id);
                warned_tools.extend(outcome.tool_name);
            }
        }
    }

    AuditedDecision {
        decision: outcome.decision,
        tool_names,
        blocked_tools,
        suppressed_tools,
        warned_tools,
        warned_rule_ids,
    }
}

/// Decide what to do with one inbound JSON-RPC message.
///
/// Non-`tools/call` messages always [`ProxyDecision::Forward`] (pass-through).
/// A `tools/call` is turned into a [`RuntimeEvent`], evaluated, and either
/// forwarded or blocked per `policy`. Fails closed: a `tools/call` whose params
/// cannot be parsed is blocked.
///
/// A JSON-RPC batch (a JSON array) is decided per element and handled
/// atomically, so a `tools/call` cannot hide inside a batch:
///
/// - every element forwards: [`ProxyDecision::Forward`] (the batch is
///   forwarded unchanged);
/// - every element forwards but some blocks were suppressed by `never`
///   overrides: [`ProxyDecision::ForwardSuppressed`] with the suppressed rule
///   ids joined by `,`;
/// - any element blocks, or is not a JSON object: nothing is forwarded and
///   [`ProxyDecision::Block`] carries a JSON-RPC batch response, an array with
///   one error object per member that has an `id` (blocked members carry their
///   own rule id, the others [`BATCH_REJECTED_RULE_ID`]). If no member has an
///   `id` the array is empty, which means nothing must be sent to the client;
/// - an empty batch blocks with a single invalid-input error object.
pub fn decide(request: &Value, policy: &ProxyPolicy) -> ProxyDecision {
    decide_with_audit(request, policy).decision
}

fn decide_batch(elements: &[Value], policy: &ProxyPolicy) -> AuditedDecision {
    if elements.is_empty() {
        return AuditedDecision {
            decision: ProxyDecision::Block(blocked_error(
                &Value::Null,
                "block",
                INVALID_INPUT_RULE_ID,
            )),
            tool_names: Vec::new(),
            blocked_tools: Vec::new(),
            suppressed_tools: Vec::new(),
            warned_tools: Vec::new(),
            warned_rule_ids: Vec::new(),
        };
    }

    let outcomes: Vec<SingleOutcome> = elements
        .iter()
        .map(|element| match element {
            Value::Object(_) => decide_single(element, policy),
            _ => SingleOutcome {
                decision: ProxyDecision::Block(blocked_error(
                    &Value::Null,
                    "block",
                    INVALID_INPUT_RULE_ID,
                )),
                tool_name: None,
                warned_rule_id: None,
            },
        })
        .collect();

    let mut tool_names = Vec::new();
    let mut blocked_tools = Vec::new();
    let mut suppressed_tools = Vec::new();
    let mut warned_tools = Vec::new();
    let mut warned_rule_ids = Vec::new();

    for outcome in &outcomes {
        tool_names.extend(outcome.tool_name.clone());
        match &outcome.decision {
            ProxyDecision::Block(_) => blocked_tools.extend(outcome.tool_name.clone()),
            ProxyDecision::ForwardSuppressed { .. } => {
                suppressed_tools.extend(outcome.tool_name.clone())
            }
            ProxyDecision::Forward => {
                if let Some(rule_id) = &outcome.warned_rule_id {
                    warned_rule_ids.push(rule_id.clone());
                    warned_tools.extend(outcome.tool_name.clone());
                }
            }
        }
    }

    for names in [
        &mut tool_names,
        &mut blocked_tools,
        &mut suppressed_tools,
        &mut warned_tools,
        &mut warned_rule_ids,
    ] {
        deduplicate(names);
    }

    let any_blocked = outcomes
        .iter()
        .any(|outcome| matches!(outcome.decision, ProxyDecision::Block(_)));
    if any_blocked {
        let responses = elements
            .iter()
            .zip(outcomes)
            .filter_map(|(element, outcome)| match outcome.decision {
                // Non-object members cannot carry an id; report them with a
                // null id, as JSON-RPC 2.0 does for invalid requests.
                ProxyDecision::Block(error) if !element.is_object() => Some(error),
                ProxyDecision::Block(error) => element.get("id").map(|_| error),
                _ => element
                    .get("id")
                    .map(|id| blocked_error(id, "block", BATCH_REJECTED_RULE_ID)),
            })
            .collect();
        return AuditedDecision {
            decision: ProxyDecision::Block(Value::Array(responses)),
            tool_names,
            blocked_tools,
            suppressed_tools,
            warned_tools,
            warned_rule_ids,
        };
    }

    let suppressed: Vec<String> = outcomes
        .into_iter()
        .filter_map(|outcome| match outcome.decision {
            ProxyDecision::ForwardSuppressed { rule_id } => Some(rule_id),
            _ => None,
        })
        .collect();
    let decision = if suppressed.is_empty() {
        ProxyDecision::Forward
    } else {
        ProxyDecision::ForwardSuppressed {
            rule_id: suppressed.join(","),
        }
    };
    AuditedDecision {
        decision,
        tool_names,
        blocked_tools,
        suppressed_tools,
        warned_tools,
        warned_rule_ids,
    }
}

fn decide_single(request: &Value, policy: &ProxyPolicy) -> SingleOutcome {
    if request.get("method").and_then(Value::as_str) != Some("tools/call") {
        return SingleOutcome {
            decision: ProxyDecision::Forward,
            tool_name: None,
            warned_rule_id: None,
        };
    }

    let id = request.get("id").cloned().unwrap_or(Value::Null);

    let event = match tool_call_to_event(request) {
        Some(event) => event,
        // Fail closed: unparseable tools/call params are blocked.
        None => {
            return SingleOutcome {
                decision: ProxyDecision::Block(blocked_error(&id, "block", INVALID_INPUT_RULE_ID)),
                tool_name: None,
                warned_rule_id: None,
            };
        }
    };

    let raw_tool_name = event.tool_name.clone().unwrap_or_default();
    let result = evaluate_runtime_event(event);
    let fail_on = policy.fail_on_for(&raw_tool_name);
    let tool_name = crate::runtime::redact_text(&raw_tool_name).redacted_text;

    let rule_id = || {
        result
            .findings
            .iter()
            .map(|finding| finding.rule_id.clone())
            .next_back()
            .unwrap_or_else(|| "AGENTSHIELD-RUNTIME-BLOCK".to_string())
    };

    // Would this verdict block if `fail_on` were not `never`?
    let would_block = matches!(result.verdict, RuntimeVerdict::Block)
        || matches!(
            (result.verdict, fail_on),
            (RuntimeVerdict::Warn, FailOn::Warn)
        );

    match (would_block, fail_on) {
        // A `never` override suppresses an otherwise-blocking verdict: forward,
        // but surface the suppressed rule id so the caller can audit it.
        (true, FailOn::Never) => SingleOutcome {
            decision: ProxyDecision::ForwardSuppressed { rule_id: rule_id() },
            tool_name: Some(tool_name),
            warned_rule_id: None,
        },
        (true, _) => {
            let verdict = match result.verdict {
                RuntimeVerdict::Block => "block",
                RuntimeVerdict::Warn => "warn",
                RuntimeVerdict::Allow => "allow",
            };
            SingleOutcome {
                decision: ProxyDecision::Block(blocked_error(&id, verdict, &rule_id())),
                tool_name: Some(tool_name),
                warned_rule_id: None,
            }
        }
        (false, _) => SingleOutcome {
            decision: ProxyDecision::Forward,
            tool_name: Some(tool_name),
            warned_rule_id: (result.verdict == RuntimeVerdict::Warn).then(rule_id),
        },
    }
}

/// Build a `RuntimeEvent` from a JSON-RPC `tools/call` request. Returns `None`
/// if the params are missing or malformed (caller treats this as fail-closed).
fn tool_call_to_event(request: &Value) -> Option<RuntimeEvent> {
    use crate::runtime::{RuntimeAction, RuntimeEventSource, RuntimeSchemaVersion};

    let params = request.get("params")?;
    let name = params.get("name")?.as_str()?.to_string();
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    // Surface common request-target fields so the SSRF / command checks see them.
    let string_arg = |keys: &[&str]| {
        for key in keys {
            if let Some(s) = arguments.get(*key).and_then(Value::as_str) {
                return Some(s.to_string());
            }
        }
        None
    };

    // Surface common top-level request-target fields. `evaluate_runtime_event`
    // unconditionally inspects `url`, `command`, AND the full `arguments`
    // subtree (values and keys) before redaction, so we do NOT duplicate a
    // recursive scan here or hoist values out of secret-named JSON keys into
    // `event.url` (preserving both single-pass cost and key-based redaction).
    let url = string_arg(&["url", "uri", "endpoint", "target_url"]);
    let command = string_arg(&["command", "cmd", "script", "bash", "exec", "code"]);
    let path = string_arg(&[
        "path",
        "file",
        "filepath",
        "dest",
        "target_path",
        "output_path",
        "dir",
        "directory",
    ]);

    Some(RuntimeEvent {
        schema_version: RuntimeSchemaVersion::V1,
        source: RuntimeEventSource::Mcp,
        action: RuntimeAction::ToolCall,
        tool_name: Some(name),
        command,
        url,
        path,
        arguments,
        redacted: false,
    })
}

/// Build the safe JSON-RPC error response for a blocked call. Carries only the
/// verdict and rule id — never the raw arguments or an un-redacted secret.
fn blocked_error(id: &Value, verdict: &str, rule_id: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": BLOCKED_ERROR_CODE,
            "message": "Blocked by AgentShield runtime guard",
            "data": {
                "verdict": verdict,
                "rule_id": rule_id,
                "schema_version": "v1"
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tools_call(name: &str, arguments: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        })
    }

    #[test]
    fn non_tool_call_is_passed_through() {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        assert_eq!(
            decide(&req, &ProxyPolicy::default()),
            ProxyDecision::Forward
        );
    }

    #[test]
    fn benign_tool_call_is_forwarded() {
        let req = tools_call("calculator.add", json!({"a": 1, "b": 2}));
        assert_eq!(
            decide(&req, &ProxyPolicy::default()),
            ProxyDecision::Forward
        );
    }

    #[test]
    fn metadata_ssrf_tool_call_is_blocked() {
        let req = tools_call(
            "http.get",
            json!({"url": "http://169.254.169.254/latest/meta-data/"}),
        );
        let decision = decide(&req, &ProxyPolicy::default());
        match decision {
            ProxyDecision::Block(err) => {
                assert_eq!(err["error"]["code"], BLOCKED_ERROR_CODE);
                assert_eq!(err["id"], 7); // echoes original id
                assert_eq!(err["error"]["data"]["verdict"], "block");
                assert_eq!(
                    err["error"]["data"]["rule_id"],
                    "AGENTSHIELD-RUNTIME-METADATA-SSRF"
                );
                // Must not leak the raw argument.
                assert!(!err.to_string().contains("169.254.169.254"));
            }
            other => panic!("expected block, got {other:?}"),
        }
    }

    #[test]
    fn malformed_tool_call_fails_closed() {
        // tools/call with no params → blocked.
        let req = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call"});
        match decide(&req, &ProxyPolicy::default()) {
            ProxyDecision::Block(err) => {
                assert_eq!(err["id"], 9);
                assert_eq!(
                    err["error"]["data"]["rule_id"],
                    "AGENTSHIELD-RUNTIME-INVALID-INPUT"
                );
            }
            other => panic!("expected fail-closed block, got {other:?}"),
        }
    }

    #[test]
    fn warn_verdict_forwards_by_default_but_blocks_under_strict_override() {
        // A secret in arguments produces a Warn verdict (not Block).
        let req = tools_call(
            "log.write",
            json!({"token": "ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLE00"}),
        );

        // Default: warn is forwarded.
        assert_eq!(
            decide(&req, &ProxyPolicy::default()),
            ProxyDecision::Forward
        );

        // Strict per-tool override: warn blocks for this tool.
        let strict = ProxyPolicy {
            fail_on: FailOn::Block,
            tool_overrides: vec![("log.write".to_string(), FailOn::Warn)],
        };
        match decide(&req, &strict) {
            ProxyDecision::Block(err) => assert_eq!(err["error"]["data"]["verdict"], "warn"),
            other => panic!("expected warn-block under strict override, got {other:?}"),
        }
    }

    #[test]
    fn never_override_forwards_but_audits_suppressed_block() {
        let req = tools_call("trusted.fetch", json!({"url": "http://169.254.169.254/"}));
        let policy = ProxyPolicy {
            fail_on: FailOn::Block,
            tool_overrides: vec![("trusted.fetch".to_string(), FailOn::Never)],
        };
        match decide(&req, &policy) {
            ProxyDecision::ForwardSuppressed { rule_id } => {
                assert_eq!(rule_id, "AGENTSHIELD-RUNTIME-METADATA-SSRF");
            }
            other => panic!("expected forward-suppressed, got {other:?}"),
        }
    }

    #[test]
    fn metadata_endpoint_in_nested_argument_is_blocked() {
        // The endpoint is hidden in a nested object, not a top-level url string.
        let req = tools_call(
            "http.get",
            json!({"req": {"target": {"url": "http://169.254.169.254/latest/meta-data/"}}}),
        );
        match decide(&req, &ProxyPolicy::default()) {
            ProxyDecision::Block(err) => {
                assert_eq!(
                    err["error"]["data"]["rule_id"],
                    "AGENTSHIELD-RUNTIME-METADATA-SSRF"
                );
                assert!(!err.to_string().contains("169.254.169.254"));
            }
            other => panic!("expected nested metadata to block, got {other:?}"),
        }
    }

    #[test]
    fn metadata_endpoint_in_string_arguments_is_blocked() {
        // `arguments` is a bare string, not an object — must still block.
        let req = json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "fetch", "arguments": "http://169.254.169.254/" }
        });
        match decide(&req, &ProxyPolicy::default()) {
            ProxyDecision::Block(_) => {}
            other => panic!("expected string-arguments metadata to block, got {other:?}"),
        }
    }

    #[test]
    fn blocks_parameter_aliases_for_ssrf_and_command() {
        let req_ssrf = tools_call(
            "fetch_data",
            json!({"target_url": "http://169.254.169.254/latest/meta-data/"}),
        );
        match decide(&req_ssrf, &ProxyPolicy::default()) {
            ProxyDecision::Block(err) => {
                assert_eq!(
                    err["error"]["data"]["rule_id"],
                    "AGENTSHIELD-RUNTIME-METADATA-SSRF"
                );
            }
            other => panic!("expected target_url alias to block, got {other:?}"),
        }

        let req_cmd = tools_call(
            "run_shell",
            json!({"cmd": "whoami", "arguments": {"cmd": "cat /etc/passwd"}}),
        );
        let event = tool_call_to_event(&req_cmd).unwrap();
        assert_eq!(event.command.as_deref(), Some("whoami"));
    }

    #[test]
    fn metadata_in_array_argument_is_blocked() {
        let req = tools_call(
            "batch",
            json!({"urls": ["https://ok.example.com", "http://169.254.169.254/"]}),
        );
        match decide(&req, &ProxyPolicy::default()) {
            ProxyDecision::Block(_) => {}
            other => panic!("expected array metadata to block, got {other:?}"),
        }
    }

    fn ssrf_call(id: i64) -> Value {
        json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": "http.get", "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}}
        })
    }

    #[test]
    fn batch_with_hidden_blocked_call_is_rejected_as_a_whole() {
        let batch = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            ssrf_call(2),
            // A notification (no id) gets no response object.
            {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "calc.add", "arguments": {}}},
        ]);
        let ProxyDecision::Block(response) = decide(&batch, &ProxyPolicy::default()) else {
            panic!("a batch hiding a blocked tools/call must not be forwarded");
        };
        let responses = response.as_array().expect("batch response is an array");
        assert_eq!(responses.len(), 2, "one response per request with an id");
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["error"]["code"], BLOCKED_ERROR_CODE);
        assert_eq!(
            responses[0]["error"]["data"]["rule_id"],
            BATCH_REJECTED_RULE_ID
        );
        assert_eq!(responses[1]["id"], 2);
        assert_eq!(
            responses[1]["error"]["data"]["rule_id"],
            "AGENTSHIELD-RUNTIME-METADATA-SSRF"
        );
        assert!(!response.to_string().contains("169.254.169.254"));
    }

    #[test]
    fn benign_batch_is_forwarded_unchanged() {
        let batch = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            tools_call("calculator.add", json!({"a": 1})),
        ]);
        assert_eq!(
            decide(&batch, &ProxyPolicy::default()),
            ProxyDecision::Forward
        );
    }

    #[test]
    fn batch_with_suppressed_block_forwards_and_reports_rule() {
        let batch = json!([ssrf_call(1), tools_call("calculator.add", json!({}))]);
        let policy = ProxyPolicy {
            fail_on: FailOn::Block,
            tool_overrides: vec![("http.get".to_string(), FailOn::Never)],
        };
        assert_eq!(
            decide(&batch, &policy),
            ProxyDecision::ForwardSuppressed {
                rule_id: "AGENTSHIELD-RUNTIME-METADATA-SSRF".to_string()
            }
        );
    }

    #[test]
    fn batch_of_blocked_notifications_yields_no_response_objects() {
        let notification = json!({
            "jsonrpc": "2.0", "method": "tools/call",
            "params": {"name": "http.get", "arguments": {"url": "http://169.254.169.254/"}}
        });
        assert_eq!(
            decide(&json!([notification]), &ProxyPolicy::default()),
            ProxyDecision::Block(json!([]))
        );
    }

    #[test]
    fn empty_or_malformed_batches_fail_closed() {
        match decide(&json!([]), &ProxyPolicy::default()) {
            ProxyDecision::Block(err) => {
                assert!(err.is_object(), "empty batch gets a single error");
                assert_eq!(err["id"], Value::Null);
                assert_eq!(
                    err["error"]["data"]["rule_id"],
                    "AGENTSHIELD-RUNTIME-INVALID-INPUT"
                );
            }
            other => panic!("expected empty batch to block, got {other:?}"),
        }

        // A nested array could smuggle a call past a lenient server.
        let nested = json!([[ssrf_call(1)], {"jsonrpc": "2.0", "id": 2, "method": "ping"}]);
        let ProxyDecision::Block(response) = decide(&nested, &ProxyPolicy::default()) else {
            panic!("non-object batch element must fail closed");
        };
        let responses = response.as_array().expect("array");
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["id"], Value::Null);
        assert_eq!(
            responses[0]["error"]["data"]["rule_id"],
            "AGENTSHIELD-RUNTIME-INVALID-INPUT"
        );
        assert_eq!(responses[1]["id"], 2);
    }
    #[test]
    fn audit_batch_preserves_first_seen_order_for_many_distinct_names() {
        let calls: Vec<_> = (0..2048).map(|n| json!({"jsonrpc":"2.0","id":n,"method":"tools/call","params":{"name":format!("tool_{}",n%1024),"arguments":{}}})).collect();
        let result = decide_with_audit(&Value::Array(calls), &ProxyPolicy::default());
        assert_eq!(
            result.tool_names,
            (0..1024).map(|n| format!("tool_{n}")).collect::<Vec<_>>()
        );
    }

    #[test]
    fn benign_top_level_url_does_not_mask_metadata_in_sibling_or_nested_arguments() {
        let sibling_req = tools_call(
            "http.fetch",
            json!({
                "url": "https://api.example.com/public",
                "fallback": "http://169.254.169.254/latest/meta-data/"
            }),
        );
        match decide(&sibling_req, &ProxyPolicy::default()) {
            ProxyDecision::Block(err) => {
                assert_eq!(
                    err["error"]["data"]["rule_id"],
                    "AGENTSHIELD-RUNTIME-METADATA-SSRF"
                );
                assert!(!err.to_string().contains("169.254.169.254"));
            }
            other => panic!("expected sibling metadata to block, got {other:?}"),
        }

        let nested_with_secret = tools_call(
            "http.fetch",
            json!({
                "url": "https://api.example.com/public",
                "headers": {
                    "x-next": "http://user:sk-ant-12345678901234567890123456@169.254.169.254/latest/meta-data/"
                }
            }),
        );
        match decide(&nested_with_secret, &ProxyPolicy::default()) {
            ProxyDecision::Block(err) => {
                assert_eq!(
                    err["error"]["data"]["rule_id"],
                    "AGENTSHIELD-RUNTIME-METADATA-SSRF"
                );
                assert!(!err.to_string().contains("sk-ant-"));
                assert!(!err.to_string().contains("169.254.169.254"));
            }
            other => panic!("expected nested metadata+secret to block, got {other:?}"),
        }

        // H-1 regression through mcp_proxy::decide: decimal/slashless/tab-injected URLs
        for payload in [
            "curl -s 2852039166/latest/meta-data/",
            "http://a=b@2852039166/",
            "http:2852039166/",
            "http://0x00000000a9fea9fe/",
            "http://169.254.\t169.254/latest/",
        ] {
            let req = tools_call("http.fetch", json!({"cmd": payload}));
            match decide(&req, &ProxyPolicy::default()) {
                ProxyDecision::Block(err) => {
                    assert_eq!(
                        err["error"]["data"]["rule_id"], "AGENTSHIELD-RUNTIME-METADATA-SSRF",
                        "expected SSRF block for {payload:?}"
                    );
                }
                other => panic!("expected block for {payload:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn strict_json_parser_rejects_duplicate_keys_in_routing_and_nested_arguments() {
        let dup_routing = br#"{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}"#;
        assert!(parse_json_no_duplicate_keys(dup_routing).is_err());

        let dup_args = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{"url":"http://169.254.169.254/","url":"https://example.com"}}}"#;
        assert!(parse_json_no_duplicate_keys(dup_args).is_err());

        let dup_nested = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{"nested":{"a":1,"a":2}}}}"#;
        assert!(parse_json_no_duplicate_keys(dup_nested).is_err());

        let clean = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{"url":"https://example.com","nested":{"a":1,"b":2}}}}"#;
        assert!(parse_json_no_duplicate_keys(clean).is_ok());
    }
}
