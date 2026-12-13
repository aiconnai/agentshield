//! Audit facts (`decision`, `rule_id`, `tool_name`) for `tools/call` traffic.
//!
//! [`decide`] reports a block as a JSON-RPC error and a forwarded `warn` as a
//! plain `Forward`, so the proxy derives what it audits from the request and
//! the decision it already holds. Everything here is pure and runs only when
//! an audit log is configured.

use serde_json::Value;

use crate::runtime::mcp_proxy::{
    BATCH_REJECTED_RULE_ID, FailOn, ProxyDecision, ProxyPolicy, decide,
};

/// What one audited `POST` should record.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct AuditFacts {
    pub(super) decision: &'static str,
    pub(super) rule_id: Option<String>,
    pub(super) tool_name: Option<String>,
}

/// Facts for a request the proxy refused to forward. `error` is the JSON-RPC
/// error (or batch of errors) returned to the client.
pub(super) fn blocked_facts(request: &Value, error: &Value, policy: &ProxyPolicy) -> AuditFacts {
    let mut rule_ids = Vec::new();
    match error {
        Value::Array(items) => items
            .iter()
            .for_each(|item| push_rule_id(&mut rule_ids, item)),
        single => push_rule_id(&mut rule_ids, single),
    }
    rule_ids.retain(|rule| rule != BATCH_REJECTED_RULE_ID);

    let mut tools = Vec::new();
    for element in elements(request) {
        if matches!(decide(element, policy), ProxyDecision::Block(_)) {
            push_unique(&mut tools, tool_call_name(element));
        }
    }
    if tools.is_empty() {
        // The block did not come from the tool policy (for example HTTP result
        // redaction planning): name every tool the request called.
        all_tool_names(request, &mut tools);
    }
    facts("blocked", rule_ids, tools)
}

/// Facts for a request the proxy forwards.
///
/// A forwarded `warn` is recovered by re-deciding each `tools/call` under a
/// policy that blocks on `warn`: with no per-tool overrides, a `block` there
/// means the verdict was `warn`, because a verdict of `block` would not have
/// been forwarded.
pub(super) fn forwarded_facts(
    request: &Value,
    decision: &ProxyDecision,
    policy: &ProxyPolicy,
) -> AuditFacts {
    match decision {
        ProxyDecision::ForwardSuppressed { rule_id } => {
            let mut tools = Vec::new();
            for element in elements(request) {
                if matches!(
                    decide(element, policy),
                    ProxyDecision::ForwardSuppressed { .. }
                ) {
                    push_unique(&mut tools, tool_call_name(element));
                }
            }
            AuditFacts {
                decision: "allowed_suppressed",
                rule_id: Some(rule_id.clone()),
                tool_name: join(tools),
            }
        }
        _ => {
            let strict = ProxyPolicy {
                fail_on: FailOn::Warn,
                tool_overrides: Vec::new(),
            };
            let (mut rule_ids, mut warned_tools) = (Vec::new(), Vec::new());
            for element in elements(request) {
                if let ProxyDecision::Block(error) = decide(element, &strict) {
                    if error["error"]["data"]["verdict"] == "warn" {
                        push_rule_id(&mut rule_ids, &error);
                        push_unique(&mut warned_tools, tool_call_name(element));
                    }
                }
            }
            if rule_ids.is_empty() {
                let mut tools = Vec::new();
                all_tool_names(request, &mut tools);
                return facts("allowed", Vec::new(), tools);
            }
            facts("allowed_warned", rule_ids, warned_tools)
        }
    }
}

fn facts(decision: &'static str, rule_ids: Vec<String>, tools: Vec<String>) -> AuditFacts {
    AuditFacts {
        decision,
        rule_id: join(rule_ids),
        tool_name: join(tools),
    }
}

/// The JSON-RPC messages of a request: the members of a batch, else the request.
fn elements(request: &Value) -> Vec<&Value> {
    match request {
        Value::Array(items) => items.iter().filter(|item| item.is_object()).collect(),
        single => vec![single],
    }
}

fn tool_call_name(message: &Value) -> Option<&str> {
    if message.get("method").and_then(Value::as_str) != Some("tools/call") {
        return None;
    }
    message.get("params")?.get("name")?.as_str()
}

fn all_tool_names(request: &Value, out: &mut Vec<String>) {
    for element in elements(request) {
        push_unique(out, tool_call_name(element));
    }
}

fn push_rule_id(out: &mut Vec<String>, error: &Value) {
    push_unique(out, error["error"]["data"]["rule_id"].as_str());
}

fn push_unique(out: &mut Vec<String>, value: Option<&str>) {
    if let Some(value) = value {
        if !out.iter().any(|existing| existing == value) {
            out.push(value.to_string());
        }
    }
}

/// Comma-joined, as `decide` already does for the rule ids of a batch.
fn join(values: Vec<String>) -> Option<String> {
    (!values.is_empty()).then(|| values.join(","))
}
