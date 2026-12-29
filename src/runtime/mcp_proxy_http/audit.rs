//! Audit facts (`decision`, `rule_id`, `tool_name`) for `tools/call` traffic.
//!
//! Derived directly from the single-pass [`AuditedDecision`] returned by
//! [`crate::runtime::mcp_proxy::decide_with_audit`], avoiding any second
//! evaluation of runtime guard rules.

use serde_json::Value;

use crate::runtime::mcp_proxy::{AuditedDecision, BATCH_REJECTED_RULE_ID, ProxyDecision};

/// What one audited `POST` should record.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct AuditFacts {
    pub(super) decision: &'static str,
    pub(super) rule_id: Option<String>,
    pub(super) tool_name: Option<String>,
}

/// Facts for a request the proxy refused to forward. `error` is the JSON-RPC
/// error (or batch of errors) returned to the client.
pub(super) fn blocked_facts(audited: &AuditedDecision, error: &Value) -> AuditFacts {
    let mut rule_ids = Vec::new();
    match error {
        Value::Array(items) => items
            .iter()
            .for_each(|item| push_rule_id(&mut rule_ids, item)),
        single => push_rule_id(&mut rule_ids, single),
    }
    rule_ids.retain(|rule| rule != BATCH_REJECTED_RULE_ID);

    let tools = if audited.blocked_tools.is_empty() {
        // The block did not come from the tool policy (for example HTTP result
        // redaction planning): name every tool the request called.
        audited.tool_names.clone()
    } else {
        audited.blocked_tools.clone()
    };
    facts("blocked", rule_ids, tools)
}

/// Facts for a request the proxy forwards, using the single-pass evaluation
/// metadata already captured in `audited`.
pub(super) fn forwarded_facts(audited: &AuditedDecision) -> AuditFacts {
    match &audited.decision {
        ProxyDecision::ForwardSuppressed { rule_id } => AuditFacts {
            decision: "allowed_suppressed",
            rule_id: Some(rule_id.clone()),
            tool_name: join(&audited.suppressed_tools),
        },
        _ if !audited.warned_rule_ids.is_empty() => AuditFacts {
            decision: "allowed_warned",
            rule_id: join(&audited.warned_rule_ids),
            tool_name: join(&audited.warned_tools),
        },
        _ => AuditFacts {
            decision: "allowed",
            rule_id: None,
            tool_name: join(&audited.tool_names),
        },
    }
}

fn facts(decision: &'static str, rule_ids: Vec<String>, tools: Vec<String>) -> AuditFacts {
    AuditFacts {
        decision,
        rule_id: join(&rule_ids),
        tool_name: join(&tools),
    }
}

fn push_rule_id(out: &mut Vec<String>, error: &Value) {
    if let Some(value) = error["error"]["data"]["rule_id"].as_str()
        && !out.iter().any(|existing| existing == value)
    {
        out.push(value.to_string());
    }
}

/// Comma-joined, as `decide` already does for the rule ids of a batch.
fn join(values: &[String]) -> Option<String> {
    (!values.is_empty()).then(|| values.join(","))
}
