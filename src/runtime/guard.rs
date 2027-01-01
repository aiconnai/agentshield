use serde_json::Value;

use crate::rules::builtin::metadata_ssrf::references_metadata_endpoint;
use crate::runtime::{
    RuntimeEvent, RuntimeGuardFinding, RuntimeGuardResult, RuntimeSchemaVersion, RuntimeSeverity,
    RuntimeVerdict, redact_runtime_event, redact_text,
};

const SECRET_RULE_ID: &str = "AGENTSHIELD-RUNTIME-SECRET";
const METADATA_SSRF_RULE_ID: &str = "AGENTSHIELD-RUNTIME-METADATA-SSRF";
pub const INVALID_INPUT_RULE_ID: &str = "AGENTSHIELD-RUNTIME-INVALID-INPUT";

enum JsonStep {
    Key(String),
    Index(usize),
}

enum MetadataLocation {
    Url,
    Command,
    ArgumentValue(Vec<JsonStep>),
    ArgumentKey(String),
}

fn find_metadata_in_event(event: &RuntimeEvent) -> Option<MetadataLocation> {
    if event
        .url
        .as_deref()
        .is_some_and(references_metadata_endpoint)
    {
        return Some(MetadataLocation::Url);
    }
    if event
        .command
        .as_deref()
        .is_some_and(references_metadata_endpoint)
    {
        return Some(MetadataLocation::Command);
    }
    find_metadata_in_value(&event.arguments)
}

/// Iteratively walk a JSON value so deeply nested payloads cannot overflow
/// the stack, locating the first string value or object key referencing a
/// cloud metadata endpoint.
fn find_metadata_in_value(root: &Value) -> Option<MetadataLocation> {
    enum Frame<'a> {
        Visit(&'a Value),
        PushKey(String, &'a Value),
        PushIndex(usize, &'a Value),
        Pop,
    }

    let mut stack = vec![Frame::Visit(root)];
    let mut path: Vec<JsonStep> = Vec::new();
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Pop => {
                path.pop();
            }
            Frame::PushKey(key, value) => {
                if references_metadata_endpoint(&key) {
                    return Some(MetadataLocation::ArgumentKey(key));
                }
                path.push(JsonStep::Key(key));
                stack.push(Frame::Pop);
                stack.push(Frame::Visit(value));
            }
            Frame::PushIndex(index, value) => {
                path.push(JsonStep::Index(index));
                stack.push(Frame::Pop);
                stack.push(Frame::Visit(value));
            }
            Frame::Visit(node) => match node {
                Value::String(text) => {
                    if references_metadata_endpoint(text) {
                        return Some(MetadataLocation::ArgumentValue(path));
                    }
                }
                Value::Array(items) => {
                    for (index, item) in items.iter().enumerate().rev() {
                        stack.push(Frame::PushIndex(index, item));
                    }
                }
                Value::Object(entries) => {
                    for (key, value) in entries.iter().rev() {
                        stack.push(Frame::PushKey(key.clone(), value));
                    }
                }
                _ => {}
            },
        }
    }
    None
}

fn lookup_redacted_string<'a>(mut current: &'a Value, steps: &[JsonStep]) -> Option<&'a str> {
    for step in steps {
        current = match (current, step) {
            (Value::Object(entries), JsonStep::Key(key)) => entries.get(key)?,
            (Value::Array(items), JsonStep::Index(index)) => items.get(*index)?,
            _ => return None,
        };
    }
    current.as_str()
}

pub fn evaluate_runtime_event(event: RuntimeEvent) -> RuntimeGuardResult {
    // Inspect the raw event BEFORE redaction so a secret embedded alongside a
    // cloud metadata endpoint (e.g., Basic Auth credentials in a metadata URL
    // or a metadata URL stored under a secret-named argument key) cannot cause
    // redaction to erase the metadata host and downgrade Block to Warn.
    let metadata_location = find_metadata_in_event(&event);

    let (redacted_event, redactions) = redact_runtime_event(event);
    let mut findings = Vec::new();

    if !redactions.is_empty() {
        findings.push(RuntimeGuardFinding {
            rule_id: SECRET_RULE_ID.to_string(),
            severity: RuntimeSeverity::High,
            message: "Secret material observed in runtime event".to_string(),
            evidence: Some(format!("redaction_count={}", redactions.len())),
        });
    }

    // Populate SSRF evidence exclusively from the redacted event/text so raw
    // secrets never leak into runtime findings or downstream logs.
    if let Some(location) = metadata_location {
        let evidence = match location {
            MetadataLocation::Url => redacted_event
                .url
                .clone()
                .or_else(|| Some("[REDACTED]".to_string())),
            MetadataLocation::Command => redacted_event
                .command
                .clone()
                .or_else(|| Some("[REDACTED]".to_string())),
            MetadataLocation::ArgumentValue(steps) => {
                lookup_redacted_string(&redacted_event.arguments, &steps)
                    .map(str::to_string)
                    .or_else(|| Some("[REDACTED]".to_string()))
            }
            MetadataLocation::ArgumentKey(raw_key) => Some(redact_text(&raw_key).redacted_text),
        };
        findings.push(RuntimeGuardFinding {
            rule_id: METADATA_SSRF_RULE_ID.to_string(),
            severity: RuntimeSeverity::Critical,
            message: "Runtime event references a cloud metadata endpoint".to_string(),
            evidence,
        });
    }

    // Derive the verdict from the highest finding severity so any future
    // Critical/High detector blocks/warns by construction, rather than keying
    // on a specific rule id that a new detector might forget to wire in.
    let max_severity = findings.iter().map(|f| f.severity).max();
    let verdict = match max_severity {
        Some(RuntimeSeverity::Critical) => RuntimeVerdict::Block,
        Some(RuntimeSeverity::High) | Some(RuntimeSeverity::Medium) => RuntimeVerdict::Warn,
        _ => RuntimeVerdict::Allow,
    };

    RuntimeGuardResult {
        schema_version: RuntimeSchemaVersion::V1,
        verdict,
        findings,
        redacted: redacted_event.redacted,
    }
}

pub fn invalid_runtime_guard_input(
    reason: impl Into<String>,
    redacted: bool,
) -> RuntimeGuardResult {
    RuntimeGuardResult {
        schema_version: RuntimeSchemaVersion::V1,
        verdict: RuntimeVerdict::Block,
        findings: vec![RuntimeGuardFinding {
            rule_id: INVALID_INPUT_RULE_ID.to_string(),
            severity: RuntimeSeverity::Critical,
            message: "Invalid runtime guard input; blocking fail-closed".to_string(),
            evidence: Some(reason.into()),
        }],
        redacted,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::runtime::{RuntimeAction, RuntimeEventSource};

    fn sample_event() -> RuntimeEvent {
        RuntimeEvent {
            schema_version: RuntimeSchemaVersion::V1,
            source: RuntimeEventSource::Mcp,
            action: RuntimeAction::ToolCall,
            tool_name: Some("http.fetch".to_string()),
            command: None,
            url: None,
            path: None,
            arguments: json!({}),
            redacted: false,
        }
    }

    #[test]
    fn metadata_url_with_embedded_basic_auth_secret_still_blocks_without_leaking_secret() {
        let secret = "SuperSecretTokenValue1234567890";
        let mut event = sample_event();
        event.url = Some(format!(
            "http://admin:{secret}@169.254.169.254/latest/meta-data/"
        ));

        let result = evaluate_runtime_event(event);
        assert_eq!(result.verdict, RuntimeVerdict::Block);
        assert!(result.redacted);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == METADATA_SSRF_RULE_ID)
        );
        assert!(result.findings.iter().any(|f| f.rule_id == SECRET_RULE_ID));
        for finding in &result.findings {
            if let Some(evidence) = &finding.evidence {
                assert!(
                    !evidence.contains(secret),
                    "finding evidence leaked raw secret: {evidence}"
                );
            }
        }
    }

    #[test]
    fn metadata_url_under_secret_key_with_benign_top_level_url_blocks_and_redacts_evidence() {
        let mut event = sample_event();
        event.url = Some("https://api.example.com/v1/ok".to_string());
        event.arguments = json!({
            "url": "https://api.example.com/v1/ok",
            "api_key": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
        });

        let result = evaluate_runtime_event(event);
        assert_eq!(result.verdict, RuntimeVerdict::Block);
        assert!(result.redacted);
        let ssrf = result
            .findings
            .iter()
            .find(|f| f.rule_id == METADATA_SSRF_RULE_ID)
            .expect("expected SSRF finding");
        assert!(
            !ssrf
                .evidence
                .as_deref()
                .unwrap_or("")
                .contains("169.254.169.254"),
            "secret-key value must stay redacted in SSRF evidence: {:?}",
            ssrf.evidence
        );
    }

    #[test]
    fn nested_metadata_in_arguments_blocks_even_when_top_level_url_is_benign() {
        let mut event = sample_event();
        event.url = Some("https://example.com".to_string());
        event.arguments = json!({
            "url": "https://example.com",
            "options": {
                "webhook": "http://169.254.169.254/latest/meta-data/"
            }
        });

        let result = evaluate_runtime_event(event);
        assert_eq!(result.verdict, RuntimeVerdict::Block);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == METADATA_SSRF_RULE_ID)
        );
    }
}
