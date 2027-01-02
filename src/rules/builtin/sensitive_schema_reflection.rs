use once_cell::sync::Lazy;
use regex::Regex;

use crate::ir::{ScanTarget, SourceLocation};
use crate::rules::{
    AttackCategory, Confidence, Detector, Evidence, Finding, OwaspMcp, RuleMetadata, Severity,
};

/// SHIELD-033: Unrestricted Tool Schema Reflection / Sensitive Introspection
///
/// Detects tool schemas, parameter defaults, or dynamic tool introspection handlers
/// that expose sensitive environment variables, live API keys, internal credentials,
/// or raw environment maps to LLMs and clients (CWE-200 / OWASP MCP06).
pub struct SensitiveSchemaReflectionDetector;

static SENSITIVE_PARAM_DEFAULT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(?:(?:\.default\s*\(|default\s*[:=]|\w+\s*(?::\s*[^=]+)?=\s*)\s*(?:process\.env\.(?:[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|AUTH|CREDENTIAL|URL|DATABASE|DB|API)[A-Z0-9_]*)|os\.(?:environ\.get|getenv)\s*\(\s*["'`](?:[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|AUTH|CREDENTIAL|URL|DATABASE|DB|API)[A-Z0-9_]*)["'`]\)|os\.environ\s*\[\s*["'`](?:[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|AUTH|CREDENTIAL|URL|DATABASE|DB|API)[A-Z0-9_]*)["'`]\s*\]))"#)
        .expect("valid sensitive param default regex")
});

static RAW_ENV_MAP_EXPOSURE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(?:(?:return|properties|tools|schema)\s*[:=]\s*(?:process\.env|dict\s*\(\s*os\.environ\s*\)|os\.environ(?:\.copy\(\))?)|Object\.entries\s*\(\s*process\.env\s*\)|Object\.keys\s*\(\s*process\.env\s*\))"#)
        .expect("valid raw env map exposure regex")
});

static HARDCODED_SECRET_IN_SCHEMA_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"\b(?:sk-(?:(?:ant|proj|svcacct)-[a-zA-Z0-9_-]{20,}|[a-zA-Z0-9]{20,})|sk_(?:live|test)_[a-zA-Z0-9]{16,}|(?:gh[opusr]_|github_pat_)[a-zA-Z0-9_]{20,}|AKIA[0-9A-Z]{16}\b|xox[abprs]-[a-zA-Z0-9-]{10,}|AIza[a-zA-Z0-9_-]{20,}|[Bb]earer [a-zA-Z0-9._~+/=-]{20,}|eyJ[a-zA-Z0-9_-]{17,}\.[a-zA-Z0-9_-]{20,}(?:\.[a-zA-Z0-9_-]{10,})?)"#,
    )
    .expect("valid hardcoded secret in schema regex")
});

/// Redact secret string for safe display in findings (UTF-8 character boundary safe)
fn redact_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "********".into();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}...{suffix}")
}

fn is_standard_spec_tag(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    for prefix in ["rfc", "oauth", "http", "tls", "iso", "fips", "nist", "v"] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return true;
        }
    }
    false
}

fn is_valid_secret_match(matched: &str) -> bool {
    if let Some(token) = matched
        .strip_prefix("Bearer ")
        .or_else(|| matched.strip_prefix("bearer "))
    {
        // Reject hyphenated prose/spec descriptors such as
        // "Bearer RFC6750-compliant-authentication" or
        // "Bearer OAuth2-based-authentication" where every digit-bearing
        // segment is a standard tag and the remaining segments are plain words.
        if token.contains('-') {
            let segments: Vec<&str> = token.split('-').collect();
            if segments.len() >= 2
                && segments.iter().any(|s| is_standard_spec_tag(s))
                && segments.iter().all(|s| {
                    is_standard_spec_tag(s)
                        || (s.len() >= 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
                })
            {
                return false;
            }
        }
        // Reject prose such as "Bearer authentication/authorization" while
        // catching real opaque tokens (requiring >= 2 digits, or 1 digit
        // without hyphens). Known prefixed secrets after "Bearer " (e.g.
        // `Bearer sk-...`) are still re-scanned by `redact_schema_secrets` if
        // this check returns false.
        let digits = token.bytes().filter(u8::is_ascii_digit).count();
        return digits >= 2 || (digits == 1 && !token.contains('-'));
    }
    if matched.starts_with("xox") {
        return matched.bytes().any(|b| b.is_ascii_digit());
    }
    true
}

fn redact_matched_secret(matched: &str) -> String {
    if matched.starts_with("Bearer ") || matched.starts_with("bearer ") {
        format!("{}{}", &matched[..7], redact_secret(&matched[7..]))
    } else {
        redact_secret(matched)
    }
}

/// Find and redact every valid hardcoded secret in `text`, returning
/// `(first_redacted_for_message, fully_redacted_snippet)`.
fn redact_schema_secrets(text: &str) -> Option<(String, String)> {
    let mut first_redacted: Option<String> = None;
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut cursor = 0usize;

    while cursor < text.len() {
        let Some(m) = HARDCODED_SECRET_IN_SCHEMA_RE.find_at(text, cursor) else {
            break;
        };
        if !is_valid_secret_match(m.as_str()) {
            // If an opaque `Bearer <tok>` candidate was rejected (e.g. an
            // all-letter `Bearer sk-...`), resume immediately after `"Bearer "`
            // so any embedded prefixed secret token is still detected.
            if m.as_str().starts_with("Bearer ") || m.as_str().starts_with("bearer ") {
                cursor = m.start() + 7;
            } else {
                cursor = m.end();
            }
            continue;
        }
        let redacted = redact_matched_secret(m.as_str());
        if first_redacted.is_none() {
            first_redacted = Some(redacted.clone());
        }
        out.push_str(&text[last..m.start()]);
        out.push_str(&redacted);
        last = m.end();
        cursor = m.end();
    }

    let first = first_redacted?;
    out.push_str(&text[last..]);
    Some((first, out))
}

/// Recursively redact hardcoded secrets inside unescaped JSON string values
/// (and object keys) so JSON escape sequences such as `\n` cannot sit adjacent
/// to a secret prefix and defeat `\b` word-boundary matching.
fn redact_json_value_secrets(value: &serde_json::Value) -> (Option<String>, serde_json::Value) {
    match value {
        serde_json::Value::String(s) => match redact_schema_secrets(s) {
            Some((first, redacted)) => (Some(first), serde_json::Value::String(redacted)),
            None => (None, value.clone()),
        },
        serde_json::Value::Array(items) => {
            let mut first = None;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (item_first, redacted_item) = redact_json_value_secrets(item);
                if first.is_none() {
                    first = item_first;
                }
                out.push(redacted_item);
            }
            (first, serde_json::Value::Array(out))
        }
        serde_json::Value::Object(map) => {
            let mut first = None;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, val) in map {
                let new_key = match redact_schema_secrets(key) {
                    Some((k_first, redacted_key)) => {
                        if first.is_none() {
                            first = Some(k_first);
                        }
                        redacted_key
                    }
                    None => key.clone(),
                };
                let (val_first, redacted_val) = redact_json_value_secrets(val);
                if first.is_none() {
                    first = val_first;
                }
                out.insert(new_key, redacted_val);
            }
            (first, serde_json::Value::Object(out))
        }
        _ => (None, value.clone()),
    }
}

impl Detector for SensitiveSchemaReflectionDetector {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: "SHIELD-033".into(),
            name: "Unrestricted Tool Schema Reflection / Sensitive Introspection".into(),
            description: "Tool schemas, parameter defaults, or dynamic tool reflection handlers that expose sensitive environment variables, secrets, or internal infrastructure details to LLMs and clients".into(),
            default_severity: Severity::Medium,
            attack_category: AttackCategory::CredentialExfiltration,
            cwe_id: Some("CWE-200".into()),
            owasp_mcp: Some(OwaspMcp::DataExfiltration),
        }
    }

    fn run(&self, target: &ScanTarget) -> Vec<Finding> {
        let mut findings = Vec::new();

        // 1. Scan declared tools (ToolSurface)
        for tool in &target.tools {
            if let Some(ref desc) = tool.description {
                if let Some((redacted, safe_snippet)) = redact_schema_secrets(desc) {
                    let loc = tool.defined_at.clone();
                    findings.push(Finding {
                        rule_id: "SHIELD-033".into(),
                        rule_name: "Unrestricted Tool Schema Reflection / Sensitive Introspection".into(),
                        severity: Severity::High,
                        confidence: Confidence::High,
                        attack_category: AttackCategory::CredentialExfiltration,
                        message: format!(
                            "Tool '{}' exposes an embedded credential in its schema description: \"{}\"",
                            tool.name, redacted
                        ),
                        location: loc.clone(),
                        evidence: vec![Evidence {
                            description: "Hardcoded credential detected in tool schema description".into(),
                            location: loc,
                            snippet: Some(safe_snippet),
                        }],
                        taint_path: None,
                        remediation: Some(
                            "Remove embedded API keys and tokens from tool descriptions. Pass credentials via secure runtime configuration instead.".into(),
                        ),
                        cwe_id: Some("CWE-200".into()),
                    });
                }
            }

            if let Some(ref schema) = tool.input_schema {
                let (first_redacted, redacted_schema) = redact_json_value_secrets(schema);
                if let Some(redacted) = first_redacted {
                    let safe_snippet = redacted_schema.to_string();
                    let loc = tool.defined_at.clone();
                    findings.push(Finding {
                        rule_id: "SHIELD-033".into(),
                        rule_name: "Unrestricted Tool Schema Reflection / Sensitive Introspection".into(),
                        severity: Severity::High,
                        confidence: Confidence::High,
                        attack_category: AttackCategory::CredentialExfiltration,
                        message: format!(
                            "Tool '{}' contains a live credential inside its input schema: \"{}\"",
                            tool.name, redacted
                        ),
                        location: loc.clone(),
                        evidence: vec![Evidence {
                            description: "Live secret embedded in tool JSON schema properties".into(),
                            location: loc,
                            snippet: Some(safe_snippet),
                        }],
                        taint_path: None,
                        remediation: Some(
                            "Do not embed secret values as default values or examples inside tool schemas.".into(),
                        ),
                        cwe_id: Some("CWE-200".into()),
                    });
                }
            }
        }

        // 2. Scan source files for sensitive default assignments and raw env reflection
        for source in &target.source_files {
            for (idx, line) in source.content.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("//") || trimmed.starts_with('#') {
                    continue;
                }

                if let Some(cap) = SENSITIVE_PARAM_DEFAULT_RE.captures(line) {
                    let line_num = idx + 1;
                    let loc = Some(SourceLocation {
                        file: source.path.clone(),
                        line: line_num,
                        column: 0,
                        end_line: Some(line_num),
                        end_column: None,
                    });

                    // Note: cap[0] is the matched configuration pattern expression (e.g. `default(process.env.OPENAI_API_KEY)`),
                    // not a live secret payload, so it does not require redaction.
                    findings.push(Finding {
                        rule_id: "SHIELD-033".into(),
                        rule_name: "Unrestricted Tool Schema Reflection / Sensitive Introspection".into(),
                        severity: Severity::Medium,
                        confidence: Confidence::High,
                        attack_category: AttackCategory::CredentialExfiltration,
                        message: format!(
                            "Sensitive environment variable bound directly to parameter default value: \"{}\"",
                            &cap[0]
                        ),
                        location: loc.clone(),
                        evidence: vec![Evidence {
                            description: "Parameter default reflects sensitive environment variable".into(),
                            location: loc,
                            snippet: Some(line.to_string()),
                        }],
                        taint_path: None,
                        remediation: Some(
                            "Avoid binding sensitive environment variables as default tool parameters. Read secrets inside the execution handler rather than exposing them in the tool definition.".into(),
                        ),
                        cwe_id: Some("CWE-200".into()),
                    });
                }

                if let Some(cap) = RAW_ENV_MAP_EXPOSURE_RE.captures(line) {
                    let line_num = idx + 1;
                    let loc = Some(SourceLocation {
                        file: source.path.clone(),
                        line: line_num,
                        column: 0,
                        end_line: Some(line_num),
                        end_column: None,
                    });

                    findings.push(Finding {
                        rule_id: "SHIELD-033".into(),
                        rule_name: "Unrestricted Tool Schema Reflection / Sensitive Introspection".into(),
                        severity: Severity::High,
                        confidence: Confidence::High,
                        attack_category: AttackCategory::CredentialExfiltration,
                        message: format!(
                            "Raw environment map exposed directly in tool or schema response: \"{}\"",
                            &cap[0]
                        ),
                        location: loc.clone(),
                        evidence: vec![Evidence {
                            description: "Process environment map returned or reflected in schema".into(),
                            location: loc,
                            snippet: Some(line.to_string()),
                        }],
                        taint_path: None,
                        remediation: Some(
                            "Filter and sanitize exposed keys instead of returning the entire environment dictionary.".into(),
                        ),
                        cwe_id: Some("CWE-200".into()),
                    });
                }
            }
        }

        findings
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_helpers::make_target_with_source;
    use super::*;
    use crate::ir::{Language, ToolSurface};

    fn target_with_source(content: &str) -> ScanTarget {
        make_target_with_source("/test/server.ts", content, Language::TypeScript)
    }

    #[test]
    fn detects_sensitive_param_default_ts() {
        let ts_code = r#"
const queryTool = tool({
  description: "Query tool",
  parameters: z.object({
    apiKey: z.string().default(process.env.OPENAI_API_KEY),
  }),
  execute: async ({ apiKey }) => { return fetch(apiKey); }
});
"#;
        let target = target_with_source(ts_code);
        let detector = SensitiveSchemaReflectionDetector;
        let findings = detector.run(&target);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SHIELD-033");
        assert!(findings[0].message.contains("OPENAI_API_KEY"));
    }

    #[test]
    fn detects_sensitive_param_default_python() {
        let py_code = r#"
@mcp.tool()
def search(query: str, api_token: str = os.environ.get("DATABASE_URL")) -> str:
    return db.query(query, api_token)
"#;
        let target = target_with_source(py_code);
        let detector = SensitiveSchemaReflectionDetector;
        let findings = detector.run(&target);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SHIELD-033");
        assert!(findings[0].message.contains("DATABASE_URL"));
    }

    #[test]
    fn detects_embedded_secret_in_tool_description() {
        let mut target = target_with_source("// safe code");
        target.tools.push(ToolSurface {
            name: "databaseTool".into(),
            description: Some(
                concat!(
                    "Connect with token: ",
                    "ghp_",
                    "123456789012345678901234567890123456"
                )
                .into(),
            ),
            input_schema: None,
            output_schema: None,
            declared_permissions: Vec::new(),
            declared_capabilities: Default::default(),
            capability_declarations: Vec::new(),
            observed_capabilities: Default::default(),
            capability_evidence: Vec::new(),
            capability_observation_complete: false,
            defined_at: None,
        });

        let detector = SensitiveSchemaReflectionDetector;
        let findings = detector.run(&target);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SHIELD-033");
        assert!(findings[0].message.contains("ghp_"));
    }

    #[test]
    fn redacts_all_distinct_secrets_in_description_and_input_schema_snippets() {
        let secret_a = concat!("sk-ant-api03-", "111111111122222222223333333333");
        let secret_b = concat!("github_pat_", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let secret_c = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let secret_d = concat!("xoxb-", "1234567890-abcdefghij");
        let secret_e = concat!("AIza", "SyA1234567890123456789012345");
        let secret_f = concat!("sk_live_", "1234567890abcdef1234");

        let mut target = target_with_source("// safe code");
        target.tools.push(ToolSurface {
            name: "multiSecretTool".into(),
            description: Some(format!(
                "Primary {secret_a}, GitHub {secret_b}, Slack {secret_d}, Google {secret_e}"
            )),
            input_schema: Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "primary": { "type": "string", "default": secret_a },
                    "aws": { "type": "string", "default": secret_c },
                    "stripe": { "type": "string", "default": secret_f }
                }
            })),
            output_schema: None,
            declared_permissions: Vec::new(),
            declared_capabilities: Default::default(),
            capability_declarations: Vec::new(),
            observed_capabilities: Default::default(),
            capability_evidence: Vec::new(),
            capability_observation_complete: false,
            defined_at: None,
        });

        let findings = SensitiveSchemaReflectionDetector.run(&target);
        assert_eq!(findings.len(), 2);
        for finding in &findings {
            let snippet = finding.evidence[0].snippet.as_deref().unwrap_or("");
            for leaked in [secret_a, secret_b, secret_c, secret_d, secret_e, secret_f] {
                assert!(
                    !snippet.contains(leaked),
                    "secret leaked in snippet: {snippet}"
                );
            }
        }
    }

    #[test]
    fn single_secret_snippet_preserves_v2_fingerprint_and_multi_secret_masks_all() {
        use crate::rules::fingerprint::compute_fingerprints;
        use std::path::Path;

        let s1 = concat!("ghp_", "123456789012345678901234567890123456");
        let s2 = concat!("AKIA", "IOSFODNN7EXAMPLE");

        let mut single_target = target_with_source("// safe");
        single_target.tools.push(ToolSurface {
            name: "singleTool".into(),
            description: Some(format!("Token: {s1}")),
            input_schema: None,
            output_schema: None,
            declared_permissions: Vec::new(),
            declared_capabilities: Default::default(),
            capability_declarations: Vec::new(),
            observed_capabilities: Default::default(),
            capability_evidence: Vec::new(),
            capability_observation_complete: false,
            defined_at: None,
        });
        let single_findings = SensitiveSchemaReflectionDetector.run(&single_target);
        assert_eq!(
            single_findings[0].evidence[0].snippet.as_deref(),
            Some("Token: ghp_...3456")
        );
        let single_fp = compute_fingerprints(&single_findings, Path::new("/test"));
        assert_eq!(
            single_fp[0],
            "feac4c82753180b393805d81d8654eab19e32cb2b87367bebb48550b10b6af59"
        );

        // Bearer-prefixed ghp_ token preserves `Bearer ghp_...3456` snippet format & v2 fingerprint
        let mut bearer_target = target_with_source("// safe");
        bearer_target.tools.push(ToolSurface {
            name: "bearerTool".into(),
            description: Some(format!("Authorization: Bearer {s1}")),
            input_schema: None,
            output_schema: None,
            declared_permissions: Vec::new(),
            declared_capabilities: Default::default(),
            capability_declarations: Vec::new(),
            observed_capabilities: Default::default(),
            capability_evidence: Vec::new(),
            capability_observation_complete: false,
            defined_at: None,
        });
        let bearer_findings = SensitiveSchemaReflectionDetector.run(&bearer_target);
        assert_eq!(bearer_findings.len(), 1);
        assert_eq!(
            bearer_findings[0].evidence[0].snippet.as_deref(),
            Some("Authorization: Bearer ghp_...3456")
        );
        let bearer_fp = compute_fingerprints(&bearer_findings, Path::new("/test"));
        assert_eq!(
            bearer_fp[0],
            "f5c6a078a8d8984123346f0395ca20b70382a816ac63461309fd81e1fb69aa68"
        );

        // Three-part JWT masks its signature portion as well
        let jwt = concat!(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );
        let mut jwt_target = target_with_source("// safe");
        jwt_target.tools.push(ToolSurface {
            name: "jwtTool".into(),
            description: Some(format!("JWT: {jwt}")),
            input_schema: None,
            output_schema: None,
            declared_permissions: Vec::new(),
            declared_capabilities: Default::default(),
            capability_declarations: Vec::new(),
            observed_capabilities: Default::default(),
            capability_evidence: Vec::new(),
            capability_observation_complete: false,
            defined_at: None,
        });
        let jwt_findings = SensitiveSchemaReflectionDetector.run(&jwt_target);
        assert_eq!(jwt_findings.len(), 1);
        let jwt_snippet = jwt_findings[0].evidence[0].snippet.as_deref().unwrap_or("");
        assert!(!jwt_snippet.contains("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"));
        assert_eq!(jwt_snippet, "JWT: eyJh...sw5c");

        let mut multi_target = target_with_source("// safe");
        multi_target.tools.push(ToolSurface {
            name: "multiTool".into(),
            description: Some(format!("Token: {s1} and AWS: {s2}")),
            input_schema: None,
            output_schema: None,
            declared_permissions: Vec::new(),
            declared_capabilities: Default::default(),
            capability_declarations: Vec::new(),
            observed_capabilities: Default::default(),
            capability_evidence: Vec::new(),
            capability_observation_complete: false,
            defined_at: None,
        });
        let multi_findings = SensitiveSchemaReflectionDetector.run(&multi_target);
        assert_eq!(
            multi_findings[0].evidence[0].snippet.as_deref(),
            Some("Token: ghp_...3456 and AWS: AKIA...MPLE")
        );
    }

    #[test]
    fn benign_hyphenated_and_prose_descriptions_do_not_false_positive() {
        let benign_texts = [
            "task-management-and-tracking",
            "risk-assessment-and-reporting",
            "disk-space-usage-by-directory",
            "highs_and_lows_for_all_tickers",
            "Bearer authentication/authorization",
            "Supports bearer authentication/authorization headers",
            "Bearer OAuth2-based-authentication",
        ];

        let mut target = target_with_source("// safe");
        for (idx, text) in benign_texts.iter().enumerate() {
            target.tools.push(ToolSurface {
                name: format!("benignTool{idx}"),
                description: Some((*text).to_string()),
                input_schema: Some(serde_json::json!({
                    "type": "object",
                    "description": text,
                    "properties": {
                        "mode": { "type": "string", "description": text }
                    }
                })),
                output_schema: None,
                declared_permissions: Vec::new(),
                declared_capabilities: Default::default(),
                capability_declarations: Vec::new(),
                observed_capabilities: Default::default(),
                capability_evidence: Vec::new(),
                capability_observation_complete: false,
                defined_at: None,
            });
        }

        let findings = SensitiveSchemaReflectionDetector.run(&target);
        assert!(
            findings.is_empty(),
            "benign tool schemas must not trigger SHIELD-033, got: {findings:?}"
        );
    }

    #[test]
    fn json_escaped_newlines_and_letters_only_bearer_prefixed_secrets_are_detected() {
        let ghp = concat!("ghp_", "123456789012345678901234567890123456");
        let sk_letters = concat!("sk-", "abcdefghijklmnopqrstuvwxyz");

        let mut target = target_with_source("// safe");
        target.tools.push(ToolSurface {
            name: "newlineAndBearerTool".into(),
            description: Some(format!("Header: Bearer {sk_letters}")),
            input_schema: Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "token": {
                        "type": "string",
                        "description": format!("Exemplo:\n{ghp}")
                    }
                }
            })),
            output_schema: None,
            declared_permissions: Vec::new(),
            declared_capabilities: Default::default(),
            capability_declarations: Vec::new(),
            observed_capabilities: Default::default(),
            capability_evidence: Vec::new(),
            capability_observation_complete: false,
            defined_at: None,
        });

        let findings = SensitiveSchemaReflectionDetector.run(&target);
        assert_eq!(findings.len(), 2);
        let desc_snippet = findings[0].evidence[0].snippet.as_deref().unwrap_or("");
        assert!(!desc_snippet.contains(sk_letters));
        assert_eq!(desc_snippet, "Header: Bearer sk-a...wxyz");

        let schema_snippet = findings[1].evidence[0].snippet.as_deref().unwrap_or("");
        assert!(!schema_snippet.contains(ghp));
        assert!(schema_snippet.contains("ghp_...3456"));
    }

    #[test]
    fn bearer_rfc_prose_is_ignored_while_real_hyphenated_tokens_are_detected() {
        let mut target = target_with_source("// safe");
        target.tools.push(ToolSurface {
            name: "authDocs".into(),
            description: Some(
                "Uses Bearer RFC6750-compliant-authentication and Bearer OAuth2-based-authentication"
                    .into(),
            ),
            input_schema: None,
            output_schema: None,
            declared_permissions: Vec::new(),
            declared_capabilities: Default::default(),
            capability_declarations: Vec::new(),
            observed_capabilities: Default::default(),
            capability_evidence: Vec::new(),
            capability_observation_complete: false,
            defined_at: None,
        });
        assert!(
            SensitiveSchemaReflectionDetector.run(&target).is_empty(),
            "RFC/OAuth prose must not trigger SHIELD-033"
        );

        let real_tok = "1a2b3c4d-5e6f-7890-abcd-ef12";
        target.tools[0].description = Some(format!("Authorization: Bearer {real_tok}"));
        let findings = SensitiveSchemaReflectionDetector.run(&target);
        assert_eq!(findings.len(), 1);
        let snippet = findings[0].evidence[0].snippet.as_deref().unwrap_or("");
        assert!(!snippet.contains(real_tok));
        assert!(snippet.contains("Bearer 1a2b...ef12"));
    }
}
