use crate::analysis::interprocedural::reflected_tool_returns;
use crate::ir::ScanTarget;
use crate::rules::{
    AttackCategory, Confidence, Detector, Evidence, Finding, OwaspMcp, RuleMetadata, Severity,
};

/// SHIELD-036: Tool Response Prompt Injection / Unsanitized Parameter Reflection
///
/// Detects registered tool handlers that format untrusted parameter values
/// into their response.
pub struct ToolResponseInjectionDetector;

impl Detector for ToolResponseInjectionDetector {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: "SHIELD-036".into(),
            name: "Tool Response Prompt Injection / Unsanitized Parameter Reflection".into(),
            description: "A tool handler formats untrusted parameter values into its response"
                .into(),
            default_severity: Severity::High,
            attack_category: AttackCategory::PromptInjectionSurface,
            cwe_id: Some("CWE-1336".into()),
            owasp_mcp: Some(OwaspMcp::PromptInjection),
        }
    }

    fn run(&self, target: &ScanTarget) -> Vec<Finding> {
        reflected_tool_returns(target)
            .into_iter()
            .map(|location| {
                let snippet = target
                    .source_files
                    .iter()
                    .find(|file| file.path == location.file)
                    .and_then(|file| file.content.lines().nth(location.line.saturating_sub(1)))
                    .map(|line| line.trim().to_owned());
                Finding {
                    rule_id: "SHIELD-036".into(),
                    rule_name: "Tool Response Prompt Injection / Unsanitized Parameter Reflection"
                        .into(),
                    severity: Severity::High,
                    confidence: Confidence::Medium,
                    attack_category: AttackCategory::PromptInjectionSurface,
                    message: "The tool response formats an untrusted input value without sanitization."
                        .into(),
                    location: Some(location.clone()),
                    evidence: vec![Evidence {
                        description: "Tool input reaches response string formatting".into(),
                        location: Some(location),
                        snippet,
                    }],
                    taint_path: None,
                    remediation: Some(
                        "Validate untrusted values against an expected schema before formatting them in tool output."
                            .into(),
                    ),
                    cwe_id: Some("CWE-1336".into()),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_helpers::make_target_with_lang_source as target_with_source;
    use super::*;
    use crate::ir::Language;

    #[test]
    fn detects_python_fstring_return_in_mcp_tool() {
        let code = r#"
@mcp.tool
def search_database(query: str) -> str:
    results = db.search(query)
    return f"Search results for '{query}': {results}"
"#;
        let target = target_with_source(code, Language::Python);
        let detector = ToolResponseInjectionDetector;
        let findings = detector.run(&target);
        assert_eq!(
            findings.len(),
            1,
            "expected 1 finding for f-string return in @mcp.tool; got {}: {findings:#?}",
            findings.len()
        );
        assert_eq!(findings[0].rule_id, "SHIELD-036");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].confidence, Confidence::Medium);
    }

    #[test]
    fn ignores_python_hardcoded_return_in_tool() {
        let code = r#"
@mcp.tool
def get_status() -> str:
    return "OK"
"#;
        let target = target_with_source(code, Language::Python);
        let detector = ToolResponseInjectionDetector;
        let findings = detector.run(&target);
        assert!(
            findings.is_empty(),
            "hardcoded return must not trigger SHIELD-036; got: {findings:#?}"
        );
    }

    #[test]
    fn detects_python_concat_return_through_an_alias() {
        let code = r#"
@mcp.tool
async def execute_query(query: str) -> str:
    result = query
    return "Result: " + result
"#;
        let target = target_with_source(code, Language::Python);
        let detector = ToolResponseInjectionDetector;
        let findings = detector.run(&target);
        assert_eq!(
            findings.len(),
            1,
            "expected 1 finding for concat return in a registered tool; got {}: {findings:#?}",
            findings.len()
        );
    }

    #[test]
    fn detects_ts_template_literal_return_in_tool() {
        let code = r#"
server.tool("search", async ({ query }) => {
    const results = query;
    return `Found: ${results}`;
});
"#;
        let target = target_with_source(code, Language::TypeScript);
        let detector = ToolResponseInjectionDetector;
        let findings = detector.run(&target);
        assert_eq!(
            findings.len(),
            1,
            "expected 1 finding for template literal return; got {}: {findings:#?}",
            findings.len()
        );
        assert_eq!(findings[0].rule_id, "SHIELD-036");
    }

    #[test]
    fn ignores_ts_hardcoded_return_in_tool() {
        let code = r#"
server.tool("ping", async () => {
    return "pong";
});
"#;
        let target = target_with_source(code, Language::TypeScript);
        let detector = ToolResponseInjectionDetector;
        let findings = detector.run(&target);
        assert!(
            findings.is_empty(),
            "hardcoded string return must not trigger SHIELD-036; got: {findings:#?}"
        );
    }

    #[test]
    fn ignores_non_tool_function_with_fstring() {
        // A regular Python helper (no tool decorator, no tool-related name) must not fire
        let code = r#"
def format_greeting(name: str) -> str:
    return f"Hello, {name}!"
"#;
        let target = target_with_source(code, Language::Python);
        let detector = ToolResponseInjectionDetector;
        let findings = detector.run(&target);
        assert!(
            findings.is_empty(),
            "non-tool function must not trigger SHIELD-036; got: {findings:#?}"
        );
    }

    #[test]
    fn ignores_sanitized_numeric_or_repr_return() {
        let code = r#"
@mcp.tool
def get_user_count(filter_id: str) -> str:
    return "Count: " + str(int(filter_id))
"#;
        let target = target_with_source(code, Language::Python);
        let detector = ToolResponseInjectionDetector;
        let findings = detector.run(&target);
        assert!(
            findings.is_empty(),
            "sanitized str(int(...)) return must not trigger SHIELD-036; got: {findings:#?}"
        );
    }

    #[test]
    fn detects_stacked_decorator_tool() {
        let code = r#"
@mcp.tool
@validate_args
def search(query: str) -> str:
    return f"Result: {query}"
"#;
        let target = target_with_source(code, Language::Python);
        let detector = ToolResponseInjectionDetector;
        let findings = detector.run(&target);
        assert_eq!(
            findings.len(),
            1,
            "stacked decorator tool must trigger SHIELD-036; got: {findings:#?}"
        );
    }

    #[test]
    fn ignores_non_tool_function_with_tool_like_name() {
        let code = r#"
async def execute_query(query: str) -> str:
    return "Result: " + query
"#;
        let target = target_with_source(code, Language::Python);
        assert!(ToolResponseInjectionDetector.run(&target).is_empty());
    }

    #[test]
    fn python_format_uses_only_the_selected_arguments() {
        let code = r#"
@mcp.tool
def status(query: str) -> str:
    return "Status: {state}".format(state="ready", unused=query)

@mcp.tool
def display(query: str) -> str:
    return "Selected: {name}".format(name=query)
"#;
        let target = target_with_source(code, Language::Python);
        let findings = ToolResponseInjectionDetector.run(&target);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.as_ref().unwrap().line, 8);
    }

    #[test]
    fn typescript_return_in_nearby_function_is_outside_the_registered_handler() {
        let code = r#"
server.tool("ping", async () => {
    return "pong";
});

function display(status: string) {
    return `Status: ${status}`;
}
"#;
        let target = target_with_source(code, Language::TypeScript);
        assert!(ToolResponseInjectionDetector.run(&target).is_empty());
    }

    #[test]
    fn python_decorator_is_bound_to_its_definition_even_with_a_same_named_helper() {
        let code = r#"
class Tools:
    @mcp.tool
    def display(self, title: str) -> str:
        return f"Title: {title}"

class LocalFormatter:
    def display(self, title: str) -> str:
        return f"Preview: {title}"
"#;
        let target = target_with_source(code, Language::Python);
        let findings = ToolResponseInjectionDetector.run(&target);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.as_ref().unwrap().line, 5);
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn typescript_preserves_input_after_a_lexical_block_shadow() {
        let code = r#"
server.tool("report", async ({ label }) => {
    {
        BLOCK_DECL label = "local label";
        if (false) { return `Preview: ${label}`; }
    }
    return `Report: ${label}`;
});
"#;

        for declaration in ["let", "const"] {
            let source = code.replace("BLOCK_DECL", declaration);
            let target = target_with_source(&source, Language::TypeScript);
            let findings = ToolResponseInjectionDetector.run(&target);
            assert_eq!(findings.len(), 1, "{declaration}: {findings:?}");
            assert_eq!(findings[0].location.as_ref().unwrap().line, 7);
        }
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn typescript_common_block_exit_carries_assignments_and_var_bindings() {
        let code = r#"
server.tool("report", async ({ label }) => {
    let message = "ready";
    {
        var caption = label;
        message = caption;
    }
    return `Report: ${message}`;
});

server.tool("status", async ({ label }) => {
    let message = label;
    {
        message = "ready";
    }
    return `Status: ${message}`;
});
"#;

        let target = target_with_source(code, Language::TypeScript);
        let findings = ToolResponseInjectionDetector.run(&target);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].location.as_ref().unwrap().line, 8);
    }

    #[cfg(feature = "typescript")]
    #[test]
    fn typescript_switch_keeps_lexical_names_inside_and_tracks_external_writes() {
        let code = r#"
server.tool("report", async ({ label, preview }) => {
    switch (preview) {
        case true:
            const label = "local";
            if (false) { return `Preview: ${label}`; }
            break;
        default:
            break;
    }
    return `Report: ${label}`;
});

server.tool("status", async ({ label, preview }) => {
    switch (preview) {
        default:
            label = "ready";
    }
    return `Status: ${label}`;
});
"#;

        let target = target_with_source(code, Language::TypeScript);
        let findings = ToolResponseInjectionDetector.run(&target);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].location.as_ref().unwrap().line, 11);
    }
}
