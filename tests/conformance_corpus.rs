//! Cross-language conformance corpus verification (Rust side).
//!
//! Executes the exact JSON fixtures under `tests/fixtures/conformance/` that
//! are also verified by `python/tests/test_conformance_corpus.py` and
//! `vscode/src/test/conformance.test.ts`.

use std::path::{Path, PathBuf};

use agentshield::ir::SourceLocation;
use agentshield::rules::fingerprint::compute_fingerprints;
use agentshield::rules::{AttackCategory, Confidence, Evidence, Finding, Severity};
use serde_json::Value;

fn load_corpus(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/conformance")
        .join(name);
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "failed to read conformance fixture {}: {err}",
            path.display()
        )
    });
    serde_json::from_str(&raw).expect("conformance fixture must be valid JSON")
}

#[test]
fn report_contract_golden_v2_fingerprints_and_autofixable_parity() {
    let doc = load_corpus("report_contract_vectors.json");
    let scan_root = Path::new(doc["scan_root"].as_str().unwrap());
    let cases = doc["golden_fingerprints_v2"].as_array().unwrap();

    let findings: Vec<Finding> = cases
        .iter()
        .map(|case| {
            let location = case["file"].as_str().map(|file| SourceLocation {
                file: PathBuf::from(file),
                line: case["line"].as_u64().unwrap() as usize,
                column: case["column"].as_u64().unwrap() as usize,
                end_line: None,
                end_column: None,
            });
            let evidence = case["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .map(|ev| Evidence {
                    description: ev["description"].as_str().unwrap().to_owned(),
                    location: None,
                    snippet: ev["snippet"].as_str().map(str::to_owned),
                })
                .collect();
            Finding {
                rule_id: case["rule_id"].as_str().unwrap().to_owned(),
                rule_name: "Conformance".to_owned(),
                severity: Severity::High,
                confidence: Confidence::High,
                attack_category: AttackCategory::CommandInjection,
                message: case["message"].as_str().unwrap().to_owned(),
                location,
                evidence,
                taint_path: None,
                remediation: None,
                cwe_id: None,
            }
        })
        .collect();

    let computed = compute_fingerprints(&findings, scan_root);
    for ((case, finding), actual_fp) in cases.iter().zip(findings.iter()).zip(computed.iter()) {
        let id = case["id"].as_str().unwrap();
        let expected_fp = case["expected_v2_fingerprint"].as_str().unwrap();
        let expected_fixable = case["expect_autofixable"].as_bool().unwrap();
        assert_eq!(
            actual_fp, expected_fp,
            "golden scheme-v2 fingerprint drift on vector {id}"
        );
        assert_eq!(
            finding.is_autofixable(),
            expected_fixable,
            "autofixable contract drift on vector {id}"
        );
    }
}

#[cfg(feature = "runtime-guard")]
#[test]
fn runtime_guard_matches_shared_ssrf_conformance_corpus() {
    use agentshield::runtime::{
        RuntimeAction, RuntimeEvent, RuntimeEventSource, RuntimeSchemaVersion, RuntimeVerdict,
        evaluate_runtime_event,
    };

    let doc = load_corpus("ssrf_vectors.json");
    for case in doc["detection_mode"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let expect_block = case["expect_block"].as_bool().unwrap();

        let event = RuntimeEvent {
            schema_version: RuntimeSchemaVersion::V1,
            source: RuntimeEventSource::Mcp,
            action: RuntimeAction::ToolCall,
            tool_name: Some("conformance.fetch".to_owned()),
            command: None,
            url: None,
            path: None,
            arguments: serde_json::json!({ "target": input }),
            redacted: false,
        };
        let result = evaluate_runtime_event(event);
        let blocked = result.verdict == RuntimeVerdict::Block;
        assert_eq!(
            blocked, expect_block,
            "runtime guard SSRF verdict mismatch on vector {id} ({input:?}): {:?}",
            result.verdict
        );
    }
}

#[cfg(feature = "runtime-guard")]
#[test]
fn rust_redaction_matches_shared_redaction_conformance_corpus() {
    use agentshield::runtime::{
        RuntimeAction, RuntimeEvent, RuntimeEventSource, RuntimeSchemaVersion,
        redact_runtime_event, redact_text,
    };

    let doc = load_corpus("redaction_vectors.json");

    for case in doc["text_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let input: String = case["parts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap())
            .collect();
        let expect_changed = case["expect_changed"].as_bool().unwrap();

        let report = redact_text(&input);
        assert_eq!(
            report.redacted_text != input,
            expect_changed,
            "text redaction change mismatch on vector {id}: input={input:?} output={:?}",
            report.redacted_text
        );
        for forbidden in case["must_not_contain"].as_array().unwrap() {
            let needle = forbidden.as_str().unwrap();
            assert!(
                !report.redacted_text.contains(needle),
                "text redaction leaked {needle:?} on vector {id}: {:?}",
                report.redacted_text
            );
        }
    }

    for case in doc["structured_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let payload = case["payload"].clone();
        let expect_changed = case["expect_changed"].as_bool().unwrap();

        let event = RuntimeEvent {
            schema_version: RuntimeSchemaVersion::V1,
            source: RuntimeEventSource::Mcp,
            action: RuntimeAction::ToolCall,
            tool_name: Some("conformance.redact".to_owned()),
            command: None,
            url: None,
            path: None,
            arguments: payload.clone(),
            redacted: false,
        };
        let (redacted_event, redactions) = redact_runtime_event(event);
        assert_eq!(
            !redactions.is_empty(),
            expect_changed,
            "structured redaction change mismatch on vector {id}: {:?}",
            redacted_event.arguments
        );
        let serialized = serde_json::to_string(&redacted_event.arguments).unwrap();
        for forbidden in case["must_not_contain"].as_array().unwrap() {
            let needle = forbidden.as_str().unwrap();
            assert!(
                !serialized.contains(needle),
                "structured redaction leaked {needle:?} on vector {id}: {serialized}"
            );
        }
    }
}

fn load_schema(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schemas")
        .join(name);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read schema {}: {err}", path.display()));
    serde_json::from_str(&raw).expect("canonical JSON Schema must be valid JSON")
}

fn assert_required_keys(obj: &Value, schema_node: &Value, label: &str) {
    let map = obj
        .as_object()
        .unwrap_or_else(|| panic!("{label} must be a JSON object"));
    if let Some(required) = schema_node["required"].as_array() {
        for key in required {
            let name = key.as_str().unwrap();
            assert!(
                map.contains_key(name),
                "{label} is missing required schema property {name:?}"
            );
        }
    }
}

#[test]
fn canonical_json_schemas_match_live_cli_report_and_status_artifacts() {
    use std::process::Command;

    let report_schema = load_schema("scan-report.schema.json");
    let status_schema = load_schema("scan-status-v1.schema.json");

    assert_eq!(
        report_schema["properties"]["schema_version"]["const"],
        "1.0.0"
    );
    assert_eq!(
        status_schema["properties"]["schema_version"]["const"],
        "scan-status-v1"
    );

    let severities: Vec<&str> = report_schema["$defs"]["Severity"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let confidences: Vec<&str> = report_schema["$defs"]["Confidence"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let categories: Vec<&str> = report_schema["$defs"]["AttackCategory"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let outcomes: Vec<&str> = status_schema["properties"]["outcome"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();

    let tmp = tempfile::tempdir().unwrap();
    for (fixture, expected_code, expected_outcome) in [
        ("tests/fixtures/mcp_servers/safe_calculator", 0, "passed"),
        (
            "tests/fixtures/mcp_servers/vuln_cmd_inject",
            1,
            "failed_policy",
        ),
    ] {
        let status_file = tmp.path().join(format!("{expected_outcome}.status.json"));
        let out = Command::new(env!("CARGO_BIN_EXE_agentshield"))
            .args([
                "scan",
                fixture,
                "--format",
                "json",
                "--status-file",
                status_file.to_str().unwrap(),
            ])
            .output()
            .expect("run agentshield scan");
        assert_eq!(out.status.code(), Some(expected_code));

        let status: Value =
            serde_json::from_str(&std::fs::read_to_string(&status_file).unwrap()).unwrap();
        assert_required_keys(&status, &status_schema, "scan-status-v1");
        assert_eq!(status["schema_version"], "scan-status-v1");
        assert_eq!(status["exit_code"], expected_code);
        assert_eq!(status["outcome"], expected_outcome);
        assert!(outcomes.contains(&status["outcome"].as_str().unwrap()));

        let report: Value = serde_json::from_slice(&out.stdout).expect("valid JSON report");
        assert_required_keys(&report, &report_schema, "ScanReport");
        assert_required_keys(
            &report["summary"],
            &report_schema["$defs"]["ScanSummary"],
            "summary",
        );
        assert_required_keys(
            &report["verdict"],
            &report_schema["$defs"]["PolicyVerdict"],
            "verdict",
        );
        assert_eq!(
            report["verdict"]["pass"].as_bool(),
            Some(expected_code == 0)
        );
        assert_eq!(
            report["verdict"]["effective_findings"].as_u64(),
            status["finding_count"].as_u64()
        );
        for finding in report["findings"].as_array().unwrap() {
            assert_required_keys(finding, &report_schema["$defs"]["Finding"], "finding");
            assert!(severities.contains(&finding["severity"].as_str().unwrap()));
            assert!(confidences.contains(&finding["confidence"].as_str().unwrap()));
            assert!(categories.contains(&finding["attack_category"].as_str().unwrap()));
            let fp = finding["fingerprint"].as_str().unwrap();
            assert_eq!(fp.len(), 64);
            assert!(fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            assert!(finding["autofixable"].is_boolean());
        }
    }

    // Verify `no_adapter` scan-status-v1 contract as well.
    let empty_dir = tmp.path().join("empty");
    std::fs::create_dir(&empty_dir).unwrap();
    let no_adapter_status = tmp.path().join("no-adapter.status.json");
    let out = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .args([
            "scan",
            empty_dir.to_str().unwrap(),
            "--format",
            "json",
            "--status-file",
            no_adapter_status.to_str().unwrap(),
        ])
        .output()
        .expect("run agentshield on empty dir");
    assert_eq!(out.status.code(), Some(2));
    let status: Value =
        serde_json::from_str(&std::fs::read_to_string(&no_adapter_status).unwrap()).unwrap();
    assert_required_keys(&status, &status_schema, "no_adapter scan-status-v1");
    assert_eq!(status["outcome"], "no_adapter");
    assert_eq!(status["exit_code"], 2);
    assert_eq!(status["finding_count"], 0);
}
