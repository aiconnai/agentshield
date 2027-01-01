use std::path::Path;

use serde::Serialize;

use crate::coverage::{
    CoverageEntry, DetailedCoverageEntry, MAX_REPORTED_COVERAGE_ENTRIES, ParserCoverage,
    ScanCoverage, ScanCoverageDetails, ScanLoadWork,
};
use crate::error::Result;
use crate::rules::policy::PolicyVerdict;
use crate::rules::{Finding, OwaspMcp, RuleMetadata, Severity};

/// A finding entry with an attached fingerprint, OWASP MCP mapping, and autofix metadata for JSON output.
#[derive(Serialize)]
struct FindingWithFingerprint<'a> {
    #[serde(flatten)]
    finding: &'a Finding,
    fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    owasp_mcp: Option<OwaspMcp>,
    autofixable: bool,
}

/// Summary counts of findings by severity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsonSummary {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl JsonSummary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut summary = Self {
            total: findings.len(),
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
        };
        for f in findings {
            match f.severity {
                Severity::Critical => summary.critical += 1,
                Severity::High => summary.high += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Low => summary.low += 1,
                Severity::Info => summary.info += 1,
            }
        }
        summary
    }
}

#[derive(Serialize)]
struct JsonReport<'a> {
    schema_version: &'static str,
    tool_version: &'static str,
    target: &'a str,
    scan_root: String,
    generated_at: String,
    summary: JsonSummary,
    verdict: &'a PolicyVerdict,
    findings: Vec<FindingWithFingerprint<'a>>,
    /// Additive: absent unless the caller supplies scan coverage.
    #[serde(skip_serializing_if = "Option::is_none")]
    coverage: Option<JsonCoverage<'a>>,
}

/// File and parser coverage. Existing skipped-path fields remain stable.
#[derive(Serialize)]
struct JsonCoverage<'a> {
    /// Number of coverage records before limiting the list.
    skipped_total: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped_truncated: Option<bool>,
    skipped: CoverageEntries<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parser: Option<&'a ParserCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifacts_read: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lockfiles_detected: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    load_work: Option<&'a ScanLoadWork>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum CoverageEntries<'a> {
    Legacy(&'a [CoverageEntry]),
    Detailed(&'a [DetailedCoverageEntry]),
}

pub(crate) enum CoverageView<'a> {
    Legacy(&'a ScanCoverage),
    Detailed(&'a ScanCoverageDetails),
}

impl<'a> From<CoverageView<'a>> for JsonCoverage<'a> {
    fn from(view: CoverageView<'a>) -> Self {
        match view {
            CoverageView::Legacy(coverage) => Self {
                skipped_total: coverage.skipped.len(),
                skipped_truncated: None,
                skipped: CoverageEntries::Legacy(coverage_head(&coverage.skipped)),
                parser: None,
                artifacts_read: None,
                lockfiles_detected: None,
                load_work: None,
            },
            CoverageView::Detailed(coverage) => Self {
                skipped_total: coverage.skipped.len(),
                skipped_truncated: Some(coverage.skipped.len() > MAX_REPORTED_COVERAGE_ENTRIES),
                skipped: CoverageEntries::Detailed(coverage_head(&coverage.skipped)),
                parser: Some(&coverage.parser),
                artifacts_read: Some(coverage.artifacts_read),
                lockfiles_detected: Some(coverage.lockfiles_detected),
                load_work: Some(&coverage.load_work),
            },
        }
    }
}

fn coverage_head<T>(entries: &[T]) -> &[T] {
    &entries[..entries.len().min(MAX_REPORTED_COVERAGE_ENTRIES)]
}

/// Render findings as a JSON report, with a `fingerprint` and scan metadata.
pub fn render(
    findings: &[Finding],
    verdict: &PolicyVerdict,
    target_name: &str,
    scan_root: &Path,
) -> Result<String> {
    render_with_coverage(findings, verdict, target_name, scan_root, None)
}

/// Like [`render`], adding the top-level `coverage` object when given.
pub fn render_with_coverage(
    findings: &[Finding],
    verdict: &PolicyVerdict,
    target_name: &str,
    scan_root: &Path,
    coverage: Option<&ScanCoverage>,
) -> Result<String> {
    let fingerprints = crate::rules::fingerprint::compute_fingerprints(findings, scan_root);
    render_fingerprinted(
        findings,
        &fingerprints,
        verdict,
        target_name,
        scan_root,
        coverage.map(CoverageView::Legacy),
        crate::rules::builtin_scanner_rules(),
    )
}

/// Render a JSON report with precomputed fingerprints aligned with `findings`,
/// adding the top-level `coverage` object when given.
pub(crate) fn render_fingerprinted(
    findings: &[Finding],
    fingerprints: &[String],
    verdict: &PolicyVerdict,
    target_name: &str,
    scan_root: &Path,
    coverage: Option<CoverageView<'_>>,
    rule_metadata: &[RuleMetadata],
) -> Result<String> {
    let metadata = if rule_metadata.is_empty() {
        crate::rules::builtin_scanner_rules()
    } else {
        rule_metadata
    };
    let findings_with_fp: Vec<FindingWithFingerprint<'_>> = findings
        .iter()
        .zip(fingerprints)
        .map(|(f, fp)| {
            let owasp_mcp = metadata
                .iter()
                .find(|m| m.id == f.rule_id)
                .and_then(|m| m.owasp_mcp);
            FindingWithFingerprint {
                finding: f,
                fingerprint: fp.clone(),
                owasp_mcp,
                autofixable: f.is_autofixable(),
            }
        })
        .collect();

    let summary = JsonSummary::from_findings(findings);

    let report = JsonReport {
        schema_version: "1.0.0",
        tool_version: env!("CARGO_PKG_VERSION"),
        target: target_name,
        scan_root: scan_root.to_string_lossy().into_owned(),
        generated_at: jiff::Timestamp::now().to_string(),
        summary,
        verdict,
        findings: findings_with_fp,
        coverage: coverage.map(JsonCoverage::from),
    };

    let json = serde_json::to_string_pretty(&report)?;
    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{AttackCategory, Confidence};
    use std::path::PathBuf;

    #[test]
    fn test_json_render_includes_metadata_and_summary() {
        let finding = Finding {
            rule_id: "SHIELD-001".into(),
            rule_name: "Command Injection".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            attack_category: AttackCategory::CommandInjection,
            message: "eval input".into(),
            location: None,
            evidence: vec![],
            taint_path: None,
            remediation: None,
            cwe_id: Some("CWE-78".into()),
        };

        let verdict = PolicyVerdict {
            pass: false,
            total_findings: 1,
            effective_findings: 1,
            highest_severity: Some(Severity::Critical),
            fail_threshold: Severity::High,
        };

        let output = render(&[finding], &verdict, "test_target", &PathBuf::from("/test")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&output).unwrap();

        assert_eq!(value["schema_version"], "1.0.0");
        assert_eq!(value["target"], "test_target");
        assert_eq!(value["summary"]["total"], 1);
        assert_eq!(value["summary"]["critical"], 1);
        assert_eq!(value["summary"]["high"], 0);
        assert_eq!(value["findings"].as_array().unwrap().len(), 1);
        assert!(value["findings"][0]["fingerprint"].is_string());
        assert_eq!(value["findings"][0]["owasp_mcp"], "MCP05");
        assert_eq!(value["findings"][0]["autofixable"], false);

        let fixable = Finding {
            rule_id: "SHIELD-016".into(),
            rule_name: "Unsafe Deserialization".into(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            attack_category: AttackCategory::CodeInjection,
            message: "yaml.load".into(),
            location: None,
            evidence: vec![],
            taint_path: None,
            remediation: None,
            cwe_id: Some("CWE-502".into()),
        };
        let fixable_out =
            render(&[fixable], &verdict, "test_target", &PathBuf::from("/test")).unwrap();
        let fixable_val: serde_json::Value = serde_json::from_str(&fixable_out).unwrap();
        assert_eq!(fixable_val["findings"][0]["autofixable"], false);
    }
}
