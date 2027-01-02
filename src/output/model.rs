//! Unified internal report projection shared across JSON, SARIF, HTML, and
//! Console renderers.
//!
//! Computes aligned `(Finding, FingerprintV2)` pairs, a single `BTreeMap`
//! metadata index for `owasp_mcp` / default severity lookups, `autofixable`
//! flags, and severity counts once per rendered report while keeping all public
//! renderer signatures unchanged.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

use crate::rules::fingerprint::compute_fingerprints;
use crate::rules::policy::PolicyVerdict;
use crate::rules::{Finding, OwaspMcp, RuleMetadata, Severity};

/// Finding paired with its precomputed scheme-v2 fingerprint and derived
/// rule-level attributes.
pub(crate) struct ReportFinding<'a> {
    pub(crate) finding: &'a Finding,
    pub(crate) fingerprint: &'a str,
    pub(crate) owasp_mcp: Option<OwaspMcp>,
    pub(crate) autofixable: bool,
}

/// Severity counts shared across JSON and HTML renderers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SeverityBreakdown {
    pub(crate) total: usize,
    pub(crate) critical: usize,
    pub(crate) high: usize,
    pub(crate) medium: usize,
    pub(crate) low: usize,
    pub(crate) info: usize,
}

impl SeverityBreakdown {
    pub(crate) fn from_findings(findings: &[Finding]) -> Self {
        let mut counts = Self {
            total: findings.len(),
            ..Self::default()
        };
        for finding in findings {
            match finding.severity {
                Severity::Critical => counts.critical += 1,
                Severity::High => counts.high += 1,
                Severity::Medium => counts.medium += 1,
                Severity::Low => counts.low += 1,
                Severity::Info => counts.info += 1,
            }
        }
        counts
    }
}

/// Canonical report view built once and projected by each output renderer.
pub(crate) struct ReportModel<'a> {
    #[allow(dead_code)]
    pub(crate) target_name: &'a str,
    #[allow(dead_code)]
    pub(crate) scan_root: &'a Path,
    #[allow(dead_code)]
    pub(crate) verdict: Option<&'a PolicyVerdict>,
    pub(crate) entries: Vec<ReportFinding<'a>>,
    pub(crate) summary: SeverityBreakdown,
    pub(crate) meta_by_id: BTreeMap<&'a str, &'a RuleMetadata>,
}

/// Ensure fingerprints are aligned with `findings`, recomputing only when
/// callers pass a misaligned slice.
pub(crate) fn aligned_fingerprints<'a>(
    findings: &[Finding],
    fingerprints: &'a [String],
    scan_root: &Path,
) -> Cow<'a, [String]> {
    if fingerprints.len() == findings.len() {
        Cow::Borrowed(fingerprints)
    } else {
        Cow::Owned(compute_fingerprints(findings, scan_root))
    }
}

impl<'a> ReportModel<'a> {
    pub(crate) fn build(
        findings: &'a [Finding],
        fingerprints: &'a [String],
        verdict: Option<&'a PolicyVerdict>,
        target_name: &'a str,
        scan_root: &'a Path,
        rule_metadata: &'a [RuleMetadata],
    ) -> Self {
        let meta_by_id: BTreeMap<&'a str, &'a RuleMetadata> = rule_metadata
            .iter()
            .map(|meta| (meta.id.as_str(), meta))
            .collect();
        let entries = findings
            .iter()
            .zip(fingerprints)
            .map(|(finding, fingerprint)| {
                let owasp_mcp = meta_by_id
                    .get(finding.rule_id.as_str())
                    .and_then(|meta| meta.owasp_mcp);
                ReportFinding {
                    finding,
                    fingerprint: fingerprint.as_str(),
                    owasp_mcp,
                    autofixable: finding.is_autofixable(),
                }
            })
            .collect();

        Self {
            target_name,
            scan_root,
            verdict,
            entries,
            summary: SeverityBreakdown::from_findings(findings),
            meta_by_id,
        }
    }
}
