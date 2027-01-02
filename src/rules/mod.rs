pub mod builtin;
pub mod custom;
pub mod finding;
pub mod fingerprint;
pub mod policy;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::analysis::DetectionInput;
use crate::ir::ScanTarget;
use crate::ir::SourceLocation;

pub use custom::{
    CustomRuleDef, CustomRuleDetector, load_custom_rules_from_dir,
    load_custom_rules_from_dir_strict,
};
pub use finding::{
    AttackCategory, Confidence, Evidence, Finding, OwaspMcp, RuleMetadata, Severity,
};

/// A detector checks a `ScanTarget` and produces findings.
pub trait Detector: Send + Sync {
    /// Metadata about this rule (id, name, severity, CWE).
    fn metadata(&self) -> RuleMetadata;

    /// Run the detector against a scan target.
    fn run(&self, target: &ScanTarget) -> Vec<Finding>;
}

pub(crate) trait ContextDetector: Send + Sync {
    fn metadata(&self) -> RuleMetadata;

    fn run(&self, input: &DetectionInput<'_>) -> Vec<Finding>;
}

/// A finding suppressed by a more specific overlapping rule at the same exact
/// source span, retained non-destructively so explicit `ignore_rules` on the
/// dominant rule can promote it without mutating `visible` v2 ordinals.
#[derive(Debug, Clone)]
pub(crate) struct ShadowedFinding {
    pub(crate) finding: Finding,
    pub(crate) dominant_rule: &'static str,
}

/// Non-destructive overlap partition produced by [`RuleEngine::run_with_context_partitioned`].
#[derive(Debug, Default)]
pub(crate) struct PartitionedFindings {
    pub(crate) visible: Vec<Finding>,
    pub(crate) shadowed: Vec<ShadowedFinding>,
}

/// The rule engine runs all registered detectors against a target.
pub struct RuleEngine {
    detectors: Vec<Box<dyn Detector>>,
    no_lockfile_index: Option<usize>,
    credential_exfil_index: Option<usize>,
    single_pass_line_rules: Vec<Option<&'static str>>,
    context_detectors: Vec<Box<dyn ContextDetector>>,
    custom_detectors: Vec<CustomRuleDetector>,
}

impl RuleEngine {
    /// Create a new engine with all built-in detectors registered.
    pub fn new() -> Self {
        let detectors = builtin::all_detectors();
        let no_lockfile_index = detectors
            .iter()
            .position(|detector| detector.metadata().id == builtin::no_lockfile::RULE_ID);
        let credential_exfil_index = detectors
            .iter()
            .position(|detector| detector.metadata().id == builtin::credential_exfil::RULE_ID);
        let line_scanner = builtin::single_pass_py_ts_scanner();
        let single_pass_line_rules = detectors
            .iter()
            .map(|detector| {
                let id = detector.metadata().id;
                line_scanner
                    .contains_rule(&id)
                    .then(|| single_pass_static_rule_id(&id))
                    .flatten()
            })
            .collect();
        Self {
            detectors,
            no_lockfile_index,
            credential_exfil_index,
            single_pass_line_rules,
            context_detectors: builtin::all_context_detectors(),
            custom_detectors: Vec::new(),
        }
    }

    /// Add custom rule detectors to the engine.
    pub fn with_custom_rules(mut self, custom: Vec<CustomRuleDetector>) -> Self {
        self.custom_detectors.extend(custom);
        self
    }

    /// Load custom rules from an optional directory (missing/invalid rules are skipped).
    pub fn load_custom_rules_from(&mut self, dir: &Path) -> crate::error::Result<()> {
        let loaded = custom::load_custom_rules_from_dir(dir)?;
        self.custom_detectors.extend(loaded);
        Ok(())
    }

    /// Load custom rules strictly from an explicitly configured directory.
    pub fn load_custom_rules_from_strict(&mut self, dir: &Path) -> crate::error::Result<()> {
        let loaded = custom::load_custom_rules_from_dir_strict(dir)?;
        self.custom_detectors.extend(loaded);
        Ok(())
    }

    /// Run all detectors against a scan target.
    ///
    /// SHIELD-012 uses aggregate lockfile presence for this public IR entry point.
    pub fn run(&self, target: &ScanTarget) -> Vec<Finding> {
        let composite_flows =
            crate::analysis::composite_flow::compute_composite_flows_for_target(target);
        let input = DetectionInput {
            target,
            composite_flows: &composite_flows,
            dependency_lock_context: None,
            interprocedural_enriched: false,
        };
        self.run_with_context(&input)
    }

    /// Run all built-in detectors, including contextual and custom detectors.
    pub(crate) fn run_with_context(&self, input: &DetectionInput<'_>) -> Vec<Finding> {
        self.run_with_context_partitioned(input).visible
    }

    /// Run all detectors and return overlapping-rule suppression as a
    /// non-destructive `(visible, shadowed)` partition.
    pub(crate) fn run_with_context_partitioned(
        &self,
        input: &DetectionInput<'_>,
    ) -> PartitionedFindings {
        let mut single_pass_buckets = builtin::single_pass_py_ts_scanner().scan(input.target);
        let mut findings = self
            .detectors
            .iter()
            .enumerate()
            .flat_map(|(index, detector)| {
                if let Some(Some(rule_id)) = self.single_pass_line_rules.get(index) {
                    return single_pass_buckets.remove(rule_id).unwrap_or_default();
                }
                if Some(index) == self.no_lockfile_index
                    && let Some(context) = &input.dependency_lock_context
                {
                    return builtin::no_lockfile::NoLockfileDetector
                        .run_with_lockfile(input.target, context.additional_lock);
                }
                if Some(index) == self.credential_exfil_index {
                    return builtin::credential_exfil::CredentialExfilDetector
                        .run_with_enrichment(input.target, input.interprocedural_enriched);
                }
                detector.run(input.target)
            })
            .collect::<Vec<_>>();
        findings.extend(
            self.context_detectors
                .iter()
                .flat_map(|detector| detector.run(input)),
        );
        findings.extend(
            self.custom_detectors
                .iter()
                .flat_map(|detector| detector.run(input.target)),
        );
        partition_overlapping_findings(findings)
    }

    /// List metadata for target-only and custom rules.
    /// Use `list_scanner_rules()` to include contextual rules such as `SHIELD-020`.
    pub fn list_rules(&self) -> Vec<RuleMetadata> {
        let mut rules: Vec<RuleMetadata> = self.detectors.iter().map(|d| d.metadata()).collect();
        rules.extend(self.custom_detectors.iter().map(|d| d.metadata()));
        rules
    }

    /// List metadata for all scanner rules, including contextual and custom detectors.
    pub fn list_scanner_rules(&self) -> Vec<RuleMetadata> {
        let mut rules = self
            .detectors
            .iter()
            .map(|d| d.metadata())
            .collect::<Vec<_>>();
        rules.extend(self.context_detectors.iter().map(|d| d.metadata()));
        rules.extend(self.custom_detectors.iter().map(|d| d.metadata()));
        rules
    }
}

/// Cached metadata for all built-in + contextual scanner rules.
///
/// Avoids rebuilding `RuleEngine::new()` on every report render, risk score, or
/// attestation build.
pub(crate) fn builtin_scanner_rules() -> &'static [RuleMetadata] {
    static RULES: OnceLock<Vec<RuleMetadata>> = OnceLock::new();
    RULES
        .get_or_init(|| RuleEngine::new().list_scanner_rules())
        .as_slice()
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

const OVERLAPPING_RULE_PAIRS: &[(&str, &str)] = &[
    // Keep precise/specific signal and suppress broader overlap.
    ("SHIELD-013", "SHIELD-003"), // Metadata/private SSRF suppresses generic SSRF
    ("SHIELD-002", "SHIELD-018"), // Credential exfil suppresses generic secret leakage
    ("SHIELD-004", "SHIELD-015"), // Arbitrary file access suppresses overbroad filesystem scope
    ("SHIELD-004", "SHIELD-006"), // Arbitrary file access suppresses self-modification overlap on parameter-driven writes
    ("SHIELD-011", "SHIELD-016"), // Dynamic eval/import suppression suppresses unsafe deserialization overlap
];

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SourceLocationKey {
    file: PathBuf,
    line: usize,
    column: usize,
    end_line: Option<usize>,
    end_column: Option<usize>,
}

impl From<&SourceLocation> for SourceLocationKey {
    fn from(location: &SourceLocation) -> Self {
        Self {
            file: location.file.clone(),
            line: location.line,
            column: location.column,
            end_line: location.end_line,
            end_column: location.end_column,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SuppressionKey {
    dominant_rule: &'static str,
    location: SourceLocationKey,
}

fn single_pass_static_rule_id(id: &str) -> Option<&'static str> {
    match id {
        "SHIELD-023" => Some("SHIELD-023"),
        "SHIELD-024" => Some("SHIELD-024"),
        "SHIELD-025" => Some("SHIELD-025"),
        "SHIELD-026" => Some("SHIELD-026"),
        "SHIELD-028" => Some("SHIELD-028"),
        "SHIELD-029" => Some("SHIELD-029"),
        "SHIELD-031" => Some("SHIELD-031"),
        _ => None,
    }
}

fn partition_overlapping_findings(findings: Vec<Finding>) -> PartitionedFindings {
    // Only dominant rules can suppress a candidate. Indexing those keys avoids
    // comparing every finding with every other finding on the scan path.
    let suppressors: HashSet<SuppressionKey> = findings
        .iter()
        .filter_map(|dominant| {
            let dominant_rule = dominant_rule_for_dominant(dominant.rule_id.as_str())?;
            let location = dominant.location.as_ref()?;
            dominant_finding_can_suppress(dominant).then_some(SuppressionKey {
                dominant_rule,
                location: location.into(),
            })
        })
        .collect();

    let mut visible = Vec::with_capacity(findings.len());
    let mut shadowed = Vec::new();
    for candidate in findings {
        if let Some(dominant_rule) = dominant_rule_for_candidate(candidate.rule_id.as_str())
            && let Some(location) = candidate.location.as_ref()
            && suppressors.contains(&SuppressionKey {
                dominant_rule,
                location: location.into(),
            })
        {
            shadowed.push(ShadowedFinding {
                finding: candidate,
                dominant_rule,
            });
            continue;
        }
        visible.push(candidate);
    }

    PartitionedFindings { visible, shadowed }
}

#[allow(dead_code)]
fn apply_overlapping_rule_suppression(findings: Vec<Finding>) -> Vec<Finding> {
    partition_overlapping_findings(findings).visible
}

fn dominant_rule_for_candidate(candidate_rule: &str) -> Option<&'static str> {
    OVERLAPPING_RULE_PAIRS
        .iter()
        .find_map(|(dominant, dominated)| (*dominated == candidate_rule).then_some(*dominant))
}

fn dominant_rule_for_dominant(dominant_rule: &str) -> Option<&'static str> {
    OVERLAPPING_RULE_PAIRS
        .iter()
        .find_map(|(dominant, _)| (*dominant == dominant_rule).then_some(*dominant))
}

fn dominant_finding_can_suppress(dominant: &Finding) -> bool {
    // A tainted URL is enough to retain the critical SHIELD-013 signal, but it
    // is not proof that the destination is metadata/private. Keep the generic
    // SHIELD-003 finding in that uncertain case; suppress it only when the
    // dominant finding carries a concrete metadata/private indication (or is a
    // synthetic dominant finding with no taint path).
    !(dominant.rule_id == "SHIELD-013"
        && dominant.taint_path.is_some()
        && !dominant
            .evidence
            .iter()
            .any(|evidence| evidence.description.starts_with("Sink: HTTP request to ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::ArgumentSource;
    use crate::ir::data_surface::*;
    use crate::ir::execution_surface::*;
    use std::path::PathBuf;

    fn loc() -> SourceLocation {
        SourceLocation {
            file: PathBuf::from("server.py"),
            line: 10,
            column: 0,
            end_line: None,
            end_column: None,
        }
    }

    fn empty_target() -> ScanTarget {
        ScanTarget {
            name: "test".into(),
            framework: crate::ir::Framework::Mcp,
            root_path: PathBuf::from("."),
            tools: vec![],
            execution: ExecutionSurface::default(),
            data: DataSurface::default(),
            dependencies: Default::default(),
            provenance: Default::default(),
            source_files: vec![],
        }
    }

    fn simple_finding(rule_id: &str, location: Option<SourceLocation>) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            rule_name: rule_id.to_string(),
            severity: Severity::Critical,
            confidence: Confidence::High,
            attack_category: AttackCategory::ArbitraryFileAccess,
            message: "test".into(),
            location,
            evidence: vec![],
            taint_path: None,
            remediation: None,
            cwe_id: None,
        }
    }

    #[test]
    fn all_builtin_rules_have_owasp_mcp_mapping() {
        let engine = RuleEngine::new();
        let rules = engine.list_rules();
        assert!(!rules.is_empty());
        for rule in &rules {
            assert!(
                rule.owasp_mcp.is_some(),
                "rule {} is missing an OWASP MCP Top 10 mapping",
                rule.id
            );
        }
    }

    #[test]
    fn suppresses_overlapping_014_pairs_in_engine_output() {
        let target = {
            let mut target = empty_target();
            let overlap_loc = loc();

            target.data.taint_paths.push(TaintPath {
                source: TaintSource {
                    source_type: TaintSourceType::ToolArgument,
                    description: "url".into(),
                    location: overlap_loc.clone(),
                },
                sink: TaintSink {
                    sink_type: TaintSinkType::HttpRequest,
                    description: "requests.get".into(),
                    location: overlap_loc.clone(),
                },
                through: vec![],
                confidence: 0.9,
            });
            target.execution.network_operations.push(NetworkOperation {
                function: "requests.get".into(),
                url_arg: ArgumentSource::Literal("http://169.254.169.254/latest/meta-data/".into()),
                method: Some("GET".into()),
                sends_data: false,
                location: overlap_loc.clone(),
            });

            target.execution.file_operations.push(FileOperation {
                operation: FileOpType::Read,
                path_arg: ArgumentSource::Parameter {
                    name: "path".into(),
                },
                location: overlap_loc.clone(),
            });

            target
        };

        let findings = RuleEngine::new().run(&target);
        let has_metadata_ssrf = findings.iter().any(|f| f.rule_id == "SHIELD-013");
        let has_ssrf = findings.iter().any(|f| f.rule_id == "SHIELD-003");
        assert!(has_metadata_ssrf, "should keep SHIELD-013");
        assert!(
            !has_ssrf,
            "SHIELD-003 should be suppressed when SHIELD-013 is present at same location"
        );
        assert!(has_metadata_ssrf || has_ssrf);
    }

    #[test]
    fn suppresses_overlapping_findings_for_arbitrary_file_and_overbroad_fs() {
        let target = {
            let mut target = empty_target();
            target.execution.file_operations.push(FileOperation {
                operation: FileOpType::Write,
                path_arg: ArgumentSource::Parameter {
                    name: "file_path".into(),
                },
                location: loc(),
            });
            target
        };

        let findings = RuleEngine::new().run(&target);
        let has_arf = findings.iter().any(|f| f.rule_id == "SHIELD-004");
        let has_overbroad = findings.iter().any(|f| f.rule_id == "SHIELD-015");
        assert!(has_arf);
        assert!(!has_overbroad);
    }

    #[test]
    fn suppresses_overlapping_pairs_by_rule_with_same_location() {
        let overlap_loc = loc();
        let findings = vec![
            simple_finding("SHIELD-016", Some(overlap_loc.clone())),
            simple_finding("SHIELD-011", Some(overlap_loc.clone())),
            simple_finding("SHIELD-018", Some(overlap_loc.clone())),
            simple_finding("SHIELD-002", Some(overlap_loc.clone())),
            simple_finding("SHIELD-003", Some(overlap_loc.clone())),
            simple_finding("SHIELD-013", Some(overlap_loc)),
        ];
        let filtered = apply_overlapping_rule_suppression(findings);
        let ids: Vec<_> = filtered.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"SHIELD-013"));
        assert!(!ids.contains(&"SHIELD-003"));
        assert!(ids.contains(&"SHIELD-002"));
        assert!(!ids.contains(&"SHIELD-018"));
        assert!(ids.contains(&"SHIELD-011"));
        assert!(!ids.contains(&"SHIELD-016"));
    }

    #[test]
    fn suppresses_self_modification_overlap_with_arbitrary_file_access() {
        // Parameter-driven writes fire both SHIELD-004 and SHIELD-006 at the
        // same location; only the dominant SHIELD-004 should survive.
        let overlap_loc = loc();
        let findings = vec![
            simple_finding("SHIELD-004", Some(overlap_loc.clone())),
            simple_finding("SHIELD-006", Some(overlap_loc)),
        ];
        let filtered = apply_overlapping_rule_suppression(findings);
        let ids: Vec<_> = filtered.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"SHIELD-004"));
        assert!(!ids.contains(&"SHIELD-006"));
    }

    #[test]
    fn engine_suppresses_self_modification_for_parameter_driven_writes() {
        let mut target = empty_target();
        target.execution.file_operations.push(FileOperation {
            operation: FileOpType::Write,
            path_arg: ArgumentSource::Parameter {
                name: "file_path".into(),
            },
            location: loc(),
        });

        let findings = RuleEngine::new().run(&target);
        assert!(findings.iter().any(|f| f.rule_id == "SHIELD-004"));
        assert!(
            !findings.iter().any(|f| f.rule_id == "SHIELD-006"),
            "SHIELD-006 should be suppressed when SHIELD-004 fires at the same location"
        );
    }

    #[test]
    fn keeps_overlapping_rules_for_distinct_spans_on_the_same_line() {
        let mut first_span = loc();
        first_span.column = 4;
        first_span.end_line = Some(first_span.line);
        first_span.end_column = Some(14);

        let mut second_span = first_span.clone();
        second_span.column = 16;
        second_span.end_column = Some(33);

        let findings = vec![
            simple_finding("SHIELD-004", Some(first_span)),
            simple_finding("SHIELD-015", Some(second_span)),
        ];

        let filtered = apply_overlapping_rule_suppression(findings);
        let ids: Vec<_> = filtered
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();

        assert_eq!(filtered.len(), 2);
        assert!(ids.contains(&"SHIELD-004"));
        assert!(ids.contains(&"SHIELD-015"));
    }
}
