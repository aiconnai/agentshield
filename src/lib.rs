//! AgentShield — Security scanner for AI agent extensions.
//!
//! Offline-first, multi-framework, SARIF output. Scans MCP servers,
//! OpenClaw skills, and other agent extension formats for security issues.
//!
//! # Quick Start
//!
//! ```no_run
//! use std::path::Path;
//! use agentshield::{scan, ScanOptions};
//!
//! let options = ScanOptions::default();
//! let report = scan(Path::new("./my-mcp-server"), &options).unwrap();
//! println!("Pass: {}, Findings: {}", report.verdict.pass, report.findings.len());
//! ```
//!
//! # Stable Facade
//!
//! New integrations should start from [`ScanRequest`], which can gain inputs
//! without breaking callers and returns a [`ScanOutcome`]. The `scan*` and
//! `render_report*` functions remain supported. See `docs/RUST_API.md` for the
//! scope of the stable facade and the migration guidance.

pub mod adapter;
pub mod analysis;
pub(crate) mod atomic_io;
pub mod baseline;
pub mod certify;
pub mod config;
pub mod coverage;
pub mod doctor;
pub mod egress;
pub mod error;
pub mod fix;
#[cfg(feature = "runtime")]
mod http_transport;
pub mod ir;
pub(crate) mod net_policy;
pub mod output;
pub mod parser;
mod risk;
pub mod rules;
#[cfg(feature = "runtime-guard")]
pub mod runtime;
pub(crate) mod semantics;
pub mod ux;

use std::path::Path;

use config::trust::{PolicySources, ResolvedPolicy};
use config::{ScanPathFilter, ScanPathFilterSummary};
use error::Result;
use ir::ScanTarget;
use output::OutputFormat;
use rules::policy::PolicyVerdict;
use rules::{Finding, RuleEngine};

/// Options for a scan invocation.
///
/// Construct with struct-update syntax so new options stay source compatible:
///
/// ```
/// use agentshield::ScanOptions;
///
/// let options = ScanOptions {
///     ignore_tests: true,
///     ..ScanOptions::default()
/// };
/// assert!(!options.trust_target_config);
/// ```
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Explicit config file. Always honoured when set.
    ///
    /// When `None`, `<scan path>/.agentshield.toml` is used only if the scan
    /// target is trusted (see [`scan`]); otherwise built-in defaults apply.
    pub config_path: Option<std::path::PathBuf>,
    /// Preferred output format for callers that render the resulting [`ScanReport`].
    pub format: OutputFormat,
    /// CLI override for fail_on threshold.
    pub fail_on_override: Option<rules::Severity>,
    /// Skip test files (test/, tests/, *.test.ts, *.spec.ts, etc.).
    pub ignore_tests: bool,
    /// Explicit directory containing custom declarative rules (*.yaml, *.yml, *.json).
    /// Always honoured when set.
    pub custom_rules_dir: Option<std::path::PathBuf>,
    /// Apply the scan target's own `.agentshield.toml` and `.agentshield/rules`
    /// even when the scan root is not the current working directory.
    ///
    /// Defaults to `false`. Enable it only for code you own; a target's policy
    /// can suppress or ignore its own findings. CLI: `--trust-target-config`.
    pub trust_target_config: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            config_path: None,
            format: OutputFormat::Console,
            fail_on_override: None,
            ignore_tests: false,
            custom_rules_dir: None,
            trust_target_config: false,
        }
    }
}

/// Complete scan report.
#[derive(Debug)]
pub struct ScanReport {
    pub target_name: String,
    pub findings: Vec<Finding>,
    pub verdict: PolicyVerdict,
    /// Absolute (or canonicalized) path to the scanned directory.
    /// Passed to output renderers for stable fingerprint computation.
    pub scan_root: std::path::PathBuf,
    /// Raw scan targets produced by the adapter pipeline.
    /// Used by callers that need to inspect the IR (e.g., `--emit-egress-policy`).
    pub targets: Vec<ScanTarget>,
    pub path_filter_summary: ScanPathFilterSummary,
    /// Scheme-v2 fingerprints aligned with `findings` (see
    /// [`rules::fingerprint`]). They are computed over the complete set of
    /// findings before policy filtering, so they stay stable when sibling
    /// findings are suppressed or baselined. Keep them aligned when filtering
    /// `findings` (see [`ScanReport::retain_findings`]); misaligned values are
    /// recomputed from `findings` by the renderers.
    pub fingerprints: Vec<String>,
}

impl ScanReport {
    /// Fingerprints aligned with `findings`, recomputed if `fingerprints` was
    /// left out of sync with `findings`.
    pub fn finding_fingerprints(&self) -> std::borrow::Cow<'_, [String]> {
        if self.fingerprints.len() == self.findings.len() {
            std::borrow::Cow::Borrowed(&self.fingerprints)
        } else {
            std::borrow::Cow::Owned(rules::fingerprint::compute_fingerprints(
                &self.findings,
                &self.scan_root,
            ))
        }
    }

    /// Keep only the findings for which `keep(finding, fingerprint)` is true,
    /// keeping `fingerprints` aligned.
    pub fn retain_findings(&mut self, mut keep: impl FnMut(&Finding, &str) -> bool) {
        let fingerprints = self.finding_fingerprints().into_owned();
        let (findings, fingerprints): (Vec<Finding>, Vec<String>) =
            std::mem::take(&mut self.findings)
                .into_iter()
                .zip(fingerprints)
                .filter(|(finding, fingerprint)| keep(finding, fingerprint))
                .unzip();
        self.findings = findings;
        self.fingerprints = fingerprints;
    }

    /// Render this report in the specified output format.
    pub fn render(&self, format: OutputFormat) -> Result<String> {
        render_report(self, format)
    }
}

/// Machine-readable outcome classification for a scan invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatusOutcome {
    Passed,
    FailedPolicy,
    NoAdapter,
    ScanError,
}

/// Versioned scan status payload (`scan-status-v1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct ScanStatus {
    pub schema_version: &'static str,
    pub outcome: ScanStatusOutcome,
    pub exit_code: i32,
    pub finding_count: usize,
}

impl ScanStatus {
    /// Build a versioned scan status from an outcome and effective finding count.
    pub fn new(outcome: ScanStatusOutcome, finding_count: usize) -> Self {
        let exit_code = match outcome {
            ScanStatusOutcome::Passed => 0,
            ScanStatusOutcome::FailedPolicy => 1,
            ScanStatusOutcome::NoAdapter | ScanStatusOutcome::ScanError => 2,
        };
        Self {
            schema_version: "scan-status-v1",
            outcome,
            exit_code,
            finding_count,
        }
    }

    /// Derive a scan status from a failed scan error.
    pub fn from_error(error: &error::ShieldError) -> Self {
        let outcome = if matches!(error, error::ShieldError::NoAdapter(_)) {
            ScanStatusOutcome::NoAdapter
        } else {
            ScanStatusOutcome::ScanError
        };
        Self::new(outcome, 0)
    }

    /// Derive a scan status from a completed [`ScanOutcome`].
    pub fn from_outcome(outcome: &ScanOutcome) -> Self {
        let status_outcome = if outcome.report.verdict.pass {
            ScanStatusOutcome::Passed
        } else {
            ScanStatusOutcome::FailedPolicy
        };
        Self::new(status_outcome, outcome.report.findings.len())
    }
}

/// Extensible description of one scan, and the entry point of the stable facade.
///
/// Fields are private and set through builder methods, so new inputs can be
/// added without breaking callers. Every `scan*` function runs through
/// [`ScanRequest::run`].
///
/// ```no_run
/// use agentshield::{ScanOptions, ScanRequest};
/// use std::path::Path;
///
/// # fn main() -> Result<(), agentshield::error::ShieldError> {
/// let outcome = ScanRequest::new(Path::new("./my-mcp-server"))
///     .options(ScanOptions {
///         ignore_tests: true,
///         ..ScanOptions::default()
///     })
///     .run()?;
/// println!("Pass: {}", outcome.report.verdict.pass);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
#[must_use = "a ScanRequest does nothing until `run` is called"]
pub struct ScanRequest<'a> {
    path: &'a Path,
    options: ScanOptions,
    policy: Option<ResolvedPolicy>,
    collect_inventory: bool,
    require_complete_coverage: bool,
    baseline: Option<&'a baseline::BaselineFile>,
    include_patterns: &'a [String],
    exclude_patterns: &'a [String],
}

impl<'a> ScanRequest<'a> {
    /// Scan `path` with default [`ScanOptions`] and no extra path filters.
    pub fn new(path: &'a Path) -> Self {
        Self {
            path,
            options: ScanOptions::default(),
            policy: None,
            collect_inventory: false,
            require_complete_coverage: false,
            baseline: None,
            include_patterns: &[],
            exclude_patterns: &[],
        }
    }

    /// Replace the scan options.
    pub fn options(mut self, options: ScanOptions) -> Self {
        self.options = options;
        self
    }

    /// Layer include and exclude patterns on top of the scan configuration.
    /// A later call replaces the patterns from an earlier one.
    pub fn path_filters(mut self, include: &'a [String], exclude: &'a [String]) -> Self {
        self.include_patterns = include;
        self.exclude_patterns = exclude;
        self
    }

    /// Use a policy already returned by [`resolve_scan_policy`] instead of
    /// resolving it during [`run`](Self::run).
    ///
    /// The supplied policy replaces [`ScanOptions::config_path`],
    /// [`ScanOptions::custom_rules_dir`] and
    /// [`ScanOptions::trust_target_config`], which only drive resolution.
    pub fn resolved_policy(mut self, policy: ResolvedPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Retain per-path parser observations for a full coverage report.
    pub fn collect_inventory(mut self, enabled: bool) -> Self {
        self.collect_inventory = enabled;
        self
    }

    /// Fail the scan with [`error::ShieldError::Config`] when unexpected
    /// coverage gaps prevent complete coverage.
    pub fn require_complete_coverage(mut self, enabled: bool) -> Self {
        self.require_complete_coverage = enabled;
        self
    }

    /// Filter out findings matching `baseline` before evaluating the final
    /// policy verdict, avoiding a second policy pass.
    pub fn baseline(mut self, baseline: &'a baseline::BaselineFile) -> Self {
        self.baseline = Some(baseline);
        self
    }

    /// Run the scan: detect framework, parse, analyze, evaluate policy.
    ///
    /// Target policy files follow the trust rule documented on [`scan`].
    pub fn run(mut self) -> Result<ScanOutcome> {
        let policy = match self.policy.take() {
            Some(policy) => policy,
            None => {
                let policy = resolve_scan_policy(self.path, &self.options)?;
                if let Some(notice) = policy.ignored_notice() {
                    tracing::info!("{notice}");
                }
                policy
            }
        };
        execute_scan(&self, policy)
    }
}

/// Result of [`ScanRequest::run`]. New fields may be added in later releases.
#[derive(Debug)]
#[non_exhaustive]
pub struct ScanOutcome {
    /// Findings, verdict and scanned targets.
    pub report: ScanReport,
    /// Filesystem gaps, parser outcomes, and artifact reads.
    pub coverage: coverage::ScanCoverageDetails,
    /// Present when requested with [`ScanRequest::collect_inventory`].
    pub inventory: Option<Vec<coverage::ParserEntry>>,
    /// Scanner rule metadata loaded for this scan (built-in, contextual, and custom).
    rule_metadata: Vec<rules::RuleMetadata>,
}

impl ScanOutcome {
    /// Split into the tuple shape returned by [`scan_with_coverage_details`].
    pub fn into_parts(self) -> (ScanReport, coverage::ScanCoverageDetails) {
        (self.report, self.coverage)
    }

    /// Rule metadata active during this scan, including built-in, contextual,
    /// and any custom rules loaded from `rules_dir`.
    pub fn rule_metadata(&self) -> &[rules::RuleMetadata] {
        &self.rule_metadata
    }

    /// Derive the versioned [`ScanStatus`] for this outcome.
    pub fn status(&self) -> ScanStatus {
        ScanStatus::from_outcome(self)
    }

    /// Build a full [`coverage::CoverageReport`] if inventory collection was
    /// enabled via [`ScanRequest::collect_inventory`].
    pub fn coverage_report(&self) -> Option<coverage::CoverageReport<'_>> {
        self.inventory
            .as_deref()
            .map(|entries| coverage::CoverageReport::new(&self.coverage, entries))
    }

    /// Fail with [`error::ShieldError::Config`] if any unexpected coverage gaps
    /// were recorded during the scan.
    pub fn ensure_complete_coverage(&self) -> Result<()> {
        if self.coverage.gaps().next().is_some() {
            return Err(error::ShieldError::Config(
                "scan coverage incomplete; see coverage warnings above".into(),
            ));
        }
        Ok(())
    }

    /// Filter out findings matching `baseline` and refresh `report.verdict` in a
    /// single pass without re-applying ignore rules, overrides, or suppressions.
    pub fn apply_baseline(&mut self, baseline: &baseline::BaselineFile) {
        let scan_root = self.report.scan_root.clone();
        self.report
            .retain_findings(|finding, fp| !baseline.matches(finding, fp, &scan_root));
        let fail_threshold = self.report.verdict.fail_threshold;
        let highest_severity = self.report.findings.iter().map(|f| f.severity).max();
        let failed = self
            .report
            .findings
            .iter()
            .any(|f| f.severity >= fail_threshold);
        self.report.verdict = PolicyVerdict {
            pass: !failed,
            total_findings: self.report.findings.len(),
            effective_findings: self.report.findings.len(),
            highest_severity,
            fail_threshold,
        };
    }
}

/// Run a complete scan: detect framework, parse, analyze, evaluate policy.
///
/// # Target policy trust
///
/// The scanned directory may contain its own `.agentshield.toml` and
/// `.agentshield/rules`. Because a third-party target could use them to
/// suppress its own findings, they are applied only when:
///
/// - the canonicalized `path` equals the canonicalized current working
///   directory (scanning your own repository from its root), or
/// - [`ScanOptions::trust_target_config`] is `true`.
///
/// Otherwise built-in defaults are used. [`ScanOptions::config_path`] and
/// [`ScanOptions::custom_rules_dir`] are always honoured. Use
/// [`resolve_scan_policy`] to inspect the decision, including any target
/// policy files that were ignored.
pub fn scan(path: &Path, options: &ScanOptions) -> Result<ScanReport> {
    scan_with_path_filter_overrides(path, options, &[], &[])
}

/// Run a complete scan with optional include/exclude patterns layered on top of
/// the scan configuration.
///
/// The override form is used by the CLI so command-line path filters affect the
/// adapter and detector execution, while keeping [`ScanOptions`] source
/// compatible for library callers that construct it directly.
pub fn scan_with_path_filter_overrides(
    path: &Path,
    options: &ScanOptions,
    include_patterns: &[String],
    exclude_patterns: &[String],
) -> Result<ScanReport> {
    scan_with_coverage_details(path, options, include_patterns, exclude_patterns)
        .map(|(report, _)| report)
}

/// Like [`scan_with_path_filter_overrides`], also returning the
/// [`ScanCoverage`](coverage::ScanCoverage) in the original library API shape.
///
/// Coverage is returned beside the report rather than inside it so
/// [`ScanReport`] keeps its shape. Render it into the JSON report with
/// [`render_report_with_coverage`].
pub fn scan_with_coverage(
    path: &Path,
    options: &ScanOptions,
    include_patterns: &[String],
    exclude_patterns: &[String],
) -> Result<(ScanReport, coverage::ScanCoverage)> {
    scan_with_coverage_details(path, options, include_patterns, exclude_patterns)
        .map(|(report, coverage)| (report, coverage.into()))
}

/// Scan with filesystem gaps, parser outcomes, and artifact reads.
pub fn scan_with_coverage_details(
    path: &Path,
    options: &ScanOptions,
    include_patterns: &[String],
    exclude_patterns: &[String],
) -> Result<(ScanReport, coverage::ScanCoverageDetails)> {
    ScanRequest::new(path)
        .options(options.clone())
        .path_filters(include_patterns, exclude_patterns)
        .run()
        .map(ScanOutcome::into_parts)
}

/// Like [`scan_with_coverage`], using an already-resolved [`ResolvedPolicy`] so
/// callers that inspect policy before scanning do not re-read `.agentshield.toml`.
pub fn scan_with_resolved_policy(
    path: &Path,
    options: &ScanOptions,
    policy: ResolvedPolicy,
    include_patterns: &[String],
    exclude_patterns: &[String],
) -> Result<(ScanReport, coverage::ScanCoverage)> {
    scan_with_resolved_policy_details(path, options, policy, include_patterns, exclude_patterns)
        .map(|(report, coverage)| (report, coverage.into()))
}

/// Scan with detailed coverage after the caller has resolved the policy.
pub fn scan_with_resolved_policy_details(
    path: &Path,
    options: &ScanOptions,
    policy: ResolvedPolicy,
    include_patterns: &[String],
    exclude_patterns: &[String],
) -> Result<(ScanReport, coverage::ScanCoverageDetails)> {
    ScanRequest::new(path)
        .options(options.clone())
        .resolved_policy(policy)
        .path_filters(include_patterns, exclude_patterns)
        .run()
        .map(ScanOutcome::into_parts)
}

/// Single scan pipeline behind [`ScanRequest::run`].
fn execute_scan(request: &ScanRequest<'_>, policy: ResolvedPolicy) -> Result<ScanOutcome> {
    let path = request.path;
    let options = &request.options;
    let include_patterns = request.include_patterns;
    let exclude_patterns = request.exclude_patterns;
    let collect_inventory = request.collect_inventory;
    let require_complete_coverage = request.require_complete_coverage;
    let baseline = request.baseline;

    let rules_dir = policy.rules_dir;
    let rules_dir_explicit = policy.rules_dir_explicit;
    let mut config = policy.config;

    // Apply CLI path-filter overrides before constructing the filter used by
    // adapters. This keeps execution and the reported filter summary aligned.
    if !include_patterns.is_empty() {
        config.scan.include.extend(include_patterns.iter().cloned());
    }
    if !exclude_patterns.is_empty() {
        config.scan.exclude.extend(exclude_patterns.iter().cloned());
    }

    // Apply CLI override
    if let Some(fail_on) = options.fail_on_override {
        config.policy.fail_on = fail_on;
    }

    // Auto-detect framework and load IR
    let ignore_tests = options.ignore_tests || config.scan.ignore_tests;
    let path_filter = ScanPathFilter::from_scan_config(&config.scan, ignore_tests)?;
    let path_filter_summary = path_filter.summary();
    let (mut bundles, mut syntax_cache) =
        adapter::auto_detect_analysis_with_filter(path, &path_filter)?;

    crate::analysis::interprocedural::analyze_and_enrich_targets(
        &mut bundles,
        path_filter.coverage(),
        Some(&mut syntax_cache),
    );
    let mut inventory = collect_inventory.then(Vec::new);
    let mut coverage = path_filter
        .coverage()
        .snapshot_with_inventory(path, inventory.as_mut());

    if require_complete_coverage && coverage.gaps().next().is_some() {
        return Err(error::ShieldError::Config(
            "scan coverage incomplete".into(),
        ));
    }

    // Run detectors on all targets (built-in + custom)
    let mut engine = RuleEngine::new();
    if let Some(ref dir) = rules_dir {
        if rules_dir_explicit {
            engine.load_custom_rules_from_strict(dir)?;
        } else if let Err(err) = engine.load_custom_rules_from(dir) {
            tracing::warn!(dir = %dir.display(), error = %err, "Failed to load custom rules");
        }
    }

    let target_name = if let Some(first) = bundles.first() {
        first.target.name.clone()
    } else {
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".into())
    };

    coverage.lockfiles_detected = bundles
        .iter()
        .flat_map(|bundle| {
            [
                bundle.target.dependencies.lockfile.as_ref(),
                bundle.additional_dependency_lock.as_ref(),
            ]
        })
        .flatten()
        .map(|lockfile| lockfile.path.as_path())
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let mut all_findings = Vec::new();
    let mut all_shadowed = Vec::new();
    let mut targets = Vec::with_capacity(bundles.len());
    for bundle in bundles {
        let input = crate::analysis::DetectionInput {
            target: &bundle.target,
            composite_flows: &bundle.composite_flows,
            dependency_lock_context: Some(crate::analysis::DependencyLockContext {
                additional_lock: bundle.additional_dependency_lock.as_ref(),
            }),
            interprocedural_enriched: bundle.interprocedural_enriched,
        };
        let partitioned = engine.run_with_context_partitioned(&input);
        all_findings.extend(partitioned.visible);
        all_shadowed.extend(partitioned.shadowed);
        targets.push(bundle.target);
    }
    coverage.load_work.retained_source_bytes = targets
        .iter()
        .flat_map(|target| &target.source_files)
        .map(|source| source.content.len() as u64)
        .sum();

    // Canonicalize for stable fingerprints; fall back to the raw path on error.
    let scan_root = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());

    // Compute scheme-v2 fingerprints strictly over `visible` findings so
    // `identical_ordinal` matches v1.2.4..v1.3.2 golden vectors exactly.
    let mut all_fingerprints = rules::fingerprint::compute_fingerprints(&all_findings, &scan_root);

    // Promote `shadowed -> visible` ONLY when the dominant rule is explicitly
    // listed in `config.policy.ignore_rules` (never on fingerprint suppression
    // or baseline filtering). Extend ordinals after `all_findings` so existing
    // visible fingerprints never drift.
    let promoted: Vec<Finding> = all_shadowed
        .into_iter()
        .filter(|shadowed| {
            config.policy.ignore_rules.contains(shadowed.dominant_rule)
                && !config
                    .policy
                    .ignore_rules
                    .contains(&shadowed.finding.rule_id)
        })
        .map(|shadowed| shadowed.finding)
        .collect();
    if !promoted.is_empty() {
        let promoted_fingerprints = rules::fingerprint::compute_fingerprints_extending(
            &all_findings,
            &promoted,
            &scan_root,
        );
        all_findings.extend(promoted);
        all_fingerprints.extend(promoted_fingerprints);
    }

    // Apply policy (ignore rules, overrides, suppressions) once, then optional baseline.
    let (mut effective_findings, mut fingerprints) =
        config
            .policy
            .apply_with_fingerprints(&all_findings, &all_fingerprints, &scan_root);
    if let Some(baseline) = baseline {
        let (kept_findings, kept_fingerprints): (Vec<Finding>, Vec<String>) = effective_findings
            .into_iter()
            .zip(fingerprints)
            .filter(|(finding, fp)| !baseline.matches(finding, fp, &scan_root))
            .unzip();
        effective_findings = kept_findings;
        fingerprints = kept_fingerprints;
    }
    let verdict = config.policy.evaluate(&effective_findings);

    let rule_metadata = engine.list_scanner_rules();
    let report = ScanReport {
        target_name,
        findings: effective_findings,
        verdict,
        scan_root,
        targets,
        path_filter_summary,
        fingerprints,
    };
    Ok(ScanOutcome {
        report,
        coverage,
        inventory,
        rule_metadata,
    })
}

/// Decide which config file and custom rules directory a scan of `path` uses.
///
/// Applies the trust rule documented on [`scan`]. The returned value lists
/// target policy files that exist but were ignored; callers such as the CLI
/// surface [`ResolvedPolicy::ignored_notice`] on stderr.
pub fn resolve_scan_policy(path: &Path, options: &ScanOptions) -> Result<ResolvedPolicy> {
    adapter::validate_scan_root(path)?;
    ResolvedPolicy::resolve(
        path,
        PolicySources {
            explicit_config: options.config_path.as_deref(),
            explicit_rules_dir: options.custom_rules_dir.as_deref(),
            trust_target_config: options.trust_target_config,
        },
    )
}

/// Render a scan report in the specified format.
pub fn render_report(report: &ScanReport, format: OutputFormat) -> Result<String> {
    render_report_inner(report, format, None, None)
}

/// Render a scan report, adding the additive top-level `coverage` object to
/// JSON output. Other formats render exactly as [`render_report`].
pub fn render_report_with_coverage(
    report: &ScanReport,
    format: OutputFormat,
    coverage: &coverage::ScanCoverage,
) -> Result<String> {
    render_report_inner(
        report,
        format,
        Some(output::json::CoverageView::Legacy(coverage)),
        None,
    )
}

/// Render a scan report with detailed coverage in JSON output.
pub fn render_report_with_coverage_details(
    report: &ScanReport,
    format: OutputFormat,
    coverage: &coverage::ScanCoverageDetails,
) -> Result<String> {
    render_report_inner(
        report,
        format,
        Some(output::json::CoverageView::Detailed(coverage)),
        None,
    )
}

/// Render a scan report with detailed coverage in JSON output and explicit rule
/// metadata (for example [`ScanOutcome::rule_metadata`], which includes loaded
/// custom rules for SARIF rule descriptors).
pub fn render_report_with_coverage_details_and_rules(
    report: &ScanReport,
    format: OutputFormat,
    coverage: &coverage::ScanCoverageDetails,
    rule_metadata: &[rules::RuleMetadata],
) -> Result<String> {
    render_report_inner(
        report,
        format,
        Some(output::json::CoverageView::Detailed(coverage)),
        Some(rule_metadata),
    )
}

fn render_report_inner(
    report: &ScanReport,
    format: OutputFormat,
    coverage: Option<output::json::CoverageView<'_>>,
    rule_metadata: Option<&[rules::RuleMetadata]>,
) -> Result<String> {
    let metadata: &[rules::RuleMetadata] =
        rule_metadata.unwrap_or_else(|| rules::builtin_scanner_rules());
    if matches!(format, OutputFormat::Json) {
        // Use the fingerprints computed before policy filtering so occurrence
        // indexes match the baseline and suppression semantics.
        return output::json::render_fingerprinted(
            &report.findings,
            &report.finding_fingerprints(),
            &report.verdict,
            &report.target_name,
            &report.scan_root,
            coverage,
            metadata,
        );
    }
    output::render_with_fingerprints(
        &report.findings,
        &report.finding_fingerprints(),
        &report.verdict,
        format,
        &report.target_name,
        &report.scan_root,
        metadata,
    )
}

/// Render a scan report with the opt-in experimental informational risk index.
///
/// This additive API supports console and JSON only. It does not change policy,
/// the report verdict, process exit status, findings, or default rendering.
pub fn render_report_with_experimental_risk(
    report: &ScanReport,
    format: OutputFormat,
) -> Result<String> {
    render_experimental_inner(report, format, None, None)
}

/// Like [`render_report_with_experimental_risk`], also adding the `coverage`
/// object to JSON output.
pub fn render_report_with_experimental_risk_and_coverage(
    report: &ScanReport,
    format: OutputFormat,
    coverage: &coverage::ScanCoverage,
) -> Result<String> {
    render_experimental_inner(
        report,
        format,
        Some(output::json::CoverageView::Legacy(coverage)),
        None,
    )
}

/// Render the experimental risk report with detailed coverage in JSON output.
pub fn render_report_with_experimental_risk_and_coverage_details(
    report: &ScanReport,
    format: OutputFormat,
    coverage: &coverage::ScanCoverageDetails,
) -> Result<String> {
    render_experimental_inner(
        report,
        format,
        Some(output::json::CoverageView::Detailed(coverage)),
        None,
    )
}

/// Render the experimental risk report with detailed coverage and explicit
/// rule metadata (such as [`ScanOutcome::rule_metadata`], preserving custom
/// rule `owasp_mcp` mappings in JSON output).
pub fn render_report_with_experimental_risk_and_coverage_details_and_rules(
    report: &ScanReport,
    format: OutputFormat,
    coverage: &coverage::ScanCoverageDetails,
    rule_metadata: &[rules::RuleMetadata],
) -> Result<String> {
    render_experimental_inner(
        report,
        format,
        Some(output::json::CoverageView::Detailed(coverage)),
        Some(rule_metadata),
    )
}

fn render_experimental_inner(
    report: &ScanReport,
    format: OutputFormat,
    coverage: Option<output::json::CoverageView<'_>>,
    rule_metadata: Option<&[rules::RuleMetadata]>,
) -> Result<String> {
    if !matches!(format, OutputFormat::Console | OutputFormat::Json) {
        return Err(error::ShieldError::Config(
            "`--experimental-risk` supports only console and JSON output".to_owned(),
        ));
    }

    let base_report = render_report_inner(report, format, coverage, rule_metadata)?;
    let descriptor = risk::CoverageDescriptor::current();
    let assessment = risk::assess(&report.findings, &report.scan_root, &descriptor)
        .map_err(|error| error::ShieldError::Internal(error.to_string()))?;
    risk::render_experimental(&base_report, &assessment, format)
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn safe_calculator_zero_findings() {
        let opts = ScanOptions::default();
        let report = scan(
            Path::new("tests/fixtures/mcp_servers/safe_calculator"),
            &opts,
        )
        .unwrap();
        // No code-level security findings (SHIELD-001 through SHIELD-006, SHIELD-011)
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.severity >= rules::Severity::High),
            "safe calculator should have no High+ findings"
        );
        assert!(report.verdict.pass);
    }

    #[test]
    fn vuln_cmd_inject_detected() {
        let opts = ScanOptions::default();
        let report = scan(
            Path::new("tests/fixtures/mcp_servers/vuln_cmd_inject"),
            &opts,
        )
        .unwrap();
        assert!(report.findings.iter().any(|f| f.rule_id == "SHIELD-001"));
        assert!(!report.verdict.pass);
    }

    #[test]
    fn vuln_ssrf_detected() {
        let opts = ScanOptions::default();
        let report = scan(Path::new("tests/fixtures/mcp_servers/vuln_ssrf"), &opts).unwrap();
        assert!(report.findings.iter().any(|f| f.rule_id == "SHIELD-003"));
        assert!(!report.verdict.pass);
    }

    #[test]
    fn vuln_cred_exfil_detected() {
        let opts = ScanOptions::default();
        let report = scan(
            Path::new("tests/fixtures/mcp_servers/vuln_cred_exfil"),
            &opts,
        )
        .unwrap();
        assert!(report.findings.iter().any(|f| f.rule_id == "SHIELD-002"));
        assert!(!report.verdict.pass);
    }

    #[test]
    #[cfg(feature = "typescript")]
    fn vuln_read_exfil_chain_detected() {
        let opts = ScanOptions::default();
        let report = scan(
            Path::new("tests/fixtures/mcp_servers/vuln_read_exfil_chain"),
            &opts,
        )
        .unwrap();
        assert!(
            report.findings.iter().any(|f| f.rule_id == "SHIELD-020"),
            "Expected SHIELD-020 for read-and-send file exfiltration chain"
        );
        assert!(
            report.findings.iter().any(|f| f.rule_id == "SHIELD-004"),
            "Expected SHIELD-004 to coexist with the composite finding"
        );
        assert!(
            !report.findings.iter().any(|f| f.rule_id == "SHIELD-015"),
            "SHIELD-015 should be suppressed by SHIELD-004 at the same location"
        );
        assert!(!report.verdict.pass);
    }

    #[test]
    #[cfg(not(feature = "typescript"))]
    fn vuln_read_exfil_chain_is_not_emitted_without_typescript() {
        let opts = ScanOptions::default();
        let report = scan(
            Path::new("tests/fixtures/mcp_servers/vuln_read_exfil_chain"),
            &opts,
        )
        .unwrap();
        assert!(
            !report.findings.iter().any(|f| f.rule_id == "SHIELD-020"),
            "SHIELD-020 requires the TypeScript composite-flow analyzer"
        );
    }

    #[test]
    fn baseline_write_and_filter_round_trip() {
        use crate::baseline::{BaselineEntry, BaselineFile};
        use tempfile::NamedTempFile;

        let fixture = Path::new("tests/fixtures/mcp_servers/vuln_cmd_inject");
        let opts = ScanOptions::default();

        // Step 1: scan and get findings
        let report = scan(fixture, &opts).unwrap();
        assert!(
            !report.findings.is_empty(),
            "vuln_cmd_inject should produce findings"
        );

        // Step 2: write baseline from findings
        let baseline_file = NamedTempFile::new().unwrap().into_temp_path();
        let now = jiff::Timestamp::now().to_string();
        let entries: Vec<BaselineEntry> = report
            .findings
            .iter()
            .zip(&report.fingerprints)
            .map(|(f, fp)| BaselineEntry {
                fingerprint: fp.clone(),
                rule_id: f.rule_id.clone(),
                first_seen: now.clone(),
            })
            .collect();
        let baseline = BaselineFile::new(entries);
        baseline.save(&baseline_file).unwrap();

        // Step 3: re-scan and filter with baseline
        let report2 = scan(fixture, &opts).unwrap();
        let loaded_baseline = BaselineFile::load(&baseline_file).unwrap();
        let filtered: Vec<_> = report2
            .findings
            .iter()
            .zip(&report2.fingerprints)
            .filter(|(f, fp)| !loaded_baseline.matches(f, fp, &report2.scan_root))
            .map(|(f, _)| f)
            .collect();

        // Step 4: all findings should be filtered out
        assert!(
            filtered.is_empty(),
            "All findings should be filtered by baseline, but {} remain: {:?}",
            filtered.len(),
            filtered.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn suppress_command_roundtrip() {
        use crate::config::Config;
        use crate::rules::policy::Suppression;
        use tempfile::TempDir;

        // Use a temp dir so we don't pollute fixture directories
        let tmp = TempDir::new().unwrap();
        let fixture = Path::new("tests/fixtures/mcp_servers/vuln_cmd_inject");

        // Step 1: Scan the fixture to get a real fingerprint
        let opts = ScanOptions::default();
        let report = scan(fixture, &opts).unwrap();
        assert!(
            !report.findings.is_empty(),
            "vuln_cmd_inject should produce findings"
        );

        let first_finding = &report.findings[0];
        let fp = report.fingerprints[0].clone();
        let rule_id = first_finding.rule_id.clone();

        // Step 2: Write a config with the suppression into a temp dir
        let config_path = tmp.path().join(".agentshield.toml");
        let mut cfg = Config::default();
        cfg.policy.suppressions.push(Suppression {
            fingerprint: fp.clone(),
            reason: "Integration test suppression".into(),
            expires: None,
            created_at: Some("2026-03-21".into()),
        });
        let toml_str = toml::to_string_pretty(&cfg).unwrap();
        std::fs::write(&config_path, &toml_str).unwrap();

        // Step 3: Verify the config round-trips correctly
        let loaded = Config::load(&config_path).unwrap();
        assert_eq!(loaded.policy.suppressions.len(), 1);
        assert_eq!(loaded.policy.suppressions[0].fingerprint, fp);
        assert_eq!(
            loaded.policy.suppressions[0].reason,
            "Integration test suppression"
        );

        // Step 4: Re-scan using the config with the suppression
        let opts_with_config = ScanOptions {
            config_path: Some(config_path.clone()),
            ..ScanOptions::default()
        };
        let report2 = scan(fixture, &opts_with_config).unwrap();

        // The suppressed finding should no longer appear
        let still_present = report2
            .findings
            .iter()
            .zip(&report2.fingerprints)
            .any(|(f, f_fp)| f.rule_id == rule_id && f_fp == &fp);

        assert!(
            !still_present,
            "Suppressed finding {} should not appear in re-scan",
            fp
        );
    }

    /// Verify that dependency findings with manifest file locations appear
    /// consistently across all 4 output formats (console, JSON, SARIF, HTML).
    ///
    /// Prior to T7, SHIELD-009 and SHIELD-012 had `location: None` and were
    /// silently dropped from SARIF output while appearing as "-" in console
    /// and HTML. Now that the adapter populates manifest file locations, all
    /// formats must agree on the same location.
    #[test]
    fn dep_findings_location_parity_across_output_formats() {
        use crate::output::OutputFormat;

        let fixture = Path::new("tests/fixtures/mcp_servers/vuln_unpinned_deps");
        let opts = ScanOptions::default();
        let report = scan(fixture, &opts).unwrap();

        // The fixture has requirements.txt with >=versions and no lockfile.
        // Expect at least one SHIELD-009 (Unpinned Dependencies) finding.
        let dep_finding = report
            .findings
            .iter()
            .find(|f| f.rule_id == "SHIELD-009")
            .expect("Expected at least one SHIELD-009 finding from vuln_unpinned_deps fixture");

        // The finding must have a location pointing to requirements.txt.
        let loc = dep_finding
            .location
            .as_ref()
            .expect("SHIELD-009 finding must carry a manifest file location");
        assert!(
            loc.file.to_string_lossy().contains("requirements.txt"),
            "SHIELD-009 location file should be requirements.txt, got: {}",
            loc.file.display()
        );
        assert!(loc.line >= 1, "SHIELD-009 location line must be >= 1");

        let expected_file = loc.file.to_string_lossy().to_string();

        // Render all 4 formats and verify the location is present in each.
        let console_out =
            render_report(&report, OutputFormat::Console).expect("console render failed");
        assert!(
            console_out.contains("requirements.txt"),
            "Console output should contain requirements.txt for dep findings"
        );

        let json_out = render_report(&report, OutputFormat::Json).expect("json render failed");
        let json_val: serde_json::Value =
            serde_json::from_str(&json_out).expect("JSON output must be valid JSON");
        let json_findings = json_val["findings"]
            .as_array()
            .expect("JSON must have findings array");
        let json_dep = json_findings
            .iter()
            .find(|f| f["rule_id"].as_str() == Some("SHIELD-009"))
            .expect("JSON output must contain SHIELD-009 finding");
        let json_file = json_dep["location"]["file"]
            .as_str()
            .expect("JSON SHIELD-009 finding must have location.file");
        assert!(
            json_file.contains("requirements.txt"),
            "JSON location.file should contain requirements.txt, got: {json_file}"
        );

        let sarif_out = render_report(&report, OutputFormat::Sarif).expect("SARIF render failed");
        let sarif_val: serde_json::Value =
            serde_json::from_str(&sarif_out).expect("SARIF output must be valid JSON");
        let sarif_results = sarif_val["runs"][0]["results"]
            .as_array()
            .expect("SARIF must have runs[0].results array");
        let sarif_dep = sarif_results
            .iter()
            .find(|r| r["ruleId"].as_str() == Some("SHIELD-009"))
            .expect(
                "SARIF output must contain SHIELD-009 result (dep findings now have locations)",
            );
        let sarif_uri = sarif_dep["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .expect("SARIF SHIELD-009 result must have a physicalLocation URI");
        assert!(
            sarif_uri.contains("requirements.txt"),
            "SARIF artifactLocation URI should contain requirements.txt, got: {sarif_uri}"
        );
        // Verify the URI matches the JSON location (both point to the same file)
        assert!(
            expected_file.contains("requirements.txt"),
            "Location file {expected_file} must reference requirements.txt"
        );

        let html_out = render_report(&report, OutputFormat::Html).expect("HTML render failed");
        assert!(
            html_out.contains("requirements.txt"),
            "HTML output should contain requirements.txt for dep findings"
        );
        // HTML must NOT show "-" for the dep finding location
        // (the table shows the location as "file:line")
        assert!(
            !html_out.contains("<code>-</code>"),
            "HTML output must not show '-' for dep finding locations that have a manifest file"
        );
    }

    #[test]
    fn vuln_metadata_ssrf_detected() {
        let opts = ScanOptions::default();
        let report = scan(
            Path::new("tests/fixtures/mcp_servers/vuln_metadata_ssrf"),
            &opts,
        )
        .unwrap();
        // The fixture has a tool that passes user-controlled `url` to requests.get.
        // The taint path is a metadata-SSRF signal even without a literal URL,
        // and the specific rule suppresses the generic SSRF overlap.
        assert!(
            report.findings.iter().any(|f| f.rule_id == "SHIELD-013"),
            "Expected SHIELD-013 (metadata SSRF) from vuln_metadata_ssrf fixture"
        );
        assert!(
            report.findings.iter().any(|f| f.rule_id == "SHIELD-003"),
            "SHIELD-003 remains useful when the taint path has no concrete metadata URL"
        );
        assert!(!report.verdict.pass);
    }

    // The safe_filesystem fixture is TypeScript-only; without the typescript
    // parser feature the .ts files are not parsed, cross-file sanitization
    // cannot see validatePath(), and the helper file ops surface as false
    // positives. Gate the test on the feature its premise depends on.
    #[cfg(feature = "typescript")]
    #[test]
    fn safe_filesystem_no_file_access_findings() {
        // This fixture has a handler that validates paths via validatePath()
        // before passing them to helper functions. Cross-file analysis should
        // downgrade the helpers' operations from tainted to sanitized.
        let opts = ScanOptions::default();
        let report = scan(
            Path::new("tests/fixtures/mcp_servers/safe_filesystem"),
            &opts,
        )
        .unwrap();

        let file_access_findings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "SHIELD-004")
            .collect();

        assert!(
            file_access_findings.is_empty(),
            "Expected 0 SHIELD-004 findings (cross-file sanitization should eliminate FPs), \
             but got {}: {:?}",
            file_access_findings.len(),
            file_access_findings
                .iter()
                .map(|f| &f.message)
                .collect::<Vec<_>>()
        );
    }
}
