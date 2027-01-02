use std::io::Write;
use std::path::{Path, PathBuf};

use agentshield::baseline::{BaselineEntry, BaselineFile};
use agentshield::config::ScanPathFilterSummary;
use agentshield::egress::policy::EgressPolicy;
use agentshield::error::{Result, ShieldError};
use agentshield::output::OutputFormat;
use agentshield::rules::Severity;
use agentshield::ux::ExplainOptions;
use agentshield::{ScanOptions, ScanStatusOutcome};
use serde::Serialize;

pub(super) struct ScanArgs {
    pub(super) path: PathBuf,
    pub(super) config: Option<PathBuf>,
    pub(super) format_str: String,
    pub(super) fail_on_str: Option<String>,
    pub(super) output_path: Option<PathBuf>,
    pub(super) status_path: Option<PathBuf>,
    pub(super) ignore_tests: bool,
    pub(super) baseline_path: Option<PathBuf>,
    pub(super) include_patterns: Vec<String>,
    pub(super) exclude_patterns: Vec<String>,
    pub(super) write_baseline_path: Option<PathBuf>,
    pub(super) emit_egress_policy_path: Option<PathBuf>,
    pub(super) explain: bool,
    pub(super) coverage_report: Option<PathBuf>,
    pub(super) require_complete_coverage: bool,
    pub(super) experimental_risk: bool,
    pub(super) rules_dir: Option<PathBuf>,
    pub(super) trust_target_config: bool,
}

#[derive(Clone, Copy, Serialize)]
#[serde(transparent)]
struct ScanStatus(agentshield::ScanStatus);

impl ScanStatus {
    fn new(outcome: ScanStatusOutcome, finding_count: usize) -> Self {
        Self(agentshield::ScanStatus::new(outcome, finding_count))
    }

    fn from_error(error: &ShieldError) -> Self {
        Self(agentshield::ScanStatus::from_error(error))
    }

    fn exit_code(self) -> i32 {
        self.0.exit_code
    }
}

fn write_new(path: &Path, kind: &str, value: &impl Serialize) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tempfile::NamedTempFile::new_in(parent)
        .and_then(|mut file| {
            let mut writer = std::io::BufWriter::new(file.as_file_mut());
            serde_json::to_writer(&mut writer, value)?;
            writer.write_all(b"\n")?;
            writer.flush()?;
            drop(writer);
            file.as_file().sync_all()?;
            file.persist_noclobber(path)
                .map(|_| ())
                .map_err(|error| error.error)
        })
        .map_err(|err| {
            ShieldError::Output(format!("could not write {kind} {}: {err}", path.display()))
        })
}

pub(super) fn cmd_scan(mut args: ScanArgs) -> Result<i32> {
    let status_path = args.status_path.take();
    if let (Some(coverage_path), Some(status)) =
        (args.coverage_report.as_ref(), status_path.as_ref())
    {
        ensure_distinct_coverage_destination(coverage_path, &[Some(status)])?;
    }
    let result = run_scan(args);
    if let Some(path) = status_path {
        let status = match &result {
            Ok(status) => *status,
            Err(error) => ScanStatus::from_error(error),
        };
        if let Err(error) = write_new(&path, "scan status", &status) {
            if result.is_ok() {
                return Err(error);
            }
            eprintln!("Warning: {error}");
        }
    }
    result.map(ScanStatus::exit_code)
}

/// Canonicalize an output destination even before the file itself exists,
/// following dangling symlink chains (up to 16 hops) and resolving parent
/// directories to catch symlinked or relative aliases before writing any
/// artifact to disk.
fn destination_identity(path: &Path) -> Option<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..16 {
        if let Ok(canonical) = current.canonicalize() {
            return Some(canonical);
        }
        if let Ok(meta) = std::fs::symlink_metadata(&current)
            && meta.file_type().is_symlink()
            && let Ok(target) = std::fs::read_link(&current)
        {
            current = if target.is_absolute() {
                target
            } else {
                let parent = current
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                parent.join(target)
            };
            continue;
        }
        break;
    }
    let file_name = current.file_name()?;
    let parent = current
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent
        .canonicalize()
        .ok()
        .map(|canonical_parent| canonical_parent.join(file_name))
}

fn ensure_distinct_coverage_destination(
    coverage_report: &Path,
    other_destinations: &[Option<&PathBuf>],
) -> Result<()> {
    let Some(destination) = destination_identity(coverage_report) else {
        return Ok(());
    };
    for other in other_destinations.iter().flatten() {
        if destination_identity(other).is_some_and(|candidate| candidate == destination) {
            return Err(ShieldError::Output(
                "coverage report must have a distinct destination".into(),
            ));
        }
    }
    Ok(())
}

fn run_scan(args: ScanArgs) -> Result<ScanStatus> {
    let ScanArgs {
        path,
        config,
        format_str,
        fail_on_str,
        output_path,
        ignore_tests,
        baseline_path,
        include_patterns,
        exclude_patterns,
        write_baseline_path,
        emit_egress_policy_path,
        explain,
        coverage_report,
        require_complete_coverage,
        experimental_risk,
        rules_dir,
        trust_target_config,
        ..
    } = args;
    let format = OutputFormat::from_str_lenient(&format_str).unwrap_or_else(|| {
        eprintln!("Warning: unknown format '{}', using console", format_str);
        OutputFormat::Console
    });

    if explain && format != OutputFormat::Console {
        return Err(agentshield::error::ShieldError::Config(
            "`scan --explain` is console-only; remove --format or use --format console".into(),
        ));
    }
    if explain && experimental_risk {
        return Err(agentshield::error::ShieldError::Config(
            "`scan --explain` and `--experimental-risk` are separate output modes".into(),
        ));
    }
    if experimental_risk && !matches!(format, OutputFormat::Console | OutputFormat::Json) {
        return Err(agentshield::error::ShieldError::Config(
            "`--experimental-risk` supports only console and JSON output".into(),
        ));
    }

    let fail_on = parse_optional_severity(fail_on_str.as_deref())?;
    if let Some(ref coverage_path) = coverage_report {
        ensure_distinct_coverage_destination(
            coverage_path,
            &[
                output_path.as_ref(),
                write_baseline_path.as_ref(),
                emit_egress_policy_path.as_ref(),
            ],
        )?;
    }
    let options = ScanOptions {
        config_path: config,
        format,
        fail_on_override: fail_on,
        ignore_tests,
        custom_rules_dir: rules_dir,
        trust_target_config,
    };

    let policy = agentshield::resolve_scan_policy(&path, &options)?;
    if let Some(notice) = policy.ignored_notice() {
        eprintln!("{notice}");
    }
    let mut cfg = policy.config.clone();

    let effective_ignore_tests = ignore_tests || cfg.scan.ignore_tests;

    let mut outcome = match agentshield::ScanRequest::new(&path)
        .options(options)
        .resolved_policy(policy)
        .path_filters(&include_patterns, &exclude_patterns)
        .collect_inventory(coverage_report.is_some())
        .run()
    {
        Ok(result) => result,
        Err(err) if explain && agentshield::ux::is_no_adapter(&err) => {
            // The scanner already validated the merged patterns. Keep their original
            // spelling and order for the explanation without compiling them again.
            cfg.scan.include.extend(include_patterns);
            cfg.scan.exclude.extend(exclude_patterns);
            let path_filter_summary = ScanPathFilterSummary {
                include: cfg.scan.include,
                exclude: cfg.scan.exclude,
            };
            let rendered = agentshield::ux::render_no_adapter_explain(
                &path,
                effective_ignore_tests,
                &path_filter_summary,
            );
            write_rendered(output_path.as_ref(), &rendered)?;
            return Ok(ScanStatus::new(ScanStatusOutcome::NoAdapter, 0));
        }
        Err(err) => return Err(err),
    };

    if let (Some(file), Some(full)) = (coverage_report, outcome.coverage_report()) {
        write_new(&file, "coverage report", &full)?;
        // The primary renderers can overwrite files. Reject aliases too.
        let destination = file.canonicalize()?;
        for other in [
            output_path.as_ref(),
            write_baseline_path.as_ref(),
            emit_egress_policy_path.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if other.canonicalize().is_ok_and(|path| path == destination) {
                return Err(ShieldError::Output(
                    "coverage report must have a distinct destination".into(),
                ));
            }
        }
    }
    warn_about_coverage_gaps(&outcome.coverage);

    if require_complete_coverage {
        outcome.ensure_complete_coverage()?;
    }

    let input_baseline = if let Some(bl_path) = baseline_path.as_deref() {
        let baseline = BaselineFile::load(bl_path)?;
        if baseline.uses_legacy_fingerprints() {
            eprintln!(
                "note: baseline {} uses legacy schema v{}; matching with legacy fingerprints. \
                 Re-run with --write-baseline to upgrade it.",
                bl_path.display(),
                baseline.schema_version
            );
        }
        Some(baseline)
    } else {
        None
    };

    if let Some(ref wb_path) = write_baseline_path {
        let known_since: std::collections::HashMap<_, _> = input_baseline
            .iter()
            .flat_map(|baseline| &baseline.entries)
            .map(|entry| (entry.fingerprint.as_str(), entry.first_seen.as_str()))
            .collect();
        let uses_legacy = input_baseline
            .as_ref()
            .is_some_and(BaselineFile::uses_legacy_fingerprints);
        let now = jiff::Timestamp::now().to_string();
        let entries: Vec<BaselineEntry> = outcome
            .report
            .findings
            .iter()
            .zip(outcome.report.finding_fingerprints().iter())
            .map(|(finding, fingerprint)| {
                let legacy =
                    uses_legacy.then(|| finding.legacy_fingerprint(&outcome.report.scan_root));
                let input_fingerprint = legacy.as_deref().unwrap_or(fingerprint);
                BaselineEntry {
                    fingerprint: fingerprint.clone(),
                    rule_id: finding.rule_id.clone(),
                    first_seen: known_since
                        .get(input_fingerprint)
                        .copied()
                        .unwrap_or(&now)
                        .to_owned(),
                }
            })
            .collect();
        let baseline = BaselineFile::new(entries);
        baseline.save(wb_path)?;
        eprintln!(
            "Wrote {} findings to baseline: {}",
            outcome.report.findings.len(),
            wb_path.display()
        );
    }

    if let Some(baseline) = input_baseline {
        outcome.apply_baseline(&baseline);
    }

    let status = ScanStatus(outcome.status());
    let rule_metadata = outcome.rule_metadata().to_vec();
    let (report, coverage) = outcome.into_parts();

    if let Some(ref egress_path) = emit_egress_policy_path {
        let policy = EgressPolicy::from_scan_targets(&report.targets);
        policy.save(egress_path)?;
        if policy.domains.allow.is_empty() {
            eprintln!(
                "Warning: no literal outbound domains inferred; wrote deny-all (`deny = [\"*\"]`) egress policy to {}",
                egress_path.display()
            );
        } else {
            eprintln!(
                "Wrote egress policy with {} allowed domain(s) to {}",
                policy.domains.allow.len(),
                egress_path.display()
            );
        }
    }

    let rendered = if explain {
        agentshield::ux::render_explain_with_coverage(
            &report,
            &ExplainOptions {
                ignore_tests: effective_ignore_tests,
            },
            &coverage,
        )
    } else if experimental_risk {
        agentshield::render_report_with_experimental_risk_and_coverage_details_and_rules(
            &report,
            format,
            &coverage,
            &rule_metadata,
        )?
    } else {
        agentshield::render_report_with_coverage_details_and_rules(
            &report,
            format,
            &coverage,
            &rule_metadata,
        )?
    };

    write_rendered(output_path.as_ref(), &rendered)?;

    Ok(status)
}

/// Maximum number of skipped paths named in the stderr warning.
const MAX_WARNED_COVERAGE_PATHS: usize = 10;

/// Warn on stderr about files and directories that were not fully scanned
/// (truncated, unreadable or beyond the depth limit). Deliberately pruned
/// dependency directories are not warned about; the JSON report lists them.
fn warn_about_coverage_gaps(coverage: &agentshield::coverage::ScanCoverageDetails) {
    let gaps: Vec<_> = coverage.gaps().collect();
    if gaps.is_empty() {
        return;
    }
    eprintln!(
        "warning: {} path(s) were not fully scanned; findings there may be missing:",
        gaps.len()
    );
    for entry in gaps.iter().take(MAX_WARNED_COVERAGE_PATHS) {
        let path = entry.path.escape_debug();
        let reason = entry.reason.as_str();
        match &entry.detail {
            Some(detail) => eprintln!("  {path} [{reason}]: {}", detail.escape_debug()),
            None => eprintln!("  {path} [{reason}]"),
        }
    }
    if gaps.len() > MAX_WARNED_COVERAGE_PATHS {
        eprintln!(
            "  ... and {} more (use --coverage-report PATH for the full coverage list)",
            gaps.len() - MAX_WARNED_COVERAGE_PATHS
        );
    }
}

fn parse_optional_severity(value: Option<&str>) -> Result<Option<Severity>> {
    match value {
        Some(raw) => {
            let sev = Severity::from_str_lenient(raw).ok_or_else(|| {
                agentshield::error::ShieldError::Config(format!(
                    "unknown severity '{raw}' (expected info, low, medium, high, or critical)"
                ))
            })?;
            Ok(Some(sev))
        }
        None => Ok(None),
    }
}

fn write_rendered(output_path: Option<&PathBuf>, rendered: &str) -> Result<()> {
    match output_path {
        Some(out) => std::fs::write(out, rendered)?,
        None => {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(rendered.as_bytes())?;
            stdout.flush()?;
        }
    }
    Ok(())
}
