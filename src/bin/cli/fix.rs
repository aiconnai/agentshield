use std::path::{Path, PathBuf};

use agentshield::baseline::BaselineFile;
use agentshield::error::{Result, ShieldError};
use agentshield::fix::{
    FilePatch, FixEngine, finding_is_in_file, is_rule_autofixable, rule_is_selected,
};
use agentshield::rules::fingerprint::scan_relative_path;
use agentshield::{ScanOptions, ScanReport, ScanRequest};
use serde::Serialize;

use crate::ConsoleJsonFormat;

pub struct FixArgs {
    pub path: PathBuf,
    pub dry_run: bool,
    pub format: ConsoleJsonFormat,
    pub rules: Vec<String>,
    pub fingerprint: Option<String>,
    pub expected_line: Option<usize>,
    pub scan_root: Option<PathBuf>,
    pub baseline_path: Option<PathBuf>,
    pub scan_options: ScanOptions,
}

#[derive(Serialize)]
struct FixJsonReport {
    schema_version: &'static str,
    dry_run: bool,
    scan_root: String,
    total_fixes: usize,
    files_modified: usize,
    patches: Vec<FixJsonPatch>,
}

#[derive(Serialize)]
struct FixJsonPatch {
    file_path: String,
    applied_fixes: Vec<FixJsonEntry>,
    diff: String,
}

#[derive(Serialize)]
struct FixJsonEntry {
    rule_id: String,
    line_number: usize,
    description: String,
}

pub fn parse_fingerprint(value: &str) -> std::result::Result<String, String> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(value.to_ascii_lowercase())
    } else {
        Err("expected a 64-character hexadecimal finding fingerprint".into())
    }
}

fn escape_glob_literal(path: &str) -> String {
    let mut escaped = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            '*' | '?' | '[' | ']' => {
                escaped.push('[');
                escaped.push(ch);
                escaped.push(']');
            }
            other => escaped.push(other),
        }
    }
    escaped
}

fn scoped_target_include(
    scan_root: &Path,
    target_file: Option<&Path>,
    policy_include_empty: bool,
    fingerprint: Option<&str>,
    rules: &[String],
) -> Vec<String> {
    let Some(file) = target_file else {
        return Vec::new();
    };
    if !policy_include_empty {
        return Vec::new();
    }
    // Without --fingerprint, FixEngine only modifies SHIELD-009 and SHIELD-016
    // (both single-file local rules). With --fingerprint, restrict scanning to
    // the single file only when --rules explicitly selects local autofixable
    // rules so cross-file findings with no autofix still report "No supported
    // autofix" rather than "Finding is no longer present".
    let can_scope_single_file = fingerprint.is_none()
        || (!rules.is_empty() && rules.iter().all(|rule| is_rule_autofixable(rule)));
    if !can_scope_single_file {
        return Vec::new();
    }
    let canonical_root = scan_root
        .canonicalize()
        .unwrap_or_else(|_| scan_root.to_path_buf());
    let relative = scan_relative_path(file, &canonical_root);
    if relative.is_empty() || relative.starts_with("..") {
        return Vec::new();
    }
    vec![escape_glob_literal(&relative)]
}

pub fn cmd_fix(args: FixArgs) -> Result<i32> {
    let target_file = args
        .path
        .is_file()
        .then(|| args.path.canonicalize())
        .transpose()?;
    if args.fingerprint.is_some() && target_file.is_none() {
        return Err(ShieldError::Config(
            "--fingerprint requires an existing file target".into(),
        ));
    }
    if args.scan_root.is_some() && target_file.is_none() {
        return Err(ShieldError::Config(
            "--scan-root requires an existing file target".into(),
        ));
    }
    let scan_path = scan_path(&args, target_file.as_deref())?;
    let json_output = args.format == ConsoleJsonFormat::Json;
    if !json_output {
        println!(
            "Scanning target for fixable findings: {}",
            scan_path.display()
        );
    }

    let policy = agentshield::resolve_scan_policy(&scan_path, &args.scan_options)?;
    if let Some(notice) = policy.ignored_notice() {
        eprintln!("{notice}");
    }
    let scoped_include = scoped_target_include(
        &scan_path,
        target_file.as_deref(),
        policy.config.scan.include.is_empty(),
        args.fingerprint.as_deref(),
        &args.rules,
    );
    let mut outcome = ScanRequest::new(&scan_path)
        .options(args.scan_options)
        .resolved_policy(policy)
        .path_filters(&scoped_include, &[])
        .run()?;
    if let Some(path) = args.baseline_path.as_deref() {
        let baseline = BaselineFile::load(path)?;
        outcome.apply_baseline(&baseline);
    }
    let report = outcome.report;
    let engine = FixEngine::new();
    let patches = match (target_file.as_deref(), args.fingerprint.as_deref()) {
        (Some(file), Some(fingerprint)) => {
            vec![selected_patch(
                &engine,
                &report,
                file,
                fingerprint,
                args.expected_line,
                &args.rules,
            )?]
        }
        (Some(file), None) => engine
            .generate_file_patch(&report.findings, file, &args.rules)
            .into_iter()
            .collect(),
        (None, _) => {
            if report.findings.is_empty() {
                if json_output {
                    emit_fix_json(&report.scan_root, args.dry_run, &[])?;
                } else {
                    println!("No findings detected to fix.");
                }
                return Ok(0);
            }
            engine.generate_patches(&report.findings, &report.scan_root, Some(&args.rules))?
        }
    };

    if patches.is_empty() {
        if json_output {
            emit_fix_json(&report.scan_root, args.dry_run, &[])?;
        } else {
            println!("No autofixes available for detected findings.");
        }
        return Ok(0);
    }

    let total_fixes: usize = patches.iter().map(|p| p.applied_fixes.len()).sum();

    if args.dry_run {
        if json_output {
            emit_fix_json(&report.scan_root, true, &patches)?;
        } else {
            println!(
                "\n[DRY RUN] Proposed {} fix(es) across {} file(s):\n",
                total_fixes,
                patches.len()
            );
            for patch in &patches {
                println!("{}", patch.render_diff());
            }
        }
        return Ok(0);
    }

    if !json_output {
        println!(
            "\nApplying {} fix(es) across {} file(s)...",
            total_fixes,
            patches.len()
        );
    }

    for patch in &patches {
        if target_file.is_some() {
            patch.write_if_unchanged()?;
        } else {
            patch.write_to_disk()?;
        }
        if !json_output {
            println!("  Fixed: {}", patch.file_path.display());
            for fix in &patch.applied_fixes {
                println!(
                    "    - [{}] line {}: {}",
                    fix.rule_id, fix.line_number, fix.description
                );
            }
        }
    }

    if json_output {
        emit_fix_json(&report.scan_root, false, &patches)?;
    } else {
        println!(
            "\nSuccessfully applied {} fix(es). Run `agentshield scan` to verify.",
            total_fixes
        );
    }
    Ok(0)
}

fn emit_fix_json(scan_root: &Path, dry_run: bool, patches: &[FilePatch]) -> Result<()> {
    let total_fixes: usize = patches.iter().map(|p| p.applied_fixes.len()).sum();
    let payload = FixJsonReport {
        schema_version: "fix-v1",
        dry_run,
        scan_root: scan_root.display().to_string(),
        total_fixes,
        files_modified: patches.len(),
        patches: patches
            .iter()
            .map(|patch| FixJsonPatch {
                file_path: patch.file_path.display().to_string(),
                applied_fixes: patch
                    .applied_fixes
                    .iter()
                    .map(|fix| FixJsonEntry {
                        rule_id: fix.rule_id.clone(),
                        line_number: fix.line_number,
                        description: fix.description.clone(),
                    })
                    .collect(),
                diff: patch.render_diff(),
            })
            .collect(),
    };
    println!("{}", serde_json::to_string_pretty(&payload)?);
    Ok(())
}

fn scan_path(args: &FixArgs, target_file: Option<&Path>) -> Result<PathBuf> {
    let Some(file) = target_file else {
        return Ok(args.path.clone());
    };
    if let Some(root) = &args.scan_root {
        let root = root.canonicalize()?;
        if !root.is_dir() || !file.starts_with(&root) {
            return Err(ShieldError::Config(
                "The file target must be inside the scan root directory".into(),
            ));
        }
        return Ok(root);
    }
    file.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| ShieldError::Config("The file target has no parent directory".into()))
}

fn selected_patch(
    engine: &FixEngine,
    report: &ScanReport,
    file: &Path,
    fingerprint: &str,
    expected_line: Option<usize>,
    rules: &[String],
) -> Result<FilePatch> {
    let fingerprints = report.finding_fingerprints();
    let finding = report
        .findings
        .iter()
        .zip(fingerprints.iter())
        .find(|(finding, current)| {
            *current == fingerprint
                && finding_is_in_file(finding, file)
                && rule_is_selected(&finding.rule_id, rules)
                && expected_line.is_none_or(|line| {
                    finding.location.as_ref().is_some_and(|location| location.line == line)
                })
        })
        .map(|(finding, _)| finding)
        .ok_or_else(|| {
            ShieldError::Config(
                "Finding is no longer present at the selected location. Rescan and select a current finding."
                    .into(),
            )
        })?;

    engine
        .generate_finding_patch(finding, file)?
        .ok_or_else(|| ShieldError::Rule {
            rule_id: finding.rule_id.clone(),
            message:
                "No supported autofix for the selected finding. Apply the remediation manually."
                    .into(),
        })
}
