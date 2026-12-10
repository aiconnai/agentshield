use std::path::{Path, PathBuf};

use agentshield::baseline::BaselineFile;
use agentshield::error::{Result, ShieldError};
use agentshield::fix::{FilePatch, FixEngine, finding_is_in_file, rule_is_selected};
use agentshield::{ScanOptions, ScanReport, scan};

pub struct FixArgs {
    pub path: PathBuf,
    pub dry_run: bool,
    pub rules: Vec<String>,
    pub fingerprint: Option<String>,
    pub expected_line: Option<usize>,
    pub scan_root: Option<PathBuf>,
    pub baseline_path: Option<PathBuf>,
    pub scan_options: ScanOptions,
}

pub fn parse_fingerprint(value: &str) -> std::result::Result<String, String> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(value.to_ascii_lowercase())
    } else {
        Err("expected a 64-character hexadecimal finding fingerprint".into())
    }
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
    let scan_path = scan_path(&args, target_file.as_deref())?;
    println!(
        "Scanning target for fixable findings: {}",
        scan_path.display()
    );

    let mut report = scan(&scan_path, &args.scan_options)?;
    if let Some(path) = args.baseline_path.as_deref() {
        let baseline = BaselineFile::load(path)?;
        let scan_root = report.scan_root.clone();
        report.retain_findings(|finding, fp| !baseline.matches(finding, fp, &scan_root));
    }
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
                println!("No findings detected to fix.");
                return Ok(0);
            }
            engine.generate_patches(&report.findings, &report.scan_root, Some(&args.rules))?
        }
    };

    if patches.is_empty() {
        println!("No autofixes available for detected findings.");
        return Ok(0);
    }

    let total_fixes: usize = patches.iter().map(|p| p.applied_fixes.len()).sum();

    if args.dry_run {
        println!(
            "\n[DRY RUN] Proposed {} fix(es) across {} file(s):\n",
            total_fixes,
            patches.len()
        );
        for patch in &patches {
            println!("{}", patch.render_diff());
        }
        return Ok(0);
    }

    println!(
        "\nApplying {} fix(es) across {} file(s)...",
        total_fixes,
        patches.len()
    );

    for patch in &patches {
        if target_file.is_some() {
            patch.write_if_unchanged()?;
        } else {
            patch.write_to_disk()?;
        }
        println!("  Fixed: {}", patch.file_path.display());
        for fix in &patch.applied_fixes {
            println!(
                "    - [{}] line {}: {}",
                fix.rule_id, fix.line_number, fix.description
            );
        }
    }

    println!(
        "\nSuccessfully applied {} fix(es). Run `agentshield scan` to verify.",
        total_fixes
    );
    Ok(0)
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
