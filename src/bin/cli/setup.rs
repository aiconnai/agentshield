use std::io::Write;
use std::path::{Path, PathBuf};

use agentshield::config::{Config, ScanPathFilterSummary};
use agentshield::doctor::DoctorReport;
use agentshield::egress::policy::EgressPolicy;
use agentshield::output::OutputFormat;
use agentshield::rules::Severity;
use agentshield::ux::{CiInstallOptions, ExplainOptions};
use agentshield::{ScanOptions, ScanRequest};

pub(super) struct CiInstallRequest {
    pub output: PathBuf,
    pub force: bool,
    pub scan_path: String,
    pub fail_on: String,
    pub include_tests: bool,
    pub baseline: Option<String>,
    pub upload_sarif: bool,
    pub suite: bool,
}

pub(super) fn cmd_quickstart(
    path: PathBuf,
    force: bool,
    fail_on_str: String,
    include_tests: bool,
    trust_target_config: bool,
) -> Result<i32, agentshield::error::ShieldError> {
    let fail_on = require_severity(&fail_on_str)?;
    let ignore_tests = !include_tests;
    let config_path = path.join(".agentshield.toml");

    println!("AgentShield quickstart");
    println!("Project: {}", path.display());

    let starter = agentshield::ux::quickstart_config_toml(fail_on, ignore_tests);
    let created_config = write_file_no_follow(&config_path, &starter, force)?;
    if !created_config {
        println!(
            "Config: {} already exists; left unchanged",
            config_path.display()
        );
    } else {
        println!("Config: created {}", config_path.display());
    }

    println!(
        "CI: run `agentshield ci install --scan-path {}` to add GitHub Actions",
        shell_display_path(&path)
    );
    println!();

    // Trust a freshly written starter config immediately; for a pre-existing
    // config in an external directory, require the standard cwd or explicit
    // `--trust-target-config` opt-in so untrusted repos cannot silence findings.
    let options = ScanOptions {
        config_path: created_config.then_some(config_path),
        format: OutputFormat::Console,
        fail_on_override: Some(fail_on),
        ignore_tests,
        custom_rules_dir: None,
        trust_target_config: created_config || trust_target_config,
    };

    let policy = agentshield::resolve_scan_policy(&path, &options)?;
    if let Some(notice) = policy.ignored_notice() {
        eprintln!("{notice}");
    }
    let ignore_tests = ignore_tests || policy.config.scan.ignore_tests;
    let filters = ScanPathFilterSummary {
        include: policy.config.scan.include.clone(),
        exclude: policy.config.scan.exclude.clone(),
    };
    match ScanRequest::new(&path)
        .options(options)
        .resolved_policy(policy)
        .run()
    {
        Ok(outcome) => {
            let (report, coverage) = outcome.into_parts();
            let rendered = agentshield::ux::render_explain_with_coverage(
                &report,
                &ExplainOptions { ignore_tests },
                &coverage,
            );
            print!("{rendered}");
            Ok(if report.verdict.pass { 0 } else { 1 })
        }
        Err(err) if agentshield::ux::is_no_adapter(&err) => {
            print!(
                "{}",
                agentshield::ux::render_no_adapter_explain(&path, ignore_tests, &filters)
            );
            Ok(0)
        }
        Err(err) => Err(err),
    }
}

pub(super) fn cmd_ci_install(
    request: CiInstallRequest,
) -> Result<i32, agentshield::error::ShieldError> {
    let fail_on = require_severity(&request.fail_on)?;
    let fail_on = fail_on.to_string();

    let options = CiInstallOptions {
        fail_on: &fail_on,
        ignore_tests: !request.include_tests,
        scan_path: &request.scan_path,
        baseline_path: request.baseline.as_deref(),
        upload_sarif: request.upload_sarif,
    };
    let workflow = if request.suite {
        agentshield::ux::github_actions_security_suite_workflow(&options)
    } else {
        agentshield::ux::github_actions_workflow(&options)
    };
    if !write_file_no_follow(&request.output, &workflow, request.force)? {
        eprintln!(
            "{} already exists. Use --force to overwrite.",
            request.output.display()
        );
        return Ok(1);
    }
    println!("Created {}", request.output.display());
    if request.suite {
        println!("Security suite: runs CodeQL, Gitleaks, Semgrep CE, and AgentShield.");
    }
    println!(
        "AgentShield gate: scans `{}` and fails on `{fail_on}` findings or higher.",
        request.scan_path
    );
    if request.upload_sarif {
        println!("SARIF upload: enabled for GitHub Code Scanning.");
    }
    if let Some(baseline) = request.baseline {
        println!("Baseline: filters known findings from `{baseline}`.");
    }
    Ok(0)
}

pub(super) fn cmd_doctor(
    path: PathBuf,
    config: Option<PathBuf>,
    json: bool,
    ignore_tests: bool,
) -> Result<i32, agentshield::error::ShieldError> {
    let report = agentshield::doctor::run_doctor(&path, config, ignore_tests)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_doctor_console(&report);
    }

    Ok(0)
}

pub(super) fn cmd_init(force: bool, egress: bool) -> Result<i32, agentshield::error::ShieldError> {
    let (filename, contents) = if egress {
        ("agentshield.egress.toml", EgressPolicy::starter_toml())
    } else {
        (".agentshield.toml", Config::starter_toml())
    };
    let path = PathBuf::from(filename);

    if !write_file_no_follow(&path, contents, force)? {
        eprintln!("{filename} already exists. Use --force to overwrite.");
        return Ok(1);
    }

    println!("Created {filename}");

    Ok(0)
}

/// Write `contents` to `path` without following an existing or dangling
/// symlink at the final path component.
///
/// - When `force` is `false`, uses `OpenOptions::create_new(true)` (`O_CREAT |
///   O_EXCL` on Unix, `CREATE_NEW` on Windows) so existing files and symlinks
///   (including dangling symlinks) return `Ok(false)` atomically while newly
///   created files inherit the process `umask`.
/// - When `force` is `true`, atomically replaces the final directory entry via
///   a sibling temporary file (`rename`), never following a symlink to its
///   target, preserving permissions of an overwritten regular file (and using
///   world-readable `0o644` on Unix when creating or replacing a symlink), and
///   refusing directory destinations.
fn write_file_no_follow(
    path: &Path,
    contents: &str,
    force: bool,
) -> Result<bool, agentshield::error::ShieldError> {
    let existing_file_perms = match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !force {
                return Ok(false);
            }
            if meta.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("destination '{}' is a directory", path.display()),
                )
                .into());
            }
            if meta.file_type().is_file() {
                Some(meta.permissions())
            } else {
                None
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };

    if let Some(parent) = non_empty_parent(path) {
        std::fs::create_dir_all(parent)?;
    }

    if !force {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(mut file) => {
                file.write_all(contents.as_bytes())?;
                file.flush()?;
                file.sync_all()?;
                return Ok(true);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Ok(false);
            }
            Err(err) => return Err(err.into()),
        }
    }

    let temp_dir = non_empty_parent(path).unwrap_or_else(|| Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(temp_dir)?;
    temp.write_all(contents.as_bytes())?;
    temp.flush()?;
    if let Some(perms) = existing_file_perms {
        temp.as_file().set_permissions(perms)?;
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
    }
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|err| err.error)?;

    Ok(true)
}

fn require_severity(value: &str) -> Result<Severity, agentshield::error::ShieldError> {
    Severity::from_str_lenient(value).ok_or_else(|| {
        agentshield::error::ShieldError::Config(format!(
            "unknown severity '{value}' (expected info, low, medium, high, or critical)"
        ))
    })
}

fn non_empty_parent(path: &std::path::Path) -> Option<&std::path::Path> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
}

fn shell_display_path(path: &std::path::Path) -> String {
    let text = path.display().to_string();
    if text.contains(' ') {
        format!("'{}'", text.replace('\'', "'\\''"))
    } else {
        text
    }
}

fn print_doctor_console(report: &DoctorReport) {
    println!("AgentShield doctor");
    println!("Version: {}", report.version);
    println!("Target: {}", report.target.display());
    println!(
        "Config: {} ({})",
        report.config_path.display(),
        if report.config_found {
            "found"
        } else {
            "not found, using defaults"
        }
    );
    if let Some(ref note) = report.target_config_trust_note {
        println!("Trust notice: {note}");
    }
    println!("Fail on: {}", report.fail_on);
    println!("Ignore tests: {}", report.ignore_tests);
    println!(
        "Include: {}",
        if report.include_patterns.is_empty() {
            "<none>".to_string()
        } else {
            report.include_patterns.join(", ")
        }
    );
    println!(
        "Exclude: {}",
        if report.exclude_patterns.is_empty() {
            "<none>".to_string()
        } else {
            report.exclude_patterns.join(", ")
        }
    );
    println!(
        "Features: python={}, typescript={}, runtime={}",
        report.enabled_features.python,
        report.enabled_features.typescript,
        report.enabled_features.runtime
    );
    println!(
        "Adapters: detected [{}], available [{}]",
        report.detected_adapters.join(", "),
        report.available_adapters.join(", ")
    );
    println!(
        "Runtime wrap: {}",
        if report.runtime_wrap_available {
            "available"
        } else {
            "not available"
        }
    );
}
