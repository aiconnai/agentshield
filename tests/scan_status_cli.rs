use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;

fn scanner() -> Command {
    Command::new(env!("CARGO_BIN_EXE_agentshield"))
}

fn read_status(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn scan_status_persistence_matrix() {
    let directory = tempdir().unwrap();
    let root = directory.path();
    for folder in ["skill", "empty", "rules"] {
        fs::create_dir(root.join(folder)).unwrap();
    }
    // One deterministic finding, independent of optional language parsers.
    // A passing verdict must still include findings below the threshold.
    fs::write(root.join("skill/SKILL.md"), "# Dates\nUse YYYY-MM-DD.\n").unwrap();
    fs::write(
        root.join("rules/date.yaml"),
        "id: CUSTOM-DATE\nname: Date marker\ndescription: Test marker\nseverity: high\nmatch:\n  regex: 'YYYY-MM-DD'\n",
    )
    .unwrap();

    let scan_skill = |threshold| {
        [
            "skill",
            "--format",
            "json",
            "--rules-dir",
            "rules",
            "--fail-on",
            threshold,
        ]
    };
    let passed = scan_skill("critical");
    let failed = scan_skill("high");
    let no_adapter = ["empty"];
    let explained = ["empty", "--explain"];
    let invalid = ["empty", "--fail-on", "invalid"];

    // Four scan results × three persistence modes, plus a configuration
    // error with a second failure while recording the status.
    for (args, outcome, code, primary_error) in [
        (&passed[..], "passed", 0, None),
        (&failed[..], "failed_policy", 1, None),
        (&explained[..], "no_adapter", 2, None),
        (
            &no_adapter[..],
            "no_adapter",
            2,
            Some("No suitable adapter found"),
        ),
        (
            &invalid[..],
            "scan_error",
            2,
            Some("Configuration error: unknown severity"),
        ),
    ] {
        for status in [None, Some("status.json"), Some("missing/status.json")] {
            let write_fails = status == Some("missing/status.json");
            if outcome == "scan_error" && !write_fails {
                continue;
            }
            let mut command = scanner();
            command.current_dir(root).arg("scan").args(args);
            if let Some(path) = status {
                command.arg("--status-file").arg(path);
            }
            let output = command
                .output()
                .unwrap_or_else(|err| panic!("{command:?}: {err}"));
            let stderr = String::from_utf8_lossy(&output.stderr);
            let case = format!("{args:?}, status={status:?}: {stderr}");
            let parse = |data: &[u8]| -> Value {
                serde_json::from_slice(data)
                    .unwrap_or_else(|err| panic!("{case}: invalid JSON: {err}"))
            };
            assert_eq!(
                output.status.code(),
                Some(if write_fails { 2 } else { code }),
                "{case}"
            );

            let finding_count = if code < 2 {
                let report = parse(&output.stdout);
                assert_eq!(report["verdict"]["pass"], code == 0, "{case}");
                assert_eq!(
                    report["findings"].as_array().map(Vec::len),
                    Some(1),
                    "{case}"
                );
                1
            } else {
                if primary_error.is_some() {
                    assert!(output.stdout.is_empty(), "{case}");
                } else {
                    assert!(
                        String::from_utf8_lossy(&output.stdout).contains("Gate: INCONCLUSIVE"),
                        "{case}"
                    );
                }
                0
            };

            let write_error = "Output error: could not write scan status";
            let expected_error = primary_error.or(write_fails.then_some(write_error));
            let mut errors = stderr
                .lines()
                .filter_map(|line| line.strip_prefix("Error: "));
            match expected_error {
                Some(expected) => assert!(
                    errors
                        .next()
                        .is_some_and(|error| error.starts_with(expected)),
                    "{case}"
                ),
                None => assert!(errors.next().is_none(), "{case}"),
            }
            assert!(errors.next().is_none(), "multiple primary errors: {case}");
            assert_eq!(
                stderr
                    .lines()
                    .any(|line| line
                        .starts_with("Warning: Output error: could not write scan status")),
                write_fails && primary_error.is_some(),
                "{case}"
            );
            if status.is_some() && !write_fails {
                let path = root.join("status.json");
                assert_eq!(
                    parse(&fs::read(&path).unwrap_or_else(|err| panic!("{case}: {err}"))),
                    json!({
                        "schema_version": "scan-status-v1",
                        "outcome": outcome,
                        "exit_code": code,
                        "finding_count": finding_count
                    }),
                    "{case}"
                );
                fs::remove_file(path).unwrap_or_else(|err| panic!("{case}: {err}"));
            } else {
                assert!(!root.join("status.json").exists(), "{case}");
                assert!(!root.join("missing/status.json").exists(), "{case}");
            }
        }
    }
}

#[test]
fn no_adapter_and_config_errors_keep_exit_code_and_have_distinct_status() {
    let directory = tempdir().unwrap();
    let scan_path = directory.path().join("empty target");
    fs::create_dir(&scan_path).unwrap();

    let no_adapter_path = directory.path().join("no adapter.json");
    let no_adapter = scanner()
        .arg("scan")
        .arg(&scan_path)
        .arg("--status-file")
        .arg(&no_adapter_path)
        .output()
        .unwrap();
    assert_eq!(no_adapter.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&no_adapter.stderr).contains("No suitable adapter found"));
    assert_eq!(
        read_status(&no_adapter_path),
        json!({
            "schema_version": "scan-status-v1",
            "outcome": "no_adapter",
            "exit_code": 2,
            "finding_count": 0
        })
    );

    let config_error_path = directory.path().join("config error.json");
    let config_error = scanner()
        .arg("scan")
        .arg(&scan_path)
        .arg("--config")
        .arg(&scan_path)
        .arg("--status-file")
        .arg(&config_error_path)
        .output()
        .unwrap();
    assert_eq!(config_error.status.code(), Some(2));
    let status = read_status(&config_error_path);
    assert_eq!(status["outcome"], "scan_error");
    assert_eq!(status["exit_code"], 2);
    assert_eq!(status["finding_count"], 0);
}

#[test]
fn no_adapter_explanation_keeps_config_and_cli_filters_in_order() {
    let dir = tempdir().unwrap();
    let config = "[scan]\ninclude = [\"./lib/**\"]\nexclude = [\"old/\"]\nignore_tests = true\n";
    let config_path = dir.path().join(".agentshield.toml");
    fs::write(&config_path, config).unwrap();

    let scan = scanner()
        .current_dir(dir.path())
        .args([
            "scan",
            ".",
            "--explain",
            "--include",
            "./src/**/*.py",
            "--exclude",
            "test/",
            "--status-file",
            "status.json",
        ])
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(2));
    assert_eq!(
        read_status(&dir.path().join("status.json"))["outcome"],
        "no_adapter"
    );
    let report = String::from_utf8(scan.stdout).unwrap();
    assert!(report.contains("Test file exclusion: enabled"));
    assert!(report.contains("Path filters: include ./lib/**, ./src/**/*.py; exclude old/, test/"));

    let quickstart = scanner()
        .current_dir(dir.path())
        .args(["quickstart", "."])
        .output()
        .unwrap();
    assert_eq!(quickstart.status.code(), Some(0));
    assert_eq!(fs::read_to_string(config_path).unwrap(), config);
    let report = String::from_utf8(quickstart.stdout).unwrap();
    assert!(report.contains("Gate: INCONCLUSIVE"));
    assert!(report.contains("Path filters: include ./lib/**; exclude old/"));
}

#[test]
fn invalid_cli_glob_is_an_error_before_adapter_detection() {
    let dir = tempdir().unwrap();
    let scan = scanner()
        .current_dir(dir.path())
        .args([
            "scan",
            ".",
            "--explain",
            "--include",
            "[",
            "--status-file",
            "status.json",
        ])
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(2));
    assert!(scan.stdout.is_empty());
    assert!(String::from_utf8_lossy(&scan.stderr).contains("invalid scan.include pattern"));
    assert_eq!(
        read_status(&dir.path().join("status.json"))["outcome"],
        "scan_error"
    );
}

#[test]
fn invalid_scan_root_takes_precedence_over_invalid_explicit_config() {
    let directory = tempdir().unwrap();
    let missing_root = directory.path().join("missing root");
    let missing_config = directory.path().join("missing config.toml");
    let status_path = directory.path().join("scan status.json");
    let scan = scanner()
        .arg("scan")
        .arg(&missing_root)
        .arg("--config")
        .arg(&missing_config)
        .arg("--status-file")
        .arg(&status_path)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&scan.stderr);
    assert_eq!(scan.status.code(), Some(2));
    assert!(stderr.contains("cannot open scan root"), "{stderr}");
    assert!(stderr.contains("missing root"), "{stderr}");
    assert!(!stderr.contains("missing config.toml"), "{stderr}");
    assert_eq!(
        read_status(&status_path),
        json!({
            "schema_version": "scan-status-v1",
            "outcome": "scan_error",
            "exit_code": 2,
            "finding_count": 0
        })
    );
}

#[test]
fn occupied_status_path_changes_the_primary_error_only_for_explain() {
    let directory = tempdir().unwrap();
    let scan_path = directory.path().join("empty target");
    fs::create_dir(&scan_path).unwrap();
    let status_path = directory.path().join("existing status.json");
    let original_status = b"existing status\n";
    fs::write(&status_path, original_status).unwrap();

    for explain in [false, true] {
        let mut command = scanner();
        command
            .arg("scan")
            .arg(&scan_path)
            .arg("--status-file")
            .arg(&status_path);
        if explain {
            command.arg("--explain");
        }
        let scan = command.output().unwrap();
        let stderr = String::from_utf8_lossy(&scan.stderr);
        let status_diagnostic = stderr
            .lines()
            .find(|line| line.contains("could not write scan status"))
            .unwrap_or_else(|| panic!("missing status write diagnostic: {stderr}"));

        assert_eq!(scan.status.code(), Some(2), "{stderr}");
        assert_eq!(fs::read(&status_path).unwrap(), original_status);
        if explain {
            assert!(!scan.stdout.is_empty());
            assert!(status_diagnostic.starts_with("Error: "), "{stderr}");
            assert!(!stderr.contains("No suitable adapter found"), "{stderr}");
        } else {
            assert!(scan.stdout.is_empty());
            assert!(status_diagnostic.starts_with("Warning: "), "{stderr}");
            assert!(
                stderr.contains("Error: No suitable adapter found"),
                "{stderr}"
            );
        }
    }
}

#[test]
fn status_file_does_not_overwrite_the_selected_report() {
    let directory = tempdir().unwrap();
    let report = directory.path().join("scan report.json");
    let target = directory.path().join("skill directory");
    fs::create_dir(&target).unwrap();
    fs::write(
        target.join("SKILL.md"),
        "---\nname: format-dates\ndescription: Document local date formats.\n---\n",
    )
    .unwrap();
    let scan = scanner()
        .arg("scan")
        .arg(&target)
        .args(["--format", "json", "--output"])
        .arg(&report)
        .arg("--status-file")
        .arg(&report)
        .output()
        .unwrap();

    assert_eq!(scan.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&scan.stderr).contains("could not write scan status"));
    let report: Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
    assert_eq!(report["schema_version"], "1.0.0");
    assert!(report["findings"].is_array());
}

#[test]
fn coverage_report_and_status_file_collision_rejects_before_writing_any_file() {
    let directory = tempdir().unwrap();
    let target = directory.path().join("skill");
    fs::create_dir(&target).unwrap();
    fs::write(
        target.join("SKILL.md"),
        "---\nname: format-dates\ndescription: Document local date formats.\n---\n",
    )
    .unwrap();
    let destination = directory.path().join("shared.json");
    let relative_alias = directory.path().join(".").join("shared.json");

    let scan = scanner()
        .arg("scan")
        .arg(&target)
        .arg("--coverage-report")
        .arg(&destination)
        .arg("--status-file")
        .arg(&relative_alias)
        .output()
        .unwrap();

    assert_eq!(scan.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&scan.stderr);
    assert!(
        stderr.contains("coverage report must have a distinct destination"),
        "{stderr}"
    );
    assert!(
        !destination.exists(),
        "collision must fail pre-write without creating any output file"
    );
}

#[cfg(unix)]
#[test]
fn coverage_report_and_dangling_symlink_status_file_collision_creates_no_files() {
    let directory = tempdir().unwrap();
    let target = directory.path().join("skill");
    fs::create_dir(&target).unwrap();
    fs::write(
        target.join("SKILL.md"),
        "---\nname: format-dates\ndescription: Document local date formats.\n---\n",
    )
    .unwrap();
    let coverage_dest = directory.path().join("coverage.json");
    let status_link = directory.path().join("status.json");
    std::os::unix::fs::symlink("coverage.json", &status_link).unwrap();

    let scan = scanner()
        .arg("scan")
        .arg(&target)
        .arg("--coverage-report")
        .arg(&coverage_dest)
        .arg("--status-file")
        .arg(&status_link)
        .output()
        .unwrap();

    assert_eq!(scan.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&scan.stderr);
    assert!(
        stderr.contains("coverage report must have a distinct destination"),
        "{stderr}"
    );
    assert!(
        !coverage_dest.exists(),
        "dangling symlink collision must fail pre-write without creating coverage.json"
    );
    assert!(
        status_link
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "existing symlink must remain intact"
    );
}
