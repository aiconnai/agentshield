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
