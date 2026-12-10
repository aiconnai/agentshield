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
