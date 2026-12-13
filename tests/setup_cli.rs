use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::tempdir;

fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn ci_install_validates_severity_before_writing_the_workflow() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let workflow = root.join(".github/workflows/agentshield.yml");

    let invalid = cli(root, &["ci", "install", "--fail-on", "invalid"]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("unknown severity"));
    assert!(!workflow.exists());

    let installed = cli(
        root,
        &["ci", "install", "--fail-on", "critical", "--include-tests"],
    );
    assert_eq!(installed.status.code(), Some(0));
    let contents = fs::read_to_string(&workflow).unwrap();
    assert!(contents.contains("fail-on: \"critical\""));
    assert!(contents.contains("ignore-tests: false"));

    let retry = cli(root, &["ci", "install"]);
    assert_eq!(retry.status.code(), Some(1));
    assert_eq!(fs::read_to_string(workflow).unwrap(), contents);
}

#[test]
fn quickstart_writes_config_before_an_inconclusive_first_scan() {
    let dir = tempdir().unwrap();
    let result = cli(
        dir.path(),
        &["quickstart", ".", "--fail-on", "medium", "--include-tests"],
    );
    assert_eq!(result.status.code(), Some(0));
    let config = fs::read_to_string(dir.path().join(".agentshield.toml")).unwrap();
    assert!(config.contains("fail_on = \"medium\""));
    assert!(config.contains("ignore_tests = false"));
    let report = String::from_utf8(result.stdout).unwrap();
    assert!(report.contains("Gate: INCONCLUSIVE"));
    assert!(report.contains("Test file exclusion: disabled"));
}
