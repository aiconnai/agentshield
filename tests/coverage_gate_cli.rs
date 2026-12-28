use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::tempdir;

const SKILL_HEADER: &str =
    "---\nname: format-dates\ndescription: Document local date formats.\n---\n";

#[cfg(unix)]
fn write_deep_test_source(test_dir: &Path) {
    use std::io::Write;

    use rustix::fs::{Mode, OFlags, mkdirat, open, openat};

    // Use one component at a time so macOS PATH_MAX does not limit the fixture.
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut directory = open(test_dir, dir_flags, Mode::empty()).unwrap();
    for _ in 0..512 {
        mkdirat(&directory, "x", Mode::RWXU).unwrap();
        directory = openat(&directory, "x", dir_flags, Mode::empty()).unwrap();
    }
    let source = openat(
        &directory,
        "catalog.py",
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .unwrap();
    writeln!(fs::File::from(source), "LABEL = 'Example'").unwrap();
}

#[cfg(not(unix))]
fn write_deep_test_source(test_dir: &Path) {
    let mut directory = test_dir.to_path_buf();
    for _ in 0..512 {
        directory.push("x");
        fs::create_dir(&directory).unwrap();
    }
    fs::write(directory.join("catalog.py"), "LABEL = 'Example'\n").unwrap();
}

#[test]
fn complete_coverage_gate_rejects_truncated_input() {
    let target = tempdir().unwrap();
    let skill = target.path().join("SKILL.md");
    let mut contents = String::from(SKILL_HEADER);
    contents.push_str(&"This guide documents local dates.\n".repeat(260_000));
    fs::write(skill, contents).unwrap();

    let scan = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .arg("scan")
        .arg(target.path())
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0), "{scan:?}");
    let report: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert_eq!(report["coverage"]["skipped"][0]["reason"], "truncated");

    let report_path = target.path().join("coverage-report.json");
    let status_path = target.path().join("coverage-status.json");
    let strict_scan = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .arg("scan")
        .arg(target.path())
        .args(["--require-complete-coverage", "--output"])
        .arg(&report_path)
        .arg("--status-file")
        .arg(&status_path)
        .output()
        .unwrap();
    assert_eq!(strict_scan.status.code(), Some(2), "{strict_scan:?}");
    let diagnostic = String::from_utf8_lossy(&strict_scan.stderr);
    assert!(diagnostic.contains("coverage incomplete"), "{diagnostic}");
    assert!(diagnostic.contains("SKILL.md"), "{diagnostic}");
    assert!(!report_path.exists());
    let status: serde_json::Value =
        serde_json::from_slice(&fs::read(status_path).unwrap()).unwrap();
    assert_eq!(status["outcome"], "scan_error");
    assert_eq!(status["exit_code"], 2);
}

#[test]
fn complete_coverage_gate_accepts_deliberate_pruning() {
    let target = tempdir().unwrap();
    fs::write(target.path().join("SKILL.md"), SKILL_HEADER).unwrap();
    let dependencies = target.path().join("node_modules");
    fs::create_dir(&dependencies).unwrap();
    fs::write(dependencies.join("README.md"), "Dependency documentation.").unwrap();

    let scan = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .arg("scan")
        .arg(target.path())
        .args(["--require-complete-coverage", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0), "{scan:?}");
    let report: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert_eq!(report["coverage"]["skipped"][0]["reason"], "pruned");
}

#[test]
fn ignored_test_subtrees_do_not_block_complete_coverage_or_certification() {
    let target = tempdir().unwrap();
    fs::write(target.path().join("SKILL.md"), SKILL_HEADER).unwrap();
    let test_dir = target.path().join("tests");
    fs::create_dir(&test_dir).unwrap();
    write_deep_test_source(&test_dir);

    let executable = env!("CARGO_BIN_EXE_agentshield");
    let scan = Command::new(executable)
        .arg("scan")
        .arg(target.path())
        .args([
            "--ignore-tests",
            "--require-complete-coverage",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0), "{scan:?}");
    let report: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert_eq!(report["coverage"]["skipped_total"], 0);

    let output = tempdir().unwrap();
    let attestation = output.path().join("attestation.json");
    let certify = Command::new(executable)
        .arg("certify")
        .arg(target.path())
        .args(["--ignore-tests", "--output"])
        .arg(&attestation)
        .output()
        .unwrap();
    assert_eq!(certify.status.code(), Some(0), "{certify:?}");
    let envelope: serde_json::Value =
        serde_json::from_slice(&fs::read(attestation).unwrap()).unwrap();
    assert!(envelope["payload"].is_string());
}

#[test]
fn full_coverage_report_preserves_every_gap_and_strict_failure() {
    let target = tempdir().unwrap();
    let output = tempdir().unwrap();
    fs::write(target.path().join("SKILL.md"), SKILL_HEADER).unwrap();
    for i in 0..101 {
        fs::write(target.path().join(format!("module{i}.rs")), "").unwrap();
    }
    fs::write(target.path().join("formula.RB"), "").unwrap();
    let path = output.path().join("coverage.json");
    let scan = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agentshield"));
        command
            .arg("scan")
            .arg(target.path())
            .args(["--format", "json", "--coverage-report"])
            .arg(&path);
        command
    };
    let normal = scan().output().unwrap();
    assert!(normal.status.success(), "{normal:?}");
    let json: serde_json::Value = serde_json::from_slice(&normal.stdout).unwrap();
    assert_eq!(json["coverage"]["skipped_truncated"], true);
    assert_eq!(json["coverage"]["skipped"].as_array().unwrap().len(), 100);
    let original = fs::read(&path).unwrap();
    let full: serde_json::Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(full["coverage"]["skipped"].as_array().unwrap().len(), 102);
    assert_eq!(full["inventory"].as_array().unwrap().len(), 102);
    assert_eq!(full["by_language"]["Rust"], 101);
    assert_eq!(full["by_language"]["Ruby"], 1);
    assert_eq!(full["gaps_by_reason"]["parser_unsupported"], 102);
    assert_eq!(full["gaps_by_directory"]["."], 102);
    assert_eq!(scan().output().unwrap().status.code(), Some(2));
    assert_eq!(fs::read(&path).unwrap(), original);
    fs::remove_file(&path).unwrap();
    let strict = scan().arg("--require-complete-coverage").output().unwrap();
    assert_eq!(strict.status.code(), Some(2));
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn coverage_report_rejects_output_alias_without_leaving_orphan_file() {
    let target = tempdir().unwrap();
    let output = tempdir().unwrap();
    fs::write(target.path().join("SKILL.md"), SKILL_HEADER).unwrap();

    let out_path = output.path().join("report.json");
    let alias_path = output.path().join(".").join("report.json");

    let scan = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .arg("scan")
        .arg(target.path())
        .args(["--format", "json", "--output"])
        .arg(&out_path)
        .arg("--coverage-report")
        .arg(&alias_path)
        .output()
        .unwrap();

    assert_eq!(scan.status.code(), Some(2), "{scan:?}");
    let stderr = String::from_utf8_lossy(&scan.stderr);
    assert!(stderr.contains("distinct destination"), "{stderr}");
    assert!(
        !out_path.exists(),
        "colliding --coverage-report must not create an orphan file at {}",
        out_path.display()
    );
}

#[test]
fn sarif_output_includes_custom_rule_metadata_from_rules_dir() {
    let target = tempdir().unwrap();
    let rules_dir = tempdir().unwrap();
    fs::write(target.path().join("SKILL.md"), SKILL_HEADER).unwrap();
    fs::write(
        target.path().join("tool.py"),
        "def run():\n    return 'FORBIDDEN_CUSTOM_TOKEN'\n",
    )
    .unwrap();
    fs::write(
        rules_dir.path().join("custom.yaml"),
        r#"id: CUSTOM-901
name: Forbidden Custom Token
description: Detects forbidden custom token literals in project sources.
severity: critical
attack_category: prompt_injection_surface
cwe_id: CWE-94
owasp_mcp: MCP03
match:
  regex: "FORBIDDEN_CUSTOM_TOKEN"
  file_glob: "*.py"
  message: "Forbidden custom token detected."
"#,
    )
    .unwrap();

    let scan = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .arg("scan")
        .arg(target.path())
        .args(["--format", "sarif", "--rules-dir"])
        .arg(rules_dir.path())
        .output()
        .unwrap();

    assert_eq!(scan.status.code(), Some(1), "{scan:?}");
    let sarif: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("sarif driver.rules array");
    let custom = rules
        .iter()
        .find(|rule| rule["id"] == "CUSTOM-901")
        .expect("custom rule descriptor should be present in SARIF");
    assert_eq!(custom["defaultConfiguration"]["level"], "error");
    assert_eq!(custom["properties"]["owasp_mcp"], "MCP03");
    assert_eq!(
        custom["relationships"][0]["target"]["id"], "MCP03",
        "custom rule OWASP MCP metadata must propagate into SARIF relationships"
    );
}
