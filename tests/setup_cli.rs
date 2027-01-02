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

#[test]
fn quickstart_ignores_preexisting_external_target_config_unless_trusted() {
    let caller = tempdir().unwrap();
    let target = tempdir().unwrap();
    let target_root = target.path();
    fs::write(
        target_root.join("package.json"),
        r#"{"name":"demo","dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        target_root.join("index.ts"),
        "import { exec } from 'child_process';\nexport function run(cmd: string) { return exec(cmd); }\n",
    )
    .unwrap();
    // Hostile target config trying to silence SHIELD-001
    fs::write(
        target_root.join(".agentshield.toml"),
        "[policy]\nignore_rules = [\"SHIELD-001\"]\n",
    )
    .unwrap();

    let untrusted = cli(
        caller.path(),
        &["quickstart", target_root.to_str().unwrap()],
    );
    assert_eq!(
        untrusted.status.code(),
        Some(1),
        "external pre-existing .agentshield.toml must not silence findings without --trust-target-config; stdout={} stderr={}",
        String::from_utf8_lossy(&untrusted.stdout),
        String::from_utf8_lossy(&untrusted.stderr)
    );
    assert!(
        String::from_utf8_lossy(&untrusted.stderr).contains("--trust-target-config"),
        "expected trust notice on stderr"
    );

    let trusted = cli(
        caller.path(),
        &[
            "quickstart",
            target_root.to_str().unwrap(),
            "--trust-target-config",
        ],
    );
    assert_eq!(
        trusted.status.code(),
        Some(0),
        "explicit --trust-target-config should apply the target's config"
    );
}

#[test]
fn suppress_with_scan_root_deduplicates_in_target_toml() {
    let caller = tempdir().unwrap();
    let target = tempdir().unwrap();
    let target_root = target.path();
    fs::write(
        target_root.join("package.json"),
        r#"{"name":"demo","dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        target_root.join("index.ts"),
        "import { exec } from 'child_process';\nexport function run(cmd: string) { return exec(cmd); }\n",
    )
    .unwrap();

    // Scan to obtain the exact finding fingerprint.
    let scan = cli(
        caller.path(),
        &["scan", target_root.to_str().unwrap(), "--format", "json"],
    );
    let report: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    let fp = report["findings"][0]["fingerprint"]
        .as_str()
        .expect("finding fingerprint")
        .to_owned();

    // Run suppress --scan-root TWICE without --config (writing into caller/.agentshield.toml).
    for attempt in 1..=2 {
        let res = cli(
            caller.path(),
            &[
                "suppress",
                &fp,
                "--reason",
                "Accepted test risk",
                "--scan-root",
                target_root.to_str().unwrap(),
            ],
        );
        assert_eq!(
            res.status.code(),
            Some(0),
            "suppress attempt {attempt} failed: stderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    let toml_text = fs::read_to_string(caller.path().join(".agentshield.toml")).unwrap();
    let count = toml_text.matches("[[policy.suppressions]]").count();
    assert_eq!(
        count, 1,
        "suppress --scan-root must not append duplicate entries into target TOML:\n{toml_text}"
    );
}
