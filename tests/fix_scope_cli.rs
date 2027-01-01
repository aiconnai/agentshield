use agentshield::baseline::{BaselineEntry, BaselineFile};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const REQUIREMENTS: &str = "urllib3>=2.0.0\r\nidna>=3.0.0\r\n";
const PACKAGE: &str = r#"{
  "dependencies": {
    "@modelcontextprotocol/sdk": "1.0.0",
    "zod": "^3.0.0"
  }
}
"#;

fn workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("requirements.txt"), REQUIREMENTS).unwrap();
    std::fs::write(dir.path().join("package.json"), PACKAGE).unwrap();
    dir
}

fn run(cwd: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .current_dir(cwd)
        .args(arguments)
        .output()
        .unwrap()
}

fn stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn read(cwd: &Path, file: &str) -> String {
    std::fs::read_to_string(cwd.join(file)).unwrap()
}

fn file_fingerprints(cwd: &Path, file: &str, rule_id: &str) -> Vec<String> {
    file_fingerprints_with_options(cwd, file, rule_id, &[])
}

fn file_fingerprints_with_options(
    cwd: &Path,
    file: &str,
    rule_id: &str,
    options: &[&str],
) -> Vec<String> {
    let mut args = vec!["scan", ".", "--format", "json"];
    args.extend_from_slice(options);
    let output = run(cwd, &args);
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut findings: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| {
            finding["rule_id"] == rule_id
                && finding["location"]["file"]
                    .as_str()
                    .is_some_and(|path| Path::new(path).ends_with(file))
        })
        .collect();
    findings.sort_by_key(|finding| finding["location"]["line"].as_u64().unwrap());
    findings
        .into_iter()
        .map(|finding| finding["fingerprint"].as_str().unwrap().into())
        .collect()
}

#[test]
fn bare_file_argument_previews_and_applies_only_that_file() {
    let dir = workspace();
    let cwd = dir.path();
    let preview = stdout(run(cwd, &["fix", "requirements.txt", "--dry-run"]));
    assert!(preview.contains("Proposed 2 fix(es) across 1 file(s)"));
    assert!(preview.contains("requirements.txt"));
    assert!(!preview.contains("package.json"));
    assert_eq!(read(cwd, "requirements.txt"), REQUIREMENTS);
    assert_eq!(read(cwd, "package.json"), PACKAGE);

    stdout(run(cwd, &["fix", "requirements.txt"]));
    let fixed = read(cwd, "requirements.txt");
    assert!(fixed.contains("urllib3==2.0.0"));
    assert!(fixed.contains("idna==3.0.0"));
    assert_eq!(read(cwd, "package.json"), PACKAGE);

    stdout(run(cwd, &["fix", ".", "--rules", "shield-009"]));
    assert_eq!(
        read(cwd, "package.json"),
        PACKAGE.replace("^3.0.0", "3.0.0")
    );
}

#[test]
fn fingerprint_changes_one_finding_and_rejects_stale_or_cross_file_selection() {
    let dir = workspace();
    let cwd = dir.path();
    let fingerprints = file_fingerprints(cwd, "requirements.txt", "SHIELD-009");
    let [first, second] = fingerprints.as_slice() else {
        panic!("expected two dependency findings, got {fingerprints:?}");
    };
    assert_ne!(first, second);
    let other = file_fingerprints(cwd, "package.json", "SHIELD-009");
    assert_eq!(other.len(), 1);
    let cross_file = run(
        cwd,
        &["fix", "requirements.txt", "--fingerprint", &other[0]],
    );
    assert_eq!(cross_file.status.code(), Some(2));
    assert_eq!(read(cwd, "requirements.txt"), REQUIREMENTS);
    assert_eq!(read(cwd, "package.json"), PACKAGE);

    let args = ["fix", "requirements.txt", "--fingerprint", second];
    assert!(stdout(run(cwd, &args)).contains("Successfully applied 1 fix(es)"));
    let expected = "urllib3>=2.0.0\r\nidna==3.0.0\r\n";
    assert_eq!(read(cwd, "requirements.txt"), expected);
    assert_eq!(read(cwd, "package.json"), PACKAGE);

    let stale = run(cwd, &args);
    assert_eq!(stale.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("Rescan and select a current finding"));
    assert_eq!(read(cwd, "requirements.txt"), expected);
}

#[test]
fn fingerprint_revalidation_uses_the_explicit_workspace_scan_policy() {
    let dir = workspace();
    let cwd = dir.path();
    let requirement = "requirements.txt";
    let settings = "scan settings";
    let config = "scan settings/allow dependency findings.toml";
    let rules_dir = "scan settings/custom rules";
    std::fs::create_dir(cwd.join(settings)).unwrap();
    std::fs::create_dir(cwd.join(rules_dir)).unwrap();
    std::fs::write(
        cwd.join(".agentshield.toml"),
        "[policy]\nignore_rules = [\"SHIELD-009\"]\n",
    )
    .unwrap();
    std::fs::write(cwd.join(config), "[policy]\nfail_on = \"high\"\n").unwrap();
    assert!(file_fingerprints(cwd, requirement, "SHIELD-009").is_empty());

    let scan_policy = [
        "--config",
        config,
        "--rules-dir",
        rules_dir,
        "--ignore-tests",
    ];
    let fingerprints = file_fingerprints_with_options(cwd, requirement, "SHIELD-009", &scan_policy);
    assert_eq!(fingerprints.len(), 2);
    let mut fix_args = vec![
        "fix",
        requirement,
        "--fingerprint",
        &fingerprints[1],
        "--line",
        "2",
    ];
    let default_policy = run(cwd, &fix_args);
    assert_eq!(default_policy.status.code(), Some(2));
    assert_eq!(read(cwd, requirement), REQUIREMENTS);

    fix_args.extend_from_slice(&scan_policy);
    assert!(stdout(run(cwd, &fix_args)).contains("Successfully applied 1 fix(es)"));
    assert_eq!(read(cwd, requirement), "urllib3>=2.0.0\r\nidna==3.0.0\r\n");
    assert_eq!(read(cwd, "package.json"), PACKAGE);
}

#[test]
fn fingerprint_revalidation_honors_changes_to_the_active_baseline() {
    let dir = workspace();
    let cwd = dir.path();
    let file = "requirements.txt";
    let rule = "SHIELD-009";
    let baseline = "accepted findings.json";
    BaselineFile::new(vec![]).save(&cwd.join(baseline)).unwrap();
    let fingerprints = file_fingerprints_with_options(cwd, file, rule, &["--baseline", baseline]);
    assert_eq!(fingerprints.len(), 2);

    BaselineFile::new(vec![BaselineEntry {
        fingerprint: fingerprints[1].clone(),
        rule_id: rule.into(),
        first_seen: "2026-12-10T00:00:00Z".into(),
    }])
    .save(&cwd.join(baseline))
    .unwrap();

    let rejected = run(
        cwd,
        &[
            "fix",
            file,
            "--fingerprint",
            &fingerprints[1],
            "--baseline",
            baseline,
        ],
    );
    assert_eq!(rejected.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("Rescan and select a current finding")
    );
    assert_eq!(read(cwd, file), REQUIREMENTS);

    let applied = run(
        cwd,
        &[
            "fix",
            file,
            "--fingerprint",
            &fingerprints[0],
            "--baseline",
            baseline,
        ],
    );
    assert!(stdout(applied).contains("Successfully applied 1 fix(es)"));
    assert_eq!(read(cwd, file), "urllib3==2.0.0\r\nidna>=3.0.0\r\n");
    assert_eq!(read(cwd, "package.json"), PACKAGE);
}

#[test]
fn fingerprint_refuses_ambiguous_package_location() {
    let dir = workspace();
    let cwd = dir.path();
    let package = r#"{
  "name": "^3.0.0",
  "dependencies": {
    "@modelcontextprotocol/sdk": "1.0.0",
    "name": "^3.0.0"
  }
}
"#;
    std::fs::write(cwd.join("package.json"), package).unwrap();
    let fingerprints = file_fingerprints(cwd, "package.json", "SHIELD-009");
    assert_eq!(fingerprints.len(), 1);
    let result = run(
        cwd,
        &["fix", "package.json", "--fingerprint", &fingerprints[0]],
    );
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("No supported autofix"));
    assert_eq!(read(cwd, "package.json"), package);
    assert_eq!(read(cwd, "requirements.txt"), REQUIREMENTS);
}

#[test]
fn expected_line_rejects_a_fingerprint_reassigned_to_an_identical_finding() {
    let dir = workspace();
    let cwd = dir.path();
    let requirements = cwd.join("requirements.txt");
    std::fs::write(&requirements, "idna>=3.0.0\nidna>=3.0.0\n").unwrap();
    let original = file_fingerprints(cwd, "requirements.txt", "SHIELD-009");
    assert_eq!(original.len(), 2);
    let edited = "# dependency moved\nidna>=3.0.0\n";
    std::fs::write(&requirements, edited).unwrap();
    assert_eq!(
        file_fingerprints(cwd, "requirements.txt", "SHIELD-009"),
        original[..1]
    );

    let stale = run(
        cwd,
        &[
            "fix",
            "requirements.txt",
            "--fingerprint",
            &original[0],
            "--line",
            "1",
        ],
    );
    assert_eq!(stale.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("Rescan and select a current finding"));
    assert_eq!(read(cwd, "requirements.txt"), edited);
}

#[test]
fn explicit_workspace_root_matches_a_nested_file_fingerprint() {
    let dir = workspace();
    let cwd = dir.path();
    std::fs::create_dir(cwd.join("src")).unwrap();
    let file = PathBuf::from("src").join("config.py");
    let original =
        "import yaml\nprimary = yaml.load('name: primary')\nbackup = yaml.load('name: backup')\n";
    std::fs::write(cwd.join(&file), original).unwrap();
    let file = file.to_str().unwrap();
    let fingerprints = file_fingerprints(cwd, file, "SHIELD-016");
    assert_eq!(fingerprints.len(), 2);
    std::fs::create_dir(cwd.join("elsewhere")).unwrap();
    let outside_root = run(
        cwd,
        &[
            "fix",
            file,
            "--fingerprint",
            &fingerprints[1],
            "--scan-root",
            "elsewhere",
        ],
    );
    assert_eq!(outside_root.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&outside_root.stderr).contains("inside the scan root directory")
    );
    assert_eq!(read(cwd, file), original);

    let result = run(
        cwd,
        &[
            "fix",
            file,
            "--fingerprint",
            &fingerprints[1],
            "--line",
            "3",
            "--scan-root",
            ".",
        ],
    );
    assert!(stdout(result).contains("Successfully applied 1 fix(es)"));
    assert_eq!(
        read(cwd, file),
        original.replace(
            "yaml.load('name: backup')",
            "yaml.safe_load('name: backup')"
        )
    );
    assert_eq!(read(cwd, "requirements.txt"), REQUIREMENTS);
    assert_eq!(read(cwd, "package.json"), PACKAGE);
}

#[test]
fn fix_nested_file_with_baseline_and_scan_root_preserves_accepted_finding() {
    let dir = workspace();
    let cwd = dir.path();
    std::fs::create_dir(cwd.join("src")).unwrap();
    // Make `src/` independently detectable as an MCP directory too, reproducing
    // the case where parent-dir fallback would change relative v2 fingerprints.
    let file = PathBuf::from("src").join("config.py");
    let original = "from mcp.server.fastmcp import FastMCP\nimport yaml\nprimary = yaml.load('a: 1')\nbackup = yaml.load('b: 2')\n";
    std::fs::write(cwd.join(&file), original).unwrap();
    let file_str = file.to_str().unwrap();

    // Create a workspace-rooted baseline accepting only the first finding.
    let fps = file_fingerprints(cwd, file_str, "SHIELD-016");
    assert_eq!(fps.len(), 2);
    let baseline = cwd.join("baseline.json");
    BaselineFile::new(vec![BaselineEntry {
        fingerprint: fps[0].clone(),
        rule_id: "SHIELD-016".into(),
        first_seen: "2026-01-01T00:00:00Z".into(),
    }])
    .save(&baseline)
    .unwrap();

    // Single-file fix WITHOUT --fingerprint can now pass --scan-root so the
    // workspace-rooted v2 baseline matches and leaves `primary` untouched.
    let out = stdout(run(
        cwd,
        &[
            "fix",
            file_str,
            "--baseline",
            "baseline.json",
            "--scan-root",
            ".",
        ],
    ));
    assert!(out.contains("Successfully applied 1 fix(es)"), "{out}");
    let updated = read(cwd, file_str);
    assert!(
        updated.contains("primary = yaml.load('a: 1')"),
        "baselined finding should not be modified: {updated}"
    );
    assert!(
        updated.contains("backup = yaml.safe_load('b: 2')"),
        "non-baselined finding should be fixed: {updated}"
    );
}

#[cfg(unix)]
#[test]
fn a_file_alias_resolves_to_the_same_canonical_target() {
    let dir = workspace();
    let cwd = dir.path();
    std::os::unix::fs::symlink("requirements.txt", cwd.join("deps.txt")).unwrap();
    stdout(run(cwd, &["fix", "deps.txt"]));
    assert!(read(cwd, "requirements.txt").contains("idna==3.0.0"));
    assert!(cwd.join("deps.txt").is_symlink());
    assert_eq!(read(cwd, "package.json"), PACKAGE);
}

#[test]
fn scoped_patch_refuses_to_overwrite_an_intervening_edit() {
    let dir = workspace();
    let file = dir.path().join("requirements.txt").canonicalize().unwrap();
    let patch = agentshield::fix::FilePatch {
        file_path: file.clone(),
        original_content: std::fs::read_to_string(&file).unwrap(),
        modified_content: REQUIREMENTS.replace(">=", "=="),
        applied_fixes: vec![],
    };
    let edited = "idna==3.1.0\n";
    std::fs::write(&file, edited).unwrap();

    let error = patch.write_if_unchanged().unwrap_err();
    assert!(error.to_string().contains("changed during remediation"));
    assert_eq!(std::fs::read_to_string(file).unwrap(), edited);
}

#[test]
fn fix_accepts_policy_flags_without_fingerprint_and_emits_json() {
    let dir = workspace();
    let cwd = dir.path();
    let custom_cfg = cwd.join("custom.toml");
    std::fs::write(&custom_cfg, "[policy]\nfail_on = \"high\"\n").unwrap();
    std::fs::write(
        cwd.join(".agentshield.toml"),
        "[policy]\nignore_rules = [\"SHIELD-009\"]\n",
    )
    .unwrap();

    // Baseline one finding in requirements.txt so only the remaining one is fixed.
    let fingerprints = file_fingerprints_with_options(
        cwd,
        "requirements.txt",
        "SHIELD-009",
        &["--config", "custom.toml"],
    );
    assert_eq!(fingerprints.len(), 2);
    let baseline = cwd.join("baseline.json");
    BaselineFile::new(vec![BaselineEntry {
        fingerprint: fingerprints[0].clone(),
        rule_id: "SHIELD-009".into(),
        first_seen: "2026-01-01T00:00:00Z".into(),
    }])
    .save(&baseline)
    .unwrap();

    let preview_json = stdout(run(
        cwd,
        &[
            "fix",
            "requirements.txt",
            "--dry-run",
            "--format",
            "json",
            "--config",
            "custom.toml",
            "--ignore-tests",
            "--baseline",
            "baseline.json",
            "--trust-target-config",
        ],
    ));
    let preview: serde_json::Value = serde_json::from_str(&preview_json).unwrap();
    assert_eq!(preview["schema_version"], "fix-v1");
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["files_modified"], 1);
    assert_eq!(preview["total_fixes"], 1);
    let workspace_preview = stdout(run(
        cwd,
        &[
            "fix",
            ".",
            "--dry-run",
            "--config",
            "custom.toml",
            "--baseline",
            "baseline.json",
            "--trust-target-config",
        ],
    ));
    assert!(!workspace_preview.contains("urllib3=="));
    assert!(workspace_preview.contains("idna==3.0.0"));
    assert!(
        preview["patches"][0]["diff"]
            .as_str()
            .unwrap()
            .contains("idna==3.0.0")
    );
    assert_eq!(read(cwd, "requirements.txt"), REQUIREMENTS);

    // Local-rule single-file scoping with --fingerprint + --rules preserves v2 fingerprint.
    let scoped_json = stdout(run(
        cwd,
        &[
            "fix",
            "requirements.txt",
            "--fingerprint",
            &fingerprints[1],
            "--rules",
            "SHIELD-009",
            "--config",
            "custom.toml",
            "--format",
            "json",
        ],
    ));
    let applied: serde_json::Value = serde_json::from_str(&scoped_json).unwrap();
    assert_eq!(applied["schema_version"], "fix-v1");
    assert_eq!(applied["dry_run"], false);
    assert_eq!(applied["total_fixes"], 1);
    assert_eq!(
        read(cwd, "requirements.txt"),
        "urllib3>=2.0.0\r\nidna==3.0.0\r\n"
    );
}

#[test]
fn workspace_fixes_keep_original_lines_until_import_is_inserted() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("mcp.json"), "{}").unwrap();
    std::fs::write(
        root.join("app.py"),
        "import yaml\na = yaml.load(x)\nimport pickle\nb = pickle.loads(y)\nc = pickle.loads(z)\n",
    )
    .unwrap();
    stdout(run(root, &["fix", "."]));
    assert_eq!(
        read(root, "app.py"),
        "import yaml\na = yaml.safe_load(x)\nimport json\nimport pickle\nb = json.loads(y)\nc = json.loads(z)\n"
    );
}
