use std::path::Path;
use std::process::{Command, Output};

use agentshield::baseline::{BaselineEntry, BaselineFile};
use agentshield::config::{Config, ProxyFailOn};
use agentshield::egress::policy::EgressPolicy;
use agentshield::{ScanOptions, scan};

const SAFE_SERVER: &str = "from mcp import Server\n\nserver = Server('calculator')\n";
const MARKER_RULE: &str = r#"
id: CUSTOM-SAMPLE-MARKER
name: Sample marker
description: Identifies a sample value
severity: high
match:
  regex: "SAMPLE_VALUE"
  file_glob: "*.py"
"#;

fn workspace() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(
        temp.path().join("package.json"),
        r#"{"name":"calculator-mcp-server"}"#,
    )
    .unwrap();
    std::fs::write(temp.path().join("server.py"), SAFE_SERVER).unwrap();
    temp
}

fn workspace_with_marker() -> tempfile::TempDir {
    let temp = workspace();
    let rules = temp.path().join(".agentshield/rules");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(rules.join("marker.yaml"), MARKER_RULE).unwrap();
    std::fs::write(temp.path().join("values.py"), "SAMPLE_VALUE = 1\n").unwrap();
    temp
}

fn run(cwd: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .current_dir(cwd)
        .args(arguments)
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

#[test]
fn explicit_missing_config_fails_before_producing_a_report() {
    let temp = workspace();
    let config = temp.path().join("missing.toml");
    let options = ScanOptions {
        config_path: Some(config),
        ..ScanOptions::default()
    };
    let error = scan(temp.path(), &options).unwrap_err();
    assert!(error.to_string().contains("missing.toml"), "{error}");

    for args in [
        vec!["scan", "--format", "json"],
        vec!["certify"],
        vec!["doctor", "--json"],
        vec!["list-suppressions"],
        vec!["suppress", "abc", "--reason", "Reviewed"],
    ] {
        let output = run(
            temp.path(),
            &[args.as_slice(), &["--config", "missing.toml"]].concat(),
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("missing.toml"), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?} wrote output");
    }
    assert!(!temp.path().join("missing.toml").exists());
}

#[test]
fn trusted_config_discovery_distinguishes_missing_and_unreadable_paths() {
    let temp = workspace();
    let config = temp.path().join(".agentshield.toml");
    let options = ScanOptions {
        trust_target_config: true,
        ..ScanOptions::default()
    };
    let report = scan(temp.path(), &options).unwrap();
    assert!(report.verdict.pass);

    // A non-directory parent causes a read error other than NotFound even
    // when the test user can bypass permissions.
    #[cfg(unix)]
    {
        std::fs::write(temp.path().join("file"), "").unwrap();
        let invalid_path = temp.path().join("file/config.toml");
        assert!(matches!(
            Config::load(&invalid_path).unwrap_err(),
            agentshield::error::ShieldError::Io(_)
        ));
        let error = Config::load_required(&invalid_path).unwrap_err();
        assert!(error.to_string().contains("config.toml"), "{error}");
    }

    std::fs::create_dir(&config).unwrap();
    let error = scan(temp.path(), &options).unwrap_err();
    assert!(error.to_string().contains(".agentshield.toml"), "{error}");
}

#[test]
fn unknown_config_keys_are_rejected_at_their_enforcement_boundary() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("policy.toml");
    for (contents, unknown) in [
        ("[polciy]\nfail_on = 'high'", "polciy"),
        ("[policy]\nignore_rule = []", "ignore_rule"),
        (
            "[[policy.suppressions]]\nfingerprint = 'abc'\nreason = 'Reviewed'\nexpiry = '2028-01-01'",
            "expiry",
        ),
        ("[scan]\nexcludes = []", "excludes"),
        ("[rules]\ncustom_path = 'rules'", "custom_path"),
        ("[runtime.prox]\nfail_on = 'warn'", "prox"),
        ("[runtime.proxy]\nfail_onn = 'warn'", "fail_onn"),
        (
            "[[runtime.proxy.tool]]\nname = 'add'\nfail_onn = 'warn'",
            "fail_onn",
        ),
    ] {
        std::fs::write(&path, contents).unwrap();
        assert!(matches!(
            Config::load(&path).unwrap_err(),
            agentshield::error::ShieldError::Toml(_)
        ));
        let error = Config::load_required(&path).unwrap_err().to_string();
        assert!(error.contains("unknown field"), "{error}");
        assert!(error.contains(unknown), "{error}");
        assert!(error.contains("policy.toml"), "{error}");
    }

    std::fs::write(&path, "[[runtime.proxy.tool]]\nname = 'add'\n").unwrap();
    let config = Config::load(&path).unwrap();
    assert_eq!(config.runtime.proxy.fail_on, ProxyFailOn::Block);
    assert_eq!(
        config.runtime.proxy.tool_overrides[0].fail_on,
        ProxyFailOn::Block
    );
}

#[cfg(unix)]
#[test]
fn trusted_discovery_reports_a_config_link_with_a_missing_target() {
    let temp = workspace();
    std::os::unix::fs::symlink("unavailable.toml", temp.path().join(".agentshield.toml")).unwrap();
    let options = ScanOptions {
        trust_target_config: true,
        ..ScanOptions::default()
    };
    let error = scan(temp.path(), &options).unwrap_err().to_string();
    assert!(error.contains(".agentshield.toml"), "{error}");
}

#[test]
fn egress_policy_rejects_unknown_fields_and_keeps_omission_defaults() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("egress.toml");
    let minimal = "schema_version = 1\n[domains]\n";
    for (contents, unknown) in [
        (format!("schema_versoin = 1\n{minimal}"), "schema_versoin"),
        (format!("{minimal}alow = ['example.com']"), "alow"),
        (
            format!("{minimal}[networks]\nblock_priavte = true"),
            "block_priavte",
        ),
        (
            format!("{minimal}[rate_limits]\nmax_requests_per_minuet = 1"),
            "max_requests_per_minuet",
        ),
        (format!("{minimal}[audit]\nlog_alowed = true"), "log_alowed"),
    ] {
        std::fs::write(&path, contents).unwrap();
        let error = EgressPolicy::load(&path).unwrap_err().to_string();
        assert!(error.contains("unknown field"), "{error}");
        assert!(error.contains(unknown), "{error}");
    }

    std::fs::write(&path, minimal).unwrap();
    let policy = EgressPolicy::load(&path).unwrap();
    assert!(policy.domains.allow.is_empty());
    assert!(policy.networks.block_private);
    assert_eq!(policy.rate_limits.max_requests_per_minute, 60);
    assert_eq!(policy.audit.log_format, "json");
}

#[test]
fn baseline_refresh_keeps_all_effective_findings_and_first_seen_dates() {
    let temp = workspace_with_marker();
    let baseline_path = temp.path().join("known.json");
    let first = run(temp.path(), &["scan", "--write-baseline", "known.json"]);
    assert_eq!(
        first.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let mut baseline = BaselineFile::load(&baseline_path).unwrap();
    assert_eq!(baseline.entries.len(), 1);
    baseline.entries[0].first_seen = "2025-01-01T00:00:00Z".into();
    baseline.save(&baseline_path).unwrap();

    std::fs::write(temp.path().join("extra.py"), "SAMPLE_VALUE = 2\n").unwrap();
    let refresh = run(
        temp.path(),
        &[
            "scan",
            "--format",
            "json",
            "--baseline",
            "known.json",
            "--write-baseline",
            "known.json",
        ],
    );
    assert_eq!(refresh.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&refresh.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);

    let updated = BaselineFile::load(&baseline_path).unwrap();
    assert_eq!(updated.entries.len(), 2);
    assert!(updated.contains(findings[0]["fingerprint"].as_str().unwrap()));
    assert!(updated.entries.iter().any(|entry| {
        entry.fingerprint == baseline.entries[0].fingerprint
            && entry.first_seen == baseline.entries[0].first_seen
    }));
}

#[test]
fn baseline_refresh_upgrades_legacy_matches_and_keeps_first_seen() {
    let temp = workspace_with_marker();
    let root = temp.path().canonicalize().unwrap();
    let report = scan(
        &root,
        &ScanOptions {
            trust_target_config: true,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    let finding = &report.findings[0];
    let mut legacy = BaselineFile::new(vec![BaselineEntry {
        fingerprint: finding.legacy_fingerprint(&report.scan_root),
        rule_id: finding.rule_id.clone(),
        first_seen: "2025-01-01T00:00:00Z".into(),
    }]);
    legacy.schema_version = 1;
    legacy.save(&root.join("legacy.json")).unwrap();

    let refresh = run(
        &root,
        &[
            "scan",
            root.to_str().unwrap(),
            "--baseline",
            "legacy.json",
            "--write-baseline",
            "current.json",
        ],
    );
    assert_eq!(refresh.status.code(), Some(0));
    let current = BaselineFile::load(&root.join("current.json")).unwrap();
    assert_eq!(current.schema_version, 2);
    assert_eq!(current.entries.len(), 1);
    assert_eq!(
        current.entries[0].fingerprint,
        report.finding_fingerprints()[0]
    );
    assert_eq!(current.entries[0].first_seen, legacy.entries[0].first_seen);
}

#[test]
fn suppress_creates_the_implicit_config_and_lists_unicode_reasons() {
    let temp = workspace_with_marker();
    let report = run(temp.path(), &["scan", "--format", "json"]);
    let report: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    let fp = report["findings"][0]["fingerprint"].as_str().unwrap();
    let reason = "é".repeat(43);
    let output = run(temp.path(), &["suppress", fp, "--reason", &reason]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config = Config::load(&temp.path().join(".agentshield.toml")).unwrap();
    assert_eq!(config.policy.suppressions[0].reason, reason);

    let output = run(temp.path(), &["list-suppressions"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(&format!("{}...", "é".repeat(37))),
        "{stdout}"
    );
}

#[test]
fn list_suppressions_handles_multibyte_fingerprints() {
    let temp = tempfile::tempdir().unwrap();
    let fingerprint = "界".repeat(17);
    std::fs::write(
        temp.path().join("custom.toml"),
        format!("[[policy.suppressions]]\nfingerprint = '{fingerprint}'\nreason = 'Reviewed'\n"),
    )
    .unwrap();
    let output = run(
        temp.path(),
        &["list-suppressions", "--config", "custom.toml"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains(&format!("{}  Reviewed", "界".repeat(16))),
        "{stdout}"
    );
    assert!(!stdout.contains(&fingerprint), "{stdout}");

    // JSON output must never truncate fingerprints or long reasons.
    let json_out = run(
        temp.path(),
        &[
            "list-suppressions",
            "--config",
            "custom.toml",
            "--format",
            "json",
        ],
    );
    assert_eq!(json_out.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["schema_version"], "suppressions-v1");
    assert_eq!(parsed["total"], 1);
    assert_eq!(parsed["active"], 1);
    assert_eq!(parsed["expired"], 0);
    assert_eq!(parsed["suppressions"][0]["fingerprint"], fingerprint);
    assert_eq!(parsed["suppressions"][0]["reason"], "Reviewed");
    assert_eq!(parsed["suppressions"][0]["status"], "active");
}

#[test]
fn doctor_format_json_init_egress_and_list_rules_autofixable() {
    let temp = tempfile::tempdir().unwrap();

    // `doctor --format json` matches legacy `doctor --json`
    let via_format = run(temp.path(), &["doctor", "--format", "json"]);
    let via_flag = run(temp.path(), &["doctor", "--json"]);
    assert_eq!(via_format.status.code(), Some(0));
    assert_eq!(via_flag.status.code(), Some(0));
    assert_eq!(via_format.stdout, via_flag.stdout);

    // `init --egress` writes a valid, loadable starter egress policy and respects --force
    let created = run(temp.path(), &["init", "--egress"]);
    assert_eq!(created.status.code(), Some(0));
    let egress_path = temp.path().join("agentshield.egress.toml");
    assert!(egress_path.is_file());
    let policy = agentshield::egress::policy::EgressPolicy::load(&egress_path)
        .expect("starter egress policy must parse and validate cleanly");
    assert_eq!(policy.schema_version, 1);

    let refused = run(temp.path(), &["init", "--egress"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("already exists"),
        "expected overwrite guard"
    );

    let forced = run(temp.path(), &["init", "--egress", "--force"]);
    assert_eq!(forced.status.code(), Some(0));

    // `list-rules --format json` exposes additive `autofixable` flag
    let rules_out = run(temp.path(), &["list-rules", "--format", "json"]);
    assert_eq!(rules_out.status.code(), Some(0));
    let rules: Vec<serde_json::Value> = serde_json::from_slice(&rules_out.stdout).unwrap();
    let find_rule = |id: &str| rules.iter().find(|r| r["id"] == id).unwrap();
    assert_eq!(find_rule("SHIELD-009")["autofixable"], true);
    assert_eq!(find_rule("SHIELD-016")["autofixable"], true);
    assert_eq!(find_rule("SHIELD-001")["autofixable"], false);
}

#[test]
fn baseline_scan_warns_about_expired_suppression_only_once() {
    let temp = workspace_with_marker();
    let root = temp.path();
    std::fs::write(
        root.join(".agentshield.toml"),
        "[[policy.suppressions]]\nfingerprint = \"0000000000000000000000000000000000000000000000000000000000000000\"\nreason = \"expired\"\nexpires = \"2020-01-01\"\n",
    )
    .unwrap();
    BaselineFile::new(vec![])
        .save(&root.join("baseline.json"))
        .unwrap();

    let output = run(
        root,
        &[
            "scan",
            ".",
            "--format",
            "json",
            "--baseline",
            "baseline.json",
        ],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    let expired_count = stderr
        .lines()
        .filter(|line| line.contains("has expired"))
        .count();
    assert_eq!(
        expired_count, 1,
        "expired suppression warning must only appear once under --baseline, stderr:\n{stderr}"
    );
}

#[test]
fn suppress_validates_workspace_independently_of_policy_location() {
    for config in ["policy.toml", "settings/policy.toml"] {
        let temp = workspace_with_marker();
        let root = temp.path();
        std::fs::create_dir(root.join("settings")).unwrap();
        std::fs::rename(root.join(".agentshield/rules"), root.join("custom")).unwrap();
        std::fs::write(root.join(config), "").unwrap();
        let scan = || {
            let output = run(
                root,
                &[
                    "scan",
                    ".",
                    "--format",
                    "json",
                    "--config",
                    config,
                    "--rules-dir",
                    "custom",
                    "--ignore-tests",
                ],
            );
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
        };
        let before = scan();
        let fp = before["findings"][0]["fingerprint"].as_str().unwrap();
        let output = run(
            root,
            &[
                "suppress",
                fp,
                "--reason",
                "reviewed",
                "--config",
                config,
                "--scan-root",
                ".",
                "--rules-dir",
                "custom",
                "--ignore-tests",
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            Config::load(&root.join(config))
                .unwrap()
                .policy
                .suppressions[0]
                .fingerprint,
            fp
        );
        assert!(!root.join(".agentshield.toml").exists());
        assert!(scan()["findings"].as_array().unwrap().is_empty());
    }
}

#[cfg(unix)]
#[test]
fn init_refuses_dangling_symlink_and_force_replaces_without_following() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let outside_target = temp.path().join("outside-target.toml");
    let link_path = workspace.join(".agentshield.toml");
    symlink(&outside_target, &link_path).unwrap();

    // Without --force, dangling symlink must be treated as existing and not followed.
    let refused = run(&workspace, &["init"]);
    assert_eq!(
        refused.status.code(),
        Some(1),
        "init must refuse dangling symlink without --force, stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(
        !outside_target.exists(),
        "init must never create the target of a dangling symlink"
    );

    // With --force, init atomically replaces the symlink itself with a regular file
    // without touching the external target.
    let forced = run(&workspace, &["init", "--force"]);
    assert_eq!(
        forced.status.code(),
        Some(0),
        "init --force should replace symlink cleanly, stderr: {}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert!(
        !outside_target.exists(),
        "init --force must not follow symlink to external target"
    );
    let meta = std::fs::symlink_metadata(&link_path).unwrap();
    assert!(
        meta.file_type().is_file(),
        "replaced .agentshield.toml must be a regular file, not a symlink"
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o644,
        "replaced starter config must not stay 0600"
    );

    // Overwriting an existing regular file with --force preserves its permissions.
    std::fs::set_permissions(&link_path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let forced_again = run(&workspace, &["init", "--force"]);
    assert_eq!(forced_again.status.code(), Some(0));
    let meta2 = std::fs::symlink_metadata(&link_path).unwrap();
    assert_eq!(
        meta2.permissions().mode() & 0o777,
        0o640,
        "init --force must preserve existing regular file permissions"
    );
}
