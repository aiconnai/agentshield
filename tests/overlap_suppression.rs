use agentshield::baseline::{BaselineEntry, BaselineFile};
use agentshield::{ScanOptions, ScanRequest, scan};
use tempfile::TempDir;

/// These fixtures exercise `.agentshield.toml` semantics inside a temp
/// directory that is not the process cwd, so the target's own config is only
/// applied with an explicit opt-in (see `tests/target_config_trust.rs`).
fn trusted_target() -> ScanOptions {
    ScanOptions {
        trust_target_config: true,
        ..ScanOptions::default()
    }
}

#[test]
fn preserves_independent_same_line_filesystem_findings_after_policy_ignore() {
    let fixture = TempDir::new().unwrap();

    std::fs::write(
        fixture.path().join("package.json"),
        r#"{"dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        fixture.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{}}"#,
    )
    .unwrap();
    std::fs::write(
        fixture.path().join(".agentshield.toml"),
        "[policy]\nignore_rules = [\"SHIELD-004\"]\n",
    )
    .unwrap();
    std::fs::write(
        fixture.path().join("server.py"),
        r#"from mcp import Server

server = Server("line-overlap")

@server.tool("read")
def read(path: str):
    open(path); open("../secret")
"#,
    )
    .unwrap();

    let report = scan(fixture.path(), &trusted_target()).unwrap();
    let filesystem_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "SHIELD-015")
        .collect();

    assert!(
        !report.verdict.pass,
        "the independent traversal finding must remain effective"
    );
    let mut columns: Vec<usize> = filesystem_findings
        .iter()
        .map(|finding| finding.location.as_ref().unwrap().column)
        .collect();
    columns.sort_unstable();
    // Both the independent same-line traversal finding (column 16) and the
    // shadowed SHIELD-015 finding promoted by explicit `ignore_rules = ["SHIELD-004"]`
    // (column 4) are reported.
    assert_eq!(columns, vec![4, 16]);
}

fn write_overlapping_file_write_fixture(config_toml: Option<&str>) -> TempDir {
    let fixture = TempDir::new().unwrap();
    std::fs::write(
        fixture.path().join("package.json"),
        r#"{"dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        fixture.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{}}"#,
    )
    .unwrap();
    if let Some(config) = config_toml {
        std::fs::write(fixture.path().join(".agentshield.toml"), config).unwrap();
    }
    std::fs::write(
        fixture.path().join("server.py"),
        r#"from mcp import Server

server = Server("write-overlap")

@server.tool("write_data")
def write_data(path: str):
    open(path, "w").write("data")
"#,
    )
    .unwrap();
    fixture
}

#[test]
fn ignore_rules_on_dominant_rule_promotes_shadowed_overlap() {
    // Baseline scan without ignore_rules: SHIELD-004 dominates SHIELD-015 at the same write sink.
    let base_fixture = write_overlapping_file_write_fixture(None);
    let base_report = scan(base_fixture.path(), &trusted_target()).unwrap();
    assert!(
        base_report
            .findings
            .iter()
            .any(|f| f.rule_id == "SHIELD-004")
    );
    assert!(
        !base_report
            .findings
            .iter()
            .any(|f| f.rule_id == "SHIELD-015"),
        "SHIELD-015 must stay shadowed while SHIELD-004 is active"
    );

    // Explicit ignore_rules = ["SHIELD-004"] promotes the shadowed SHIELD-015 finding.
    let ignored_fixture =
        write_overlapping_file_write_fixture(Some("[policy]\nignore_rules = [\"SHIELD-004\"]\n"));
    let ignored_report = scan(ignored_fixture.path(), &trusted_target()).unwrap();
    assert!(
        !ignored_report
            .findings
            .iter()
            .any(|f| f.rule_id == "SHIELD-004")
    );
    assert!(
        ignored_report
            .findings
            .iter()
            .any(|f| f.rule_id == "SHIELD-015"),
        "explicit ignore_rules on SHIELD-004 must promote shadowed SHIELD-015"
    );
}

#[test]
fn fingerprint_suppression_and_baseline_do_not_promote_shadowed_overlap() {
    let fixture = write_overlapping_file_write_fixture(None);
    let initial = scan(fixture.path(), &trusted_target()).unwrap();
    let idx = initial
        .findings
        .iter()
        .position(|f| f.rule_id == "SHIELD-004")
        .expect("SHIELD-004 present");
    let fp = initial.finding_fingerprints()[idx].clone();

    // Case 1: Suppressing SHIELD-004 by fingerprint must NOT promote SHIELD-015.
    let suppress_toml = format!(
        "[policy]\n\n[[policy.suppressions]]\nfingerprint = \"{fp}\"\nreason = \"reviewed\"\n"
    );
    std::fs::write(fixture.path().join(".agentshield.toml"), suppress_toml).unwrap();
    let suppressed = scan(fixture.path(), &trusted_target()).unwrap();
    assert!(
        !suppressed
            .findings
            .iter()
            .any(|f| f.rule_id == "SHIELD-004"),
        "SHIELD-004 must be suppressed"
    );
    assert!(
        !suppressed
            .findings
            .iter()
            .any(|f| f.rule_id == "SHIELD-015"),
        "fingerprint suppression must NOT promote shadowed SHIELD-015"
    );

    // Case 2: Filtering SHIELD-004 via baseline must NOT promote SHIELD-015.
    std::fs::remove_file(fixture.path().join(".agentshield.toml")).unwrap();
    let initial_fps = initial.finding_fingerprints();
    let baseline = BaselineFile::new(
        initial
            .findings
            .iter()
            .zip(initial_fps.iter())
            .map(|(finding, fingerprint)| BaselineEntry {
                fingerprint: fingerprint.clone(),
                rule_id: finding.rule_id.clone(),
                first_seen: "2026-01-01T00:00:00Z".into(),
            })
            .collect(),
    );
    let mut outcome = ScanRequest::new(fixture.path())
        .options(trusted_target())
        .run()
        .unwrap();
    outcome.apply_baseline(&baseline);
    assert!(
        !outcome
            .report
            .findings
            .iter()
            .any(|f| f.rule_id == "SHIELD-004")
    );
    assert!(
        !outcome
            .report
            .findings
            .iter()
            .any(|f| f.rule_id == "SHIELD-015"),
        "baseline filtering must NOT promote shadowed SHIELD-015"
    );
}
