use std::path::Path;

use agentshield::adapter::auto_detect_and_load;
use agentshield::ir::dependency_surface::LockfileFormat;
use agentshield::rules::{RuleEngine, builtin};
use agentshield::{
    ScanOptions, ScanReport, scan, scan_with_coverage_details, scan_with_path_filter_overrides,
};

const PYTHON_LOCK: &str = r#"
version = 1

[[package]]
name = "requests"
version = "2.32.3"
sdist = { url = "https://example.invalid/requests.tar.gz", hash = "sha256:abc" }
"#;
const NPM_LOCK: &str = r#"{
    "lockfileVersion": 3,
    "packages": {
        "node_modules/zod": {"version": "3.24.0", "integrity": "sha512-abc"}
    }
}"#;

fn write(root: &Path, filename: &str, content: &str) {
    std::fs::write(root.join(filename), content).unwrap();
}

fn lockfile_findings(report: &ScanReport) -> Vec<(&str, &str)> {
    report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "SHIELD-012")
        .map(|finding| {
            let loc = finding.location.as_ref().expect("manifest location");
            assert_eq!(loc.line, 1);
            (
                loc.file.file_name().unwrap().to_str().unwrap(),
                finding.message.as_str(),
            )
        })
        .collect()
}

#[test]
fn scans_static_pyproject_without_requirements_txt() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "pyproject.toml",
        r#"[project]
name = "example"
version = "1.0.0"
dependencies = [
    "mcp==1.12.0",
    "requests[socks] ==2.32.3 ; python_full_version == '3.11.*'",
    "urllib3>=2.2,<3; sys_platform == 'linux'",
    "httpx[http2]; python_version == '3.12'",
    "packaging",
    "typing-extensions (==4.12.2); python_version >= '3.11'",
    "colorama==0.4.*",
    "idna @ https://example.invalid/idna.whl",
]
"#,
    );
    let report = scan(dir.path(), &ScanOptions::default()).unwrap();
    assert_eq!(report.targets.len(), 1);
    let dependencies = &report.targets[0].dependencies.dependencies;
    assert_eq!(dependencies.len(), 8);
    assert!(
        dependencies
            .iter()
            .all(|dep| dep.registry == "pypi" && !dep.is_dev)
    );
    assert_eq!(dependencies[1].name, "requests");
    assert_eq!(
        dependencies[1].version_constraint.as_deref(),
        Some("[socks] ==2.32.3 ; python_full_version == '3.11.*'")
    );
    assert_eq!(dependencies[2].name, "urllib3");
    assert_eq!(
        dependencies[2].version_constraint.as_deref(),
        Some(">=2.2,<3; sys_platform == 'linux'")
    );
    assert!(dependencies[4].version_constraint.is_none());
    assert_eq!(
        dependencies[7].version_constraint.as_deref(),
        Some("@ https://example.invalid/idna.whl")
    );

    let unpinned_lines = report
        .findings
        .iter()
        .filter(|finding| finding.rule_id == "SHIELD-009")
        .map(|finding| {
            let location = finding.location.as_ref().expect("dependency location");
            assert_eq!(location.file, dir.path().join("pyproject.toml"));
            location.line
        })
        .collect::<Vec<_>>();
    assert_eq!(unpinned_lines, [7, 8, 9, 11, 12]);
    assert_eq!(
        lockfile_findings(&report),
        [(
            "pyproject.toml",
            "8 dependencies declared (pypi) but no lockfile found"
        )]
    );
}

#[test]
fn leaves_optional_and_dynamic_pyproject_metadata_unresolved() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "pyproject.toml",
        r#"[build-system]
requires = ["setuptools>=61"]

[project]
name = "mcp-example"
version = "1.0.0"
dynamic = ["dependencies"]

[project.optional-dependencies]
test = ["pytest>=8"]

[tool.setuptools.dynamic]
dependencies = {file = ["common.in"]}
"#,
    );
    write(dir.path(), "common.in", "requests>=2.32.3");
    let report = scan(dir.path(), &ScanOptions::default()).unwrap();
    assert!(report.targets[0].dependencies.dependencies.is_empty());
    assert!(
        !report
            .findings
            .iter()
            .any(|f| matches!(f.rule_id.as_str(), "SHIELD-009" | "SHIELD-012"))
    );
}

fn write_mixed_manifests(root: &Path, framework_dependency: &str) {
    write(
        root,
        "pyproject.toml",
        &format!(
            r#"[project]
name = "example"
version = "1.0.0"
dependencies = ["{framework_dependency}==1.12.0"]
"#
        ),
    );
    write(
        root,
        "package.json",
        r#"{"name":"example","dependencies":{"zod":"3.24.0"}}"#,
    );
}

#[test]
fn checks_each_ecosystem_in_mcp_and_other_adapters() {
    let cases: &[(bool, bool, &[&str])] = &[
        (false, false, &["package.json", "pyproject.toml"]),
        (true, false, &["pyproject.toml"]),
        (false, true, &["package.json"]),
        (true, true, &[]),
    ];

    for framework in ["mcp", "crewai"] {
        for &(npm, python, expected) in cases {
            let dir = tempfile::tempdir().unwrap();
            write_mixed_manifests(dir.path(), framework);
            if npm {
                write(dir.path(), "package-lock.json", NPM_LOCK);
            }
            if python {
                write(dir.path(), "uv.lock", PYTHON_LOCK);
            }

            let (report, coverage) =
                scan_with_coverage_details(dir.path(), &ScanOptions::default(), &[], &[]).unwrap();
            assert_eq!(report.targets.len(), 1);
            assert_eq!(
                coverage.lockfiles_detected,
                usize::from(npm) + usize::from(python)
            );
            let lockfile_manifests = lockfile_findings(&report)
                .iter()
                .map(|&(manifest, _)| manifest)
                .collect::<Vec<_>>();
            assert_eq!(
                lockfile_manifests, expected,
                "{framework}, npm={npm}, python={python}"
            );
            let deps = &report.targets[0].dependencies;
            let primary = deps.lockfile.as_ref();
            let expected_primary = if npm {
                Some(LockfileFormat::NpmLock)
            } else if python {
                Some(LockfileFormat::UvLock)
            } else {
                None
            };
            assert_eq!(primary.map(|lock| lock.format), expected_primary);
            assert!(primary.is_none_or(|lock| lock.all_pinned && lock.all_hashed));

            let serialized = serde_json::to_value(deps).unwrap();
            let mut keys = serialized
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>();
            keys.sort_unstable();
            assert_eq!(keys, ["dependencies", "issues", "lockfile"]);
            if npm && python {
                assert_eq!(serialized["lockfile"]["format"], "npm_lock");
            }
        }
    }
}

#[test]
fn public_ir_detectors_keep_aggregate_lockfile_behavior() {
    let engine = RuleEngine::new();
    let detector = builtin::all_detectors()
        .into_iter()
        .find(|detector| detector.metadata().id == "SHIELD-012")
        .expect("SHIELD-012 is a public detector");

    for (npm, python) in [(false, false), (true, false), (false, true), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        write_mixed_manifests(dir.path(), "mcp");
        if npm {
            write(dir.path(), "package-lock.json", NPM_LOCK);
        }
        if python {
            write(dir.path(), "uv.lock", PYTHON_LOCK);
        }

        let targets = auto_detect_and_load(dir.path(), false).unwrap();
        assert_eq!(targets.len(), 1);
        let target = &targets[0];
        assert_eq!(target.dependencies.dependencies.len(), 2);
        assert_eq!(target.dependencies.lockfile.is_some(), npm || python);

        for results in [engine.run(target), detector.run(target)] {
            let findings = results
                .iter()
                .filter(|finding| finding.rule_id == "SHIELD-012")
                .collect::<Vec<_>>();
            assert_eq!(
                findings.len(),
                usize::from(!npm && !python),
                "public IR, npm={npm}, python={python}",
            );
            if let [finding] = findings.as_slice() {
                assert_eq!(
                    finding.message,
                    "2 dependencies declared (npm, pypi) but no lockfile found",
                );
            }
        }
    }
}

#[test]
fn considers_only_allowed_locks_at_the_manifest_root() {
    let dir = tempfile::tempdir().unwrap();
    write_mixed_manifests(dir.path(), "mcp");
    write(dir.path(), "package-lock.json", NPM_LOCK);
    std::fs::create_dir(dir.path().join("nested")).unwrap();
    write(dir.path(), "nested/uv.lock", PYTHON_LOCK);

    let report = scan(dir.path(), &ScanOptions::default()).unwrap();
    let expected = [(
        "pyproject.toml",
        "1 dependency declared (pypi) but no lockfile found",
    )];
    assert_eq!(lockfile_findings(&report), expected);

    write(dir.path(), "uv.lock", PYTHON_LOCK);
    let report = scan_with_path_filter_overrides(
        dir.path(),
        &ScanOptions::default(),
        &[],
        &["uv.lock".into()],
    )
    .unwrap();
    assert_eq!(lockfile_findings(&report), expected);
}
