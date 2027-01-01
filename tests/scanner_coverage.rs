use std::fs;
use std::path::{Path, PathBuf};

use agentshield::coverage::{DetailedCoverageReason, ScanCoverageDetails};
use agentshield::error::ShieldError;
use agentshield::ir::Framework;
use agentshield::output::OutputFormat;
use agentshield::ux::{ExplainOptions, render_explain_with_coverage};
use agentshield::{
    ScanOptions, ScanReport, render_report_with_coverage_details, scan_with_coverage_details,
};

fn fixtures(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/scan_coverage")
        .join(name)
}

fn scan(path: &Path) -> (ScanReport, ScanCoverageDetails) {
    scan_with_coverage_details(path, &ScanOptions::default(), &[], &[]).unwrap()
}

#[test]
fn markdown_skill_counts_as_an_artifact_and_has_limited_code_confidence() {
    let (report, coverage) = scan(&fixtures("markdown_skill"));
    assert_eq!(report.targets.len(), 1);
    assert_eq!(report.targets[0].framework, Framework::OpenClaw);
    assert_eq!(coverage.artifacts_read, 1);
    assert_eq!(coverage.parser.parsed, 0);
    assert_eq!(coverage.parser.unsupported, 0);
    assert_eq!(coverage.gaps().count(), 0);
    assert_eq!(coverage.load_work.walks, 1);
    assert_eq!(coverage.load_work.file_reads, 1);
    assert_eq!(coverage.load_work.parser_runs, 0);
    assert_eq!(
        coverage.load_work.retained_source_bytes,
        report.targets[0].source_files[0].content.len() as u64
    );

    let explanation = render_explain_with_coverage(
        &report,
        &ExplainOptions {
            ignore_tests: false,
        },
        &coverage,
    );
    assert!(explanation.contains("Security confidence: Medium"));
    assert!(explanation.contains("Source files parsed: 0"));
    assert!(explanation.contains("Artifacts read: 1"));
}

#[test]
fn editor_draft_retains_parser_facts_and_marks_coverage_partial() {
    let (report, coverage) = scan(&fixtures("editor_draft"));
    assert_eq!(coverage.parser.parsed, 0);
    assert_eq!(coverage.parser.partial, 1);
    assert_eq!(coverage.parser.languages, ["TypeScript"].into());
    assert_eq!(coverage.artifacts_read, 1);
    assert_eq!(coverage.load_work.parser_runs, 1);
    assert!(coverage.gaps().any(|gap| {
        gap.path == "server.ts" && gap.reason == DetailedCoverageReason::ParserPartial
    }));
    assert!(!report.targets[0].execution.network_operations.is_empty());

    let rendered =
        render_report_with_coverage_details(&report, OutputFormat::Json, &coverage).unwrap();
    let value: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(value["schema_version"], "1.0.0");
    assert_eq!(value["coverage"]["skipped_total"], 1);
    assert_eq!(value["coverage"]["skipped"][0]["reason"], "parser_partial");
    assert_eq!(value["coverage"]["parser"]["partial"], 1);
    assert_eq!(value["coverage"]["artifacts_read"], 1);
}

#[test]
fn scanned_source_type_without_a_parser_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("mcp.json"), "{}").unwrap();
    fs::write(
        dir.path().join("labels.rs"),
        "pub const LABEL: &str = \"Catalog\";",
    )
    .unwrap();
    let (_, coverage) = scan(dir.path());
    assert_eq!(coverage.parser.unsupported, 1);
    assert_eq!(coverage.artifacts_read, 1);
    assert!(coverage.gaps().any(|gap| {
        gap.path == "labels.rs" && gap.reason == DetailedCoverageReason::ParserUnsupported
    }));
}

#[test]
fn missing_optional_probes_are_allowed_and_truncated_probes_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let no_adapter = scan_with_coverage_details(dir.path(), &ScanOptions::default(), &[], &[]);
    assert!(matches!(no_adapter, Err(ShieldError::NoAdapter(_))));

    let mut manifest = vec![b' '; (8 * 1024 * 1024) + 2];
    manifest.extend_from_slice(b"{}");
    fs::write(dir.path().join("package.json"), manifest).unwrap();
    let error =
        scan_with_coverage_details(dir.path(), &ScanOptions::default(), &[], &[]).unwrap_err();
    assert!(matches!(error, ShieldError::Io(_)));
    assert!(
        error
            .to_string()
            .contains("adapter detection incomplete at package.json [truncated]")
    );

    fs::write(
        dir.path().join("SKILL.md"),
        "# Date formats\n\nUse YYYY-MM-DD.\n",
    )
    .unwrap();
    let (_, coverage) = scan(dir.path());
    assert_eq!(coverage.load_work.file_reads, 1);
    assert!(coverage.gaps().any(|gap| {
        gap.path == "package.json" && gap.reason == DetailedCoverageReason::Truncated
    }));
}

#[test]
fn regular_file_is_rejected_as_a_scan_directory() {
    let input = tempfile::NamedTempFile::new().unwrap();
    let error =
        scan_with_coverage_details(input.path(), &ScanOptions::default(), &[], &[]).unwrap_err();
    assert!(matches!(error, ShieldError::Io(_)));
    assert!(error.to_string().contains("cannot open scan root"));
}

#[test]
fn explicit_tests_root_and_directory_with_test_file_suffix_stay_in_scope() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tests");
    let feature = root.join("test_catalog.py");
    fs::create_dir_all(&feature).unwrap();
    fs::write(root.join("mcp.json"), "{}").unwrap();
    fs::write(root.join("catalog.py"), "TITLE = 'Catalog'\n").unwrap();
    fs::write(feature.join("labels.py"), "LABEL = 'Overview'\n").unwrap();
    let test_dir = root.join("__tests__");
    fs::create_dir(&test_dir).unwrap();
    fs::write(test_dir.join("catalog.py"), "TITLE = 'Sample'\n").unwrap();

    let opts = ScanOptions {
        ignore_tests: true,
        ..ScanOptions::default()
    };
    let (report, coverage) = scan_with_coverage_details(&root, &opts, &[], &[]).unwrap();
    let sources = &report.targets[0].source_files;
    assert!(
        sources
            .iter()
            .any(|source| source.path == root.join("catalog.py"))
    );
    assert!(
        sources
            .iter()
            .any(|source| source.path == feature.join("labels.py"))
    );
    assert!(
        !sources
            .iter()
            .any(|source| source.path.starts_with(&test_dir))
    );
    assert_eq!(coverage.parser.parsed, 2);
    assert_eq!(coverage.gaps().count(), 0);
}

#[test]
fn ignored_test_skill_is_excluded_from_framework_discovery() {
    let dir = tempfile::tempdir().unwrap();
    let test_skill = dir.path().join("skills/tests/catalog");
    fs::create_dir_all(&test_skill).unwrap();
    fs::write(test_skill.join("SKILL.md"), "# Catalog examples\n").unwrap();
    let (report, _) = scan(dir.path());
    assert_eq!(report.targets[0].framework, Framework::HermesAgent);

    let opts = ScanOptions {
        ignore_tests: true,
        ..ScanOptions::default()
    };
    let result = scan_with_coverage_details(dir.path(), &opts, &[], &[]);
    assert!(
        matches!(result, Err(ShieldError::NoAdapter(_))),
        "{result:?}"
    );
}

#[test]
fn ordinary_type_mismatch_in_optional_probes_is_a_negative_match() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("skills"), "Local notes.").unwrap();
    fs::write(root.join(".cursor"), "Local notes.").unwrap();
    fs::create_dir(root.join("package.json")).unwrap();
    fs::create_dir(root.join("mcp.json")).unwrap();

    let empty = scan_with_coverage_details(root, &ScanOptions::default(), &[], &[]);
    assert!(matches!(empty, Err(ShieldError::NoAdapter(_))), "{empty:?}");

    fs::write(root.join("SKILL.md"), "# Date formats\n\nUse YYYY-MM-DD.\n").unwrap();
    fs::write(root.join(".hermes.md"), "# Local catalog\n").unwrap();
    let (report, coverage) = scan(root);
    assert_eq!(report.targets.len(), 2);
    assert_eq!(report.targets[0].framework, Framework::OpenClaw);
    assert_eq!(report.targets[1].framework, Framework::HermesAgent);
    assert_eq!(coverage.gaps().count(), 0, "{coverage:?}");
}

#[test]
fn legacy_coverage_literals_variants_and_report_shape_are_preserved() {
    use agentshield::coverage::{CoverageReason, CoverageRecorder, ScanCoverage};

    fn variant_name(reason: CoverageReason) -> &'static str {
        match reason {
            CoverageReason::Pruned => "pruned",
            CoverageReason::Truncated => "truncated",
            CoverageReason::DepthLimit => "depth_limit",
            CoverageReason::Unreadable => "unreadable",
        }
    }

    let root = fixtures("editor_draft");
    let (report, ScanCoverage { skipped }) =
        agentshield::scan_with_coverage(&root, &ScanOptions::default(), &[], &[]).unwrap();
    let coverage = ScanCoverage { skipped };
    let gap = coverage.gaps().next().unwrap();
    assert_eq!(variant_name(gap.reason), "unreadable");
    assert!(gap.detail.as_deref().unwrap().contains("parser_partial"));
    let rendered =
        agentshield::render_report_with_coverage(&report, OutputFormat::Json, &coverage).unwrap();
    let value: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(value["coverage"].as_object().unwrap().len(), 2);
    assert_eq!(value["coverage"]["skipped_total"], 1);
    assert_eq!(value["coverage"]["skipped"][0]["reason"], "unreadable");

    let recorder = CoverageRecorder::default();
    recorder.record(&root.join("node_modules"), CoverageReason::Pruned, None);
    let ScanCoverage { skipped } = recorder.snapshot(&root);
    assert_eq!(variant_name(skipped[0].reason), "pruned");
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_vendor = "apple"
))]
#[test]
fn scan_accepts_a_directory_under_a_search_only_ancestor() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let ancestor = dir.path().join("ancestor");
    let root = ancestor.join("project");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("SKILL.md"), "# Date formats\n\nUse YYYY-MM-DD.\n").unwrap();
    let original_permissions = fs::metadata(&ancestor).unwrap().permissions();
    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o111)).unwrap();
    let scan = scan_with_coverage_details(&root, &ScanOptions::default(), &[], &[]);
    fs::set_permissions(&ancestor, original_permissions).unwrap();

    let (report, coverage) = scan.unwrap();
    assert_eq!(report.targets[0].framework, Framework::OpenClaw);
    assert_eq!(coverage.gaps().count(), 0, "{coverage:?}");
}

#[cfg(unix)]
#[test]
fn an_unresolved_git_marker_ends_the_ancestor_metadata_search() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let nested = project.join("checkout");
    let source = nested.join("src");
    fs::create_dir_all(&source).unwrap();
    fs::write(project.join("requirements.txt"), "mcp==1.0.0\n").unwrap();
    fs::write(
        source.join("catalog.py"),
        "from mcp import Server\n\nserver = Server('catalog')\n",
    )
    .unwrap();
    symlink("metadata-placeholder", nested.join(".git")).unwrap();

    let (report, _) = scan(&source);
    assert_eq!(report.targets[0].framework, Framework::Mcp);
    assert_eq!(report.targets[0].root_path, source);
    assert!(report.targets[0].dependencies.dependencies.is_empty());
}

#[cfg(unix)]
#[test]
fn scan_coverage_reports_links_and_special_entries_without_reading_them() {
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("mcp.json"), "{}").unwrap();
    fs::write(
        root.join("module.py"),
        "def label():\n    return 'Catalog'\n",
    )
    .unwrap();
    symlink("module.py", root.join("internal.py")).unwrap();
    fs::write(dir.path().join("document.md"), "# Display dates\n").unwrap();
    symlink(dir.path().join("document.md"), root.join("external.md")).unwrap();
    let _socket = UnixListener::bind(root.join("helper.sock")).unwrap();

    let (report, coverage) = scan(&root);
    let retained: Vec<_> = report.targets[0]
        .source_files
        .iter()
        .filter_map(|file| file.path.file_name().and_then(|name| name.to_str()))
        .collect();
    assert_eq!(retained, ["mcp.json", "module.py"]);
    for path in ["internal.py", "external.md", "helper.sock"] {
        assert!(
            coverage.gaps().any(|gap| {
                gap.path == path && gap.reason == DetailedCoverageReason::UnsafePath
            })
        );
    }

    let linked_root = dir.path().join("linked-project");
    symlink(&root, &linked_root).unwrap();
    let rejection = scan_with_coverage_details(&linked_root, &ScanOptions::default(), &[], &[]);
    assert!(matches!(rejection, Err(ShieldError::Io(_))));
}

#[test]
fn polyglot_repo_walks_once_and_parses_each_code_file_once() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("mcp.json"), "{}").unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[project]\nname = \"poly\"\ndependencies = [\"langchain==0.3.0\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("package.json"),
        r#"{"name":"poly","dependencies":{"ai":"4.0.0"}}"#,
    )
    .unwrap();
    fs::write(root.join(".cursorrules"), "# Rules\nBe concise.\n").unwrap();
    fs::write(
        root.join("server.py"),
        "def greet(name: str):\n    return name\n",
    )
    .unwrap();
    fs::write(
        root.join("tool.ts"),
        "export function greet(name: string) { return name; }\n",
    )
    .unwrap();

    let (report, coverage) = scan(root);
    assert!(
        report.targets.len() >= 4,
        "expected MCP + LangChain + VercelAi + CursorRules targets, got {:?}",
        report
            .targets
            .iter()
            .map(|t| t.framework)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        coverage.load_work.walks, 1,
        "expected a single workspace walk"
    );
    assert_eq!(
        coverage.load_work.parser_runs, 2,
        "expected each unique code file to be parsed once across all matching adapters"
    );
    #[cfg(all(feature = "python", feature = "typescript"))]
    {
        assert_eq!(coverage.parser.parsed, 2);
        assert_eq!(coverage.gaps().count(), 0, "{coverage:?}");
    }
    #[cfg(not(all(feature = "python", feature = "typescript")))]
    {
        assert_eq!(coverage.parser.parsed + coverage.parser.partial, 2);
    }
}

#[test]
fn non_mcp_adapters_report_unsupported_and_out_of_language_code_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("pyproject.toml"),
        "[project]\nname = \"crew\"\ndependencies = [\"crewai==0.50.0\"]\n",
    )
    .unwrap();
    fs::write(root.join("agent.py"), "def run():\n    return 'ok'\n").unwrap();
    fs::write(root.join("helper.rs"), "pub fn helper() -> u8 { 1 }\n").unwrap();
    fs::write(root.join("extra.ts"), "export const x = 1;\n").unwrap();

    let (report, coverage) = scan(root);
    assert_eq!(report.targets.len(), 1);
    assert_eq!(report.targets[0].framework, Framework::CrewAi);
    assert!(
        coverage.gaps().any(|gap| {
            gap.path == "helper.rs" && gap.reason == DetailedCoverageReason::ParserUnsupported
        }),
        "expected helper.rs parser_unsupported gap: {coverage:?}"
    );
    assert!(
        coverage.gaps().any(|gap| {
            gap.path == "extra.ts" && gap.reason == DetailedCoverageReason::ParserUnsupported
        }),
        "expected extra.ts deferred unanalyzed gap: {coverage:?}"
    );
}

#[test]
fn malformed_openapi_and_tools_json_are_reported_as_parser_failed() {
    let gpt_dir = tempfile::tempdir().unwrap();
    fs::write(gpt_dir.path().join("ai-plugin.json"), r#"{"name":"demo"}"#).unwrap();
    fs::write(gpt_dir.path().join("openapi.json"), "{invalid openapi").unwrap();
    let (_, gpt_coverage) = scan(gpt_dir.path());
    assert!(
        gpt_coverage.gaps().any(|gap| {
            gap.path == "openapi.json" && gap.reason == DetailedCoverageReason::ParserFailed
        }),
        "expected openapi.json parser_failed gap: {gpt_coverage:?}"
    );

    let mcp_dir = tempfile::tempdir().unwrap();
    fs::write(mcp_dir.path().join("mcp.json"), "{}").unwrap();
    fs::write(mcp_dir.path().join("tools.json"), "{invalid tools").unwrap();
    let (_, mcp_coverage) = scan(mcp_dir.path());
    assert!(
        mcp_coverage.gaps().any(|gap| {
            gap.path == "tools.json" && gap.reason == DetailedCoverageReason::ParserFailed
        }),
        "expected tools.json parser_failed gap: {mcp_coverage:?}"
    );
}

#[test]
fn gpt_actions_reports_second_malformed_openapi_spec_and_blocks_strict_coverage() {
    let gpt_dir = tempfile::tempdir().unwrap();
    fs::write(gpt_dir.path().join("ai-plugin.json"), r#"{"name":"demo"}"#).unwrap();
    fs::write(
        gpt_dir.path().join("openapi.json"),
        r#"{"openapi":"3.1.0","info":{"title":"Demo","version":"1.0"},"paths":{}}"#,
    )
    .unwrap();
    fs::write(
        gpt_dir.path().join("openapi.yaml"),
        "openapi: [unterminated",
    )
    .unwrap();

    let outcome = agentshield::ScanRequest::new(gpt_dir.path())
        .collect_inventory(true)
        .run()
        .expect("scan should return outcome with coverage gap");
    assert!(
        outcome.coverage.gaps().any(|gap| {
            gap.path == "openapi.yaml" && gap.reason == DetailedCoverageReason::ParserFailed
        }),
        "expected secondary openapi.yaml parser_failed gap: {:?}",
        outcome.coverage
    );
    assert!(
        outcome.ensure_complete_coverage().is_err(),
        "strict coverage must reject secondary malformed openapi.yaml"
    );
    let inventory = outcome.inventory.expect("inventory collected");
    assert!(
        inventory.iter().any(|entry| {
            entry.path == "openapi.json"
                && entry.outcome == agentshield::coverage::ParserOutcome::Parsed
        }),
        "valid openapi.json should be recorded as parsed in inventory: {inventory:?}"
    );
    assert!(
        inventory.iter().any(|entry| {
            entry.path == "openapi.yaml"
                && entry.outcome == agentshield::coverage::ParserOutcome::Failed
        }),
        "invalid openapi.yaml should be recorded as failed in inventory: {inventory:?}"
    );
}

#[test]
fn gpt_actions_rejects_null_openapi_broken_json_tool_and_single_quoted_yaml_with_mcp() {
    // 1. Null swagger.yaml and broken-JSON functions.json must be ParserFailed, not Parsed.
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("ai-plugin.json"), r#"{"name":"demo"}"#).unwrap();
    fs::write(
        dir.path().join("openapi.json"),
        r#"{"openapi":"3.1.0","info":{"title":"Demo","version":"1.0"},"paths":{}}"#,
    )
    .unwrap();
    fs::write(dir.path().join("swagger.yaml"), "null\n").unwrap();
    fs::write(dir.path().join("functions.json"), "not valid json").unwrap();

    let outcome = agentshield::ScanRequest::new(dir.path()).run().unwrap();
    assert!(outcome.ensure_complete_coverage().is_err());
    for bad in ["swagger.yaml", "functions.json"] {
        assert!(
            outcome.coverage.gaps().any(|gap| {
                gap.path == bad && gap.reason == DetailedCoverageReason::ParserFailed
            }),
            "expected {bad} parser_failed gap: {:?}",
            outcome.coverage
        );
    }

    // 2. Mixed MCP + single-quoted YAML OpenAPI + malformed swagger.json must detect GPT Actions.
    let mixed = tempfile::tempdir().unwrap();
    fs::write(mixed.path().join("mcp.json"), "{}").unwrap();
    fs::write(
        mixed.path().join("openapi.yaml"),
        "'openapi': '3.0.3'\ninfo:\n  title: Demo\n  version: '1.0'\npaths: {}\n",
    )
    .unwrap();
    fs::write(mixed.path().join("swagger.json"), "{broken").unwrap();

    let mixed_outcome = agentshield::ScanRequest::new(mixed.path())
        .collect_inventory(true)
        .run()
        .unwrap();
    assert!(mixed_outcome.ensure_complete_coverage().is_err());
    assert!(
        mixed_outcome.coverage.gaps().any(|gap| {
            gap.path == "swagger.json" && gap.reason == DetailedCoverageReason::ParserFailed
        }),
        "expected swagger.json parser_failed gap in mixed MCP+GPT repo: {:?}",
        mixed_outcome.coverage
    );

    // 3. Mixed MCP + `openapi.json` containing only `null` must still detect GPT Actions
    //    and fail strict coverage instead of being skipped silently (R3-07).
    let mixed_null = tempfile::tempdir().unwrap();
    fs::write(mixed_null.path().join("mcp.json"), "{}").unwrap();
    fs::write(mixed_null.path().join("openapi.json"), "null\n").unwrap();
    let mixed_null_outcome = agentshield::ScanRequest::new(mixed_null.path())
        .run()
        .unwrap();
    assert!(mixed_null_outcome.ensure_complete_coverage().is_err());
    assert!(
        mixed_null_outcome.coverage.gaps().any(|gap| {
            gap.path == "openapi.json" && gap.reason == DetailedCoverageReason::ParserFailed
        }),
        "expected openapi.json=null parser_failed gap in mixed MCP repo: {:?}",
        mixed_null_outcome.coverage
    );

    // 4. Structurally invalid OpenAPI object (`{"openapi": null, "paths": []}`) must be ParserFailed (R3-07).
    let bad_schema = tempfile::tempdir().unwrap();
    fs::write(bad_schema.path().join("mcp.json"), "{}").unwrap();
    fs::write(
        bad_schema.path().join("openapi.json"),
        r#"{"openapi": null, "paths": []}"#,
    )
    .unwrap();
    let bad_schema_outcome = agentshield::ScanRequest::new(bad_schema.path())
        .run()
        .unwrap();
    assert!(bad_schema_outcome.ensure_complete_coverage().is_err());
    assert!(
        bad_schema_outcome.coverage.gaps().any(|gap| {
            gap.path == "openapi.json" && gap.reason == DetailedCoverageReason::ParserFailed
        }),
        "expected invalid openapi schema object parser_failed gap: {:?}",
        bad_schema_outcome.coverage
    );

    // 5. Versionless `{"paths": {}}` must be ParserFailed while unquoted YAML `swagger: 2.0`
    //    and OpenAPI 3.1 `components`-only documents must be Parsed (R4-M5).
    let versionless = tempfile::tempdir().unwrap();
    fs::write(versionless.path().join("openapi.json"), r#"{"paths": {}}"#).unwrap();
    let versionless_outcome = agentshield::ScanRequest::new(versionless.path())
        .run()
        .unwrap();
    assert!(versionless_outcome.ensure_complete_coverage().is_err());
    assert!(
        versionless_outcome.coverage.gaps().any(|gap| {
            gap.path == "openapi.json" && gap.reason == DetailedCoverageReason::ParserFailed
        }),
        "expected versionless openapi.json parser_failed gap: {:?}",
        versionless_outcome.coverage
    );

    let valid_variants = tempfile::tempdir().unwrap();
    fs::write(
        valid_variants.path().join("swagger.yaml"),
        "swagger: 2.0\ninfo:\n  title: Legacy\n  version: '1.0'\npaths: {}\n",
    )
    .unwrap();
    fs::write(
        valid_variants.path().join("openapi.json"),
        r#"{"openapi":"3.1.0","info":{"title":"Shared","version":"1.0"},"components":{}}"#,
    )
    .unwrap();
    let valid_outcome = agentshield::ScanRequest::new(valid_variants.path())
        .run()
        .unwrap();
    assert!(
        valid_outcome.ensure_complete_coverage().is_ok(),
        "expected unquoted swagger: 2.0 and OpenAPI 3.1 components-only specs to pass: {:?}",
        valid_outcome.coverage
    );
}
