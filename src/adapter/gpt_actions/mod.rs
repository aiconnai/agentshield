//! GPT Actions adapter.
//!
//! Detects OpenAPI specs used by ChatGPT custom actions (GPTs / plugin manifests)
//! and loads each path+method combination as a `ToolSurface`. Server URLs are
//! emitted as `NetworkOperation` entries so SSRF detectors can evaluate them.

pub mod auth;
pub mod endpoints;
pub mod openapi;

use std::path::Path;

use crate::config::ScanPathFilter;
use crate::coverage::ParserOutcome;
use crate::error::Result;
use crate::ir::execution_surface::ExecutionSurface;
use crate::ir::taint_builder::build_data_surface;
use crate::ir::tool_surface::ToolSurface;
use crate::ir::*;

use super::walk::{CheckedDir, DetectionRoot, record_unanalyzed_code, source_walker_for};
use super::workspace::WorkspaceSnapshot;

pub(crate) use endpoints::{extract_openai_tools_json, extract_path_tools, extract_server_urls};
use openapi::{
    OPENAI_TOOL_FILENAMES, OPENAPI_FILENAMES, collect_spec_source_files, has_plugin_manifest,
    parse_openapi_content,
};

/// GPT Actions and OpenAI Tools adapter.
///
/// Detects OpenAPI specs and OpenAI tool/function schemas by looking for:
/// - `ai-plugin.json` (legacy ChatGPT plugin manifest)
/// - `.well-known/ai-plugin.json`
/// - `openapi.json` / `openapi.yaml` / `swagger.json` / `swagger.yaml`
/// - `tools.json` / `functions.json` / `assistant.json`
/// - `actions.json`
pub struct GptActionsAdapter;

impl super::Adapter for GptActionsAdapter {
    fn framework(&self) -> Framework {
        Framework::GptActions
    }

    fn detect(&self, root: &Path) -> bool {
        self.detect_with_filter(root, &ScanPathFilter::for_ignore_tests(false))
    }

    fn detect_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> bool {
        let Some(directory) = DetectionRoot::open(root, filter) else {
            return false;
        };
        // Legacy plugin manifest at root or .well-known/
        if has_plugin_manifest(&directory) {
            return true;
        }

        // OpenAPI / Swagger specs
        for filename in OPENAPI_FILENAMES {
            let path = root.join(filename);
            if let Some(content) = directory.read(&path) {
                if content.contains("x-openai-")
                    || content.contains("x-openai")
                    || content.contains("\"openapi\"")
                    || content.contains("openapi:")
                    || content.contains("\"swagger\"")
                    || content.contains("swagger:")
                {
                    return true;
                }
            }
        }

        // OpenAI tools/functions definitions
        for filename in OPENAI_TOOL_FILENAMES {
            let path = root.join(filename);
            if let Some(content) = directory.read(&path) {
                if content.contains("\"function\"")
                    || content.contains("\"parameters\"")
                    || content.contains("parameters:")
                {
                    return true;
                }
            }
        }

        false
    }

    fn load(&self, root: &Path, ignore_tests: bool) -> Result<Vec<ScanTarget>> {
        let filter = ScanPathFilter::for_ignore_tests(ignore_tests);
        self.load_with_filter(root, &filter)
    }

    fn load_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> Result<Vec<ScanTarget>> {
        let directory = CheckedDir::open(root)?;
        let source_files = collect_spec_source_files(&directory, filter);
        for entry in source_walker_for(&directory, directory.path(), filter) {
            record_unanalyzed_code(filter.coverage(), entry.path(), "GPT Actions");
        }
        let dependencies = super::mcp::parse_dependencies(root, filter);
        let provenance = super::mcp::parse_provenance(root, filter);
        Ok(vec![assemble_gpt_actions_target(
            root,
            source_files,
            dependencies,
            provenance,
            filter,
        )])
    }
}

impl GptActionsAdapter {
    pub(super) fn load_with_workspace(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        workspace: &mut WorkspaceSnapshot,
    ) -> Result<Vec<ScanTarget>> {
        let source_files = collect_spec_source_files(workspace.root(), filter);
        for path in workspace.entries(filter) {
            record_unanalyzed_code(filter.coverage(), path, "GPT Actions");
        }
        let dependencies =
            super::mcp::dependencies::parse_dependency_surface(root, filter, workspace);
        let provenance =
            super::mcp::provenance::parse_provenance_with_inventory(root, filter, workspace);
        Ok(vec![assemble_gpt_actions_target(
            root,
            source_files,
            dependencies,
            provenance,
            filter,
        )])
    }
}

fn assemble_gpt_actions_target(
    root: &Path,
    source_files: Vec<SourceFile>,
    dependencies: DependencySurface,
    provenance: ProvenanceSurface,
    filter: &ScanPathFilter,
) -> ScanTarget {
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "gpt-actions".into());

    let mut tools: Vec<ToolSurface> = Vec::new();
    let mut execution = ExecutionSurface::default();

    // Find the OpenAPI spec (prefer openapi.json, then others) from already-collected source files
    let spec_file = OPENAPI_FILENAMES.iter().find_map(|filename| {
        let candidate = root.join(filename);
        source_files.iter().find(|sf| sf.path == candidate)
    });

    if let Some(sf) = spec_file {
        match parse_openapi_content(&sf.path, &sf.content) {
            Ok(spec) => {
                // Extract server URLs as network operations
                extract_server_urls(&spec, &sf.path, &mut execution);

                // Extract paths as tool surfaces
                extract_path_tools(&spec, &sf.path, &mut tools);

                // Extract security schemes
                auth::extract_security_schemes(&spec, &sf.path, &mut execution);
            }
            Err(error) => {
                filter.coverage().record_parser(
                    &sf.path,
                    "OpenAPI",
                    ParserOutcome::Failed,
                    Some(format!("invalid OpenAPI spec: {error}")),
                );
            }
        }
    }

    // Extract OpenAI function/tool definitions from already-collected source files
    for filename in OPENAI_TOOL_FILENAMES {
        let tool_path = root.join(filename);
        if let Some(sf) = source_files.iter().find(|sf| sf.path == tool_path) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&sf.content) {
                extract_openai_tools_json(&val, &sf.path, &mut tools);
            } else if let Ok(val) = serde_saphyr::from_str::<serde_json::Value>(&sf.content) {
                extract_openai_tools_json(&val, &sf.path, &mut tools);
            } else {
                filter.coverage().record_parser(
                    &sf.path,
                    "JSON",
                    ParserOutcome::Failed,
                    Some("failed to parse OpenAI tool definition manifest".into()),
                );
            }
        }
    }
    let data = build_data_surface(&tools, &execution);

    ScanTarget {
        name,
        framework: Framework::GptActions,
        root_path: root.to_path_buf(),
        tools,
        execution,
        data,
        dependencies,
        provenance,
        source_files,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::Adapter;
    use std::path::PathBuf;

    #[test]
    fn test_extract_openai_tools_json() {
        let schema_json = serde_json::json!([
            {
                "type": "function",
                "function": {
                    "name": "search_database",
                    "description": "Query the database for records",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "query": { "type": "string" }
                        }
                    }
                }
            }
        ]);

        let mut tools = Vec::new();
        extract_openai_tools_json(&schema_json, Path::new("tools.json"), &mut tools);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "search_database");
        assert_eq!(
            tools[0].description.as_deref(),
            Some("Query the database for records")
        );
        assert!(tools[0].input_schema.is_some());
    }

    fn fixture_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gpt_actions")
    }

    #[test]
    fn test_detect_gpt_actions() {
        let dir = fixture_dir();
        let adapter = GptActionsAdapter;
        assert!(
            adapter.detect(&dir),
            "should detect GPT Actions fixture with ai-plugin.json + openapi.json"
        );
    }

    #[test]
    fn test_detect_non_gpt_project() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/mcp_servers/safe_calculator");
        let adapter = GptActionsAdapter;
        assert!(
            !adapter.detect(&dir),
            "should not detect GPT Actions in an MCP calculator fixture"
        );
    }

    #[test]
    fn test_load_gpt_actions_tools() {
        let dir = fixture_dir();
        let adapter = GptActionsAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        assert_eq!(targets.len(), 1);

        let target = &targets[0];
        assert_eq!(target.framework, Framework::GptActions);

        // Fixture has /forecast (GET) and /alerts (GET) = 2 tools
        assert!(
            target.tools.len() >= 2,
            "expected at least 2 tools from openapi.json paths, got {}",
            target.tools.len()
        );

        // Tool names follow "{method}_{path}" format
        let tool_names: Vec<&str> = target.tools.iter().map(|t| t.name.as_str()).collect();
        assert!(
            tool_names.contains(&"get_/forecast"),
            "expected 'get_/forecast' tool"
        );
        assert!(
            tool_names.contains(&"get_/alerts"),
            "expected 'get_/alerts' tool"
        );
    }

    #[test]
    fn test_load_gpt_actions_input_schema() {
        let dir = fixture_dir();
        let adapter = GptActionsAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        // /forecast has parameters: location (required), days (optional)
        let forecast_tool = target
            .tools
            .iter()
            .find(|t| t.name == "get_/forecast")
            .expect("get_/forecast tool not found");

        let schema = forecast_tool
            .input_schema
            .as_ref()
            .expect("input_schema should be present");
        let props = schema
            .get("properties")
            .and_then(|v| v.as_object())
            .expect("properties should be an object");

        assert!(
            props.contains_key("location"),
            "expected 'location' parameter"
        );
        assert!(props.contains_key("days"), "expected 'days' parameter");
    }

    #[test]
    fn test_load_gpt_actions_network_operations() {
        let dir = fixture_dir();
        let adapter = GptActionsAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        // openapi.json has servers: [{ url: "https://api.weather.example.com" }]
        assert!(
            !target.execution.network_operations.is_empty(),
            "expected network operations from servers array"
        );

        let server_url = target
            .execution
            .network_operations
            .iter()
            .find(|op| matches!(&op.url_arg, ArgumentSource::Literal(u) if u.contains("weather.example.com")));
        assert!(
            server_url.is_some(),
            "expected weather.example.com server URL"
        );
    }

    #[test]
    fn test_load_gpt_actions_source_files() {
        let dir = fixture_dir();
        let adapter = GptActionsAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        // Should include openapi.json and ai-plugin.json
        assert!(
            !target.source_files.is_empty(),
            "expected source files from fixture directory"
        );

        let file_names: Vec<String> = target
            .source_files
            .iter()
            .map(|sf| {
                sf.path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();

        assert!(
            file_names.contains(&"openapi.json".to_string()),
            "expected openapi.json in source files"
        );
    }

    #[test]
    fn loads_openapi_spec_above_one_mib_into_tools_and_source_files() {
        let dir = tempfile::tempdir().unwrap();
        let padding = "p".repeat(1_200_000);
        let spec = serde_json::json!({
            "openapi": "3.0.0",
            "info": { "title": "Large Spec", "version": "1.0.0", "description": padding },
            "servers": [{ "url": "https://api.example.com" }],
            "paths": {
                "/status": {
                    "get": { "description": "Check status" }
                }
            }
        });
        std::fs::write(
            dir.path().join("openapi.json"),
            serde_json::to_string(&spec).unwrap(),
        )
        .unwrap();

        let filter = ScanPathFilter::for_ignore_tests(false);
        let targets = GptActionsAdapter
            .load_with_filter(dir.path(), &filter)
            .unwrap();
        let target = &targets[0];
        assert!(target.tools.iter().any(|tool| tool.name == "get_/status"));
        assert!(
            target
                .source_files
                .iter()
                .any(|sf| sf.path.ends_with("openapi.json"))
        );
        assert!(filter.coverage().snapshot(dir.path()).skipped.is_empty());
    }

    #[test]
    fn records_truncation_when_openapi_spec_exceeds_eight_mib_cap() {
        let dir = tempfile::tempdir().unwrap();
        let padding = "p".repeat(crate::adapter::walk::MAX_SOURCE_FILE_BYTES as usize + 64);
        let spec_prefix =
            r#"{"openapi":"3.0.0","info":{"title":"Huge","version":"1.0.0","description":""#;
        let mut raw = String::from(spec_prefix);
        raw.push_str(&padding);
        raw.push_str(r#""},"paths":{}}"#);
        std::fs::write(dir.path().join("openapi.json"), raw).unwrap();

        let filter = ScanPathFilter::for_ignore_tests(false);
        let targets = GptActionsAdapter
            .load_with_filter(dir.path(), &filter)
            .unwrap();
        assert!(
            targets[0]
                .source_files
                .iter()
                .any(|sf| sf.path.ends_with("openapi.json"))
        );

        let coverage = filter.coverage().snapshot(dir.path());
        assert!(coverage.skipped.iter().any(|entry| {
            entry.path == "openapi.json"
                && entry.reason == crate::coverage::CoverageReason::Truncated
        }));
    }
}
