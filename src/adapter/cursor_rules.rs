//! Cursor Rules adapter.
//!
//! Detects Cursor IDE configuration files and loads them into the unified IR.
//!
//! Supported files:
//! - `.cursorrules` — project-level rules file (plain text)
//! - `.cursor/mcp.json` — MCP server definitions used by Cursor

use std::path::Path;

use crate::config::ScanPathFilter;
use crate::coverage::ParserOutcome;
use crate::error::Result;
use crate::ir::execution_surface::ExecutionSurface;
use crate::ir::taint_builder::build_data_surface;
use crate::ir::tool_surface::ToolSurface;
use crate::ir::*;

use super::mcp_config::{McpServerConfigEntry, emit_mcp_server_surface};
use super::walk::{
    CheckedDir, DetectionRoot, read_source_file, record_unanalyzed_code, source_walker_for,
};
use super::workspace::WorkspaceSnapshot;

/// Cursor Rules adapter.
///
/// Detects Cursor IDE configuration by looking for:
/// - `.cursorrules` (project-level rules file)
/// - `.cursor/mcp.json` (Cursor MCP server config)
pub struct CursorRulesAdapter;

impl super::Adapter for CursorRulesAdapter {
    fn framework(&self) -> Framework {
        Framework::CursorRules
    }

    fn detect(&self, root: &Path) -> bool {
        self.detect_with_filter(root, &ScanPathFilter::for_ignore_tests(false))
    }

    fn detect_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> bool {
        DetectionRoot::open(root, filter).is_some_and(|directory| self.detect_in(&directory))
    }

    fn load(&self, root: &Path, ignore_tests: bool) -> Result<Vec<ScanTarget>> {
        let filter = ScanPathFilter::for_ignore_tests(ignore_tests);
        self.load_with_filter(root, &filter)
    }

    fn load_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> Result<Vec<ScanTarget>> {
        let directory = CheckedDir::open(root)?;
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "cursor-project".into());

        let mut tools: Vec<ToolSurface> = Vec::new();
        let mut execution = ExecutionSurface::default();
        let mut source_files: Vec<SourceFile> = Vec::new();

        // Load .cursorrules as a plain-text source file (no structured parsing needed)
        let cursorrules_path = root.join(".cursorrules");
        if filter.allows_path(root, &cursorrules_path) {
            if let Some(sf) = read_source_file(
                &directory,
                &cursorrules_path,
                Language::Markdown,
                filter.coverage(),
                true,
            ) {
                source_files.push(sf);
            }
        }

        // Load .cursor/mcp.json — MCP server definitions (read once for IR + source_files)
        let mcp_json_path = root.join(".cursor").join("mcp.json");
        if filter.allows_path(root, &mcp_json_path) {
            if let Some(sf) = read_source_file(
                &directory,
                &mcp_json_path,
                Language::Json,
                filter.coverage(),
                true,
            ) {
                match serde_json::from_str::<serde_json::Value>(&sf.content) {
                    Ok(value) => {
                        parse_mcp_servers(&value, &mcp_json_path, &mut tools, &mut execution);
                    }
                    Err(error) => {
                        // The servers in this file were not analyzed. Do not
                        // let that look like a project with no servers.
                        filter.coverage().record_parser(
                            &mcp_json_path,
                            "JSON",
                            ParserOutcome::Failed,
                            Some(format!("invalid JSON: {error}")),
                        );
                    }
                }
                source_files.push(sf);
            }
        }

        // This adapter reads only the two files above. Code elsewhere in the
        // project is not analyzed here, so report it rather than hide it.
        for entry in source_walker_for(&directory, directory.path(), filter) {
            record_unanalyzed_code(filter.coverage(), entry.path(), "Cursor Rules");
        }

        let dependencies = super::mcp::parse_dependencies(root, filter);
        let provenance = super::mcp::parse_provenance(root, filter);
        let data = build_data_surface(&tools, &execution);

        Ok(vec![ScanTarget {
            name,
            framework: Framework::CursorRules,
            root_path: root.to_path_buf(),
            tools,
            execution,
            data,
            dependencies,
            provenance,
            source_files,
        }])
    }
}

impl CursorRulesAdapter {
    pub(super) fn detect_in(&self, directory: &DetectionRoot<'_>) -> bool {
        let root = directory.path();
        directory.is_file(&root.join(".cursorrules"))
            || directory.is_file(&root.join(".cursor").join("mcp.json"))
    }

    pub(super) fn load_with_workspace(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        workspace: &mut WorkspaceSnapshot,
    ) -> Result<Vec<ScanTarget>> {
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "cursor-project".into());

        let mut tools: Vec<ToolSurface> = Vec::new();
        let mut execution = ExecutionSurface::default();
        let mut source_files: Vec<SourceFile> = Vec::new();

        let cursorrules_path = root.join(".cursorrules");
        if filter.allows_path(root, &cursorrules_path)
            && let Some(sf) = workspace.read_source_cached(
                &cursorrules_path,
                Language::Markdown,
                filter.coverage(),
                true,
            )
        {
            source_files.push(sf);
        }

        let mcp_json_path = root.join(".cursor").join("mcp.json");
        if filter.allows_path(root, &mcp_json_path)
            && let Some(sf) = workspace.read_source_cached(
                &mcp_json_path,
                Language::Json,
                filter.coverage(),
                true,
            )
        {
            match serde_json::from_str::<serde_json::Value>(&sf.content) {
                Ok(value) => {
                    parse_mcp_servers(&value, &mcp_json_path, &mut tools, &mut execution);
                }
                Err(error) => {
                    filter.coverage().record_parser(
                        &mcp_json_path,
                        "JSON",
                        ParserOutcome::Failed,
                        Some(format!("invalid JSON: {error}")),
                    );
                }
            }
            source_files.push(sf);
        }

        for path in workspace.entries(filter) {
            record_unanalyzed_code(filter.coverage(), path, "Cursor Rules");
        }

        let dependencies =
            super::mcp::dependencies::parse_dependency_surface(root, filter, workspace);
        let provenance =
            super::mcp::provenance::parse_provenance_with_inventory(root, filter, workspace);
        let data = build_data_surface(&tools, &execution);

        Ok(vec![ScanTarget {
            name,
            framework: Framework::CursorRules,
            root_path: root.to_path_buf(),
            tools,
            execution,
            data,
            dependencies,
            provenance,
            source_files,
        }])
    }
}

/// Parse `mcpServers` entries from `.cursor/mcp.json`.
///
/// Each server entry becomes a `ToolSurface` (the server exposes tools to the agent)
/// and optional `CommandInvocation` / `NetworkOperation` / `EnvAccess` entries
/// emitted through the shared MCP server surface emitter.
fn parse_mcp_servers(
    value: &serde_json::Value,
    mcp_path: &Path,
    tools: &mut Vec<ToolSurface>,
    execution: &mut ExecutionSurface,
) {
    let servers = match value.get("mcpServers").and_then(|v| v.as_object()) {
        Some(s) => s,
        None => return,
    };

    for (server_name, server_cfg) in servers {
        let command = server_cfg
            .get("command")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let args: Vec<String> = server_cfg
            .get("args")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|a| a.as_str())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        let url = server_cfg
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let env_vars: Vec<String> = server_cfg
            .get("env")
            .and_then(|v| v.as_object())
            .map(|env_map| env_map.keys().cloned().collect())
            .unwrap_or_default();

        let headers: Vec<String> = server_cfg
            .get("headers")
            .and_then(|v| v.as_object())
            .map(|hdr_map| hdr_map.keys().cloned().collect())
            .unwrap_or_default();

        let location = SourceLocation {
            file: mcp_path.to_path_buf(),
            line: 1,
            column: 0,
            end_line: None,
            end_column: None,
        };

        emit_mcp_server_surface(
            McpServerConfigEntry {
                name: server_name.clone(),
                client_label: "Cursor",
                command,
                args,
                url,
                network_function: "cursor.mcp.http",
                env_vars,
                headers,
                location,
            },
            tools,
            execution,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::Adapter;
    use std::path::PathBuf;

    fn fixture_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cursor_rules")
    }

    #[test]
    fn test_detect_cursor_rules() {
        let dir = fixture_dir();
        let adapter = CursorRulesAdapter;
        assert!(
            adapter.detect(&dir),
            "should detect Cursor Rules fixture via .cursorrules or .cursor/mcp.json"
        );
    }

    #[test]
    fn test_detect_non_cursor_project() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/mcp_servers/safe_calculator");
        let adapter = CursorRulesAdapter;
        assert!(
            !adapter.detect(&dir),
            "should not detect Cursor Rules in an MCP calculator fixture"
        );
    }

    #[test]
    fn test_load_cursor_rules_framework() {
        let dir = fixture_dir();
        let adapter = CursorRulesAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].framework, Framework::CursorRules);
    }

    #[test]
    fn test_load_cursor_rules_mcp_servers_as_tools() {
        let dir = fixture_dir();
        let adapter = CursorRulesAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        // Fixture .cursor/mcp.json has 2 servers: filesystem and github
        assert_eq!(
            target.tools.len(),
            2,
            "expected 2 tool entries (one per MCP server), got {}",
            target.tools.len()
        );

        let tool_names: Vec<&str> = target.tools.iter().map(|t| t.name.as_str()).collect();
        assert!(
            tool_names.contains(&"filesystem"),
            "expected 'filesystem' server tool"
        );
        assert!(
            tool_names.contains(&"github"),
            "expected 'github' server tool"
        );
    }

    #[test]
    fn test_load_cursor_rules_command_invocations() {
        let dir = fixture_dir();
        let adapter = CursorRulesAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        // Both servers use `npx` as command
        assert!(
            !target.execution.commands.is_empty(),
            "expected command invocations from MCP server configs"
        );

        let uses_npx = target
            .execution
            .commands
            .iter()
            .any(|c| c.function == "npx");
        assert!(uses_npx, "expected 'npx' command from MCP server config");
    }

    #[test]
    fn test_load_cursor_rules_env_accesses() {
        let dir = fixture_dir();
        let adapter = CursorRulesAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        // github server has GITHUB_PERSONAL_ACCESS_TOKEN env var
        assert!(
            !target.execution.env_accesses.is_empty(),
            "expected env accesses from github MCP server env map"
        );

        let has_pat = target.execution.env_accesses.iter().any(|e| {
            matches!(&e.var_name, ArgumentSource::Literal(n) if n.contains("GITHUB_PERSONAL_ACCESS_TOKEN"))
        });
        assert!(has_pat, "expected GITHUB_PERSONAL_ACCESS_TOKEN env access");

        // PAT should be flagged as sensitive
        let pat_entry = target.execution.env_accesses.iter().find(|e| {
            matches!(&e.var_name, ArgumentSource::Literal(n) if n.contains("GITHUB_PERSONAL_ACCESS_TOKEN"))
        });
        assert!(
            pat_entry.map(|e| e.is_sensitive).unwrap_or(false),
            "GITHUB_PERSONAL_ACCESS_TOKEN should be marked sensitive"
        );
    }

    #[test]
    fn test_load_cursor_rules_source_files() {
        let dir = fixture_dir();
        let adapter = CursorRulesAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        assert!(
            !target.source_files.is_empty(),
            "expected source files from cursor fixture"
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
            file_names.contains(&".cursorrules".to_string()),
            "expected .cursorrules in source files"
        );
        assert!(
            file_names.contains(&"mcp.json".to_string()),
            "expected mcp.json in source files"
        );
    }

    #[test]
    fn loads_cursorrules_above_one_mib_into_source_files() {
        let dir = tempfile::tempdir().unwrap();
        let size = 1_200_000usize;
        let payload = "a".repeat(size);
        std::fs::write(dir.path().join(".cursorrules"), payload).unwrap();

        let filter = ScanPathFilter::for_ignore_tests(false);
        let targets = CursorRulesAdapter
            .load_with_filter(dir.path(), &filter)
            .unwrap();
        let source_files = &targets[0].source_files;
        assert_eq!(source_files.len(), 1);
        assert!(source_files[0].path.ends_with(".cursorrules"));
        assert_eq!(source_files[0].size_bytes, size as u64);
        assert!(filter.coverage().snapshot(dir.path()).skipped.is_empty());
    }

    #[test]
    fn records_truncation_for_oversized_cursor_files() {
        let dir = tempfile::tempdir().unwrap();
        let oversized_len = crate::adapter::walk::MAX_SOURCE_FILE_BYTES as usize + 64;
        std::fs::write(dir.path().join(".cursorrules"), "x".repeat(oversized_len)).unwrap();
        std::fs::create_dir_all(dir.path().join(".cursor")).unwrap();
        let mcp_prefix = r#"{"mcpServers":{"fs":{"command":"npx","args":["fs"]}}}"#;
        let mut mcp_bytes = mcp_prefix.to_string();
        mcp_bytes.push_str(&" ".repeat(oversized_len - mcp_prefix.len()));
        std::fs::write(dir.path().join(".cursor/mcp.json"), mcp_bytes).unwrap();

        let filter = ScanPathFilter::for_ignore_tests(false);
        let targets = CursorRulesAdapter
            .load_with_filter(dir.path(), &filter)
            .unwrap();
        assert_eq!(targets[0].source_files.len(), 2);

        let coverage = filter.coverage().snapshot(dir.path());
        let truncated_paths: Vec<&str> = coverage
            .skipped
            .iter()
            .filter(|entry| entry.reason == crate::coverage::CoverageReason::Truncated)
            .map(|entry| entry.path.as_str())
            .collect();
        assert!(truncated_paths.contains(&".cursorrules"));
        assert!(truncated_paths.contains(&".cursor/mcp.json"));
    }

    #[test]
    fn shared_mcp_emitter_handles_cursor_http_url_headers_and_interpolation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".cursor")).unwrap();
        std::fs::write(
            dir.path().join(".cursor/mcp.json"),
            r#"{
              "mcpServers": {
                "remote": {
                  "url": "https://${MCP_HOST}/sse",
                  "headers": {
                    "Authorization": "Bearer ${API_TOKEN}"
                  }
                },
                "local": {
                  "command": "npx",
                  "args": ["-y", "${PKG_NAME}"]
                }
              }
            }"#,
        )
        .unwrap();

        let targets = CursorRulesAdapter.load(dir.path(), false).unwrap();
        let target = &targets[0];
        assert_eq!(target.tools.len(), 2);
        assert_eq!(target.execution.network_operations.len(), 1);
        assert_eq!(
            target.execution.network_operations[0].url_arg,
            ArgumentSource::Interpolated
        );
        assert_eq!(target.execution.commands.len(), 1);
        assert_eq!(
            target.execution.commands[0].command_arg,
            ArgumentSource::Interpolated
        );
        assert!(target.execution.env_accesses.iter().any(|env| {
            env.is_sensitive
                && matches!(&env.var_name, ArgumentSource::Literal(name) if name == "header:Authorization")
        }));
    }
}
