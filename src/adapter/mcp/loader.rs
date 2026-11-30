use std::path::{Path, PathBuf};

use crate::analysis::AnalysisBundle;
use crate::analysis::composite_flow::{SourceUnit, ToolFlowInput, build_composite_flow_candidates};
use crate::analysis::cross_file::apply_cross_file_sanitization;
use crate::config::ScanPathFilter;
use crate::error::Result;
use crate::ir::capability::{
    project_declared_description, project_declared_permissions, project_observed_execution,
};
use crate::ir::execution_surface::ExecutionSurface;
use crate::ir::taint_builder::build_data_surface;
use crate::ir::*;
use crate::parser;

use super::binding::bind_mcp_tool_operations;
use super::dependencies::{parse_dependencies, parse_dependencies_with_inventory};
use super::filter::is_test_file_in;
use super::provenance::{parse_provenance, parse_provenance_with_inventory};
use super::tools::{
    dedupe_tools_by_name, extract_mcp_tool_declarations_from_source, extract_mcp_tools_from_source,
};
use crate::adapter::inventory::{FileInventory, InventoryStats};
use crate::adapter::walk::source_walker;

pub(crate) struct ToolDeclForComposite {
    pub(crate) tool_name: String,
    pub(crate) handler_location: Option<SourceLocation>,
}

pub(crate) fn load_mcp_analysis(
    root: &Path,
    filter: &ScanPathFilter,
) -> Result<Vec<AnalysisBundle>> {
    let (target, composite_tools) = load_mcp_target(root, filter)?;

    let source_for_composite = target
        .source_files
        .iter()
        .filter_map(|source_file| match source_file.language {
            Language::TypeScript | Language::JavaScript => Some(SourceUnit {
                path: &source_file.path,
                content: &source_file.content,
            }),
            _ => None,
        })
        .collect::<Vec<_>>();

    let mut tool_flow_inputs = Vec::new();
    for tool in &composite_tools {
        let Some(location) = &tool.handler_location else {
            continue;
        };
        tool_flow_inputs.push(ToolFlowInput {
            tool_name: tool.tool_name.clone(),
            handler: location.clone(),
        });
    }

    let composite_flows = build_composite_flow_candidates(&tool_flow_inputs, &source_for_composite);

    Ok(vec![AnalysisBundle {
        target,
        composite_flows,
    }])
}

/// Load and construct the single [`ScanTarget`] for a given MCP server root.
///
/// Returns `Result<(ScanTarget, Vec<ToolDeclForComposite>)>` — exactly one target
/// per root directory. The call site in `impl Adapter` wraps it as
/// `load_mcp_target(root, filter).map(|(target, _)| vec![target])`.
///
/// This is intentionally a single-target function: MCP server roots are
/// self-contained units. Do not refactor back to returning `Vec<(ScanTarget, _)>`.
pub(crate) fn load_mcp_target(
    root: &Path,
    filter: &ScanPathFilter,
) -> Result<(ScanTarget, Vec<ToolDeclForComposite>)> {
    let (target, composite_tools, _stats) = load_mcp_target_with_stats(root, filter)?;
    Ok((target, composite_tools))
}

fn load_mcp_target_with_stats(
    root: &Path,
    filter: &ScanPathFilter,
) -> Result<(ScanTarget, Vec<ToolDeclForComposite>, InventoryStats)> {
    let metadata_root = crate::adapter::mcp_metadata::metadata_root_for_scan(root)
        .unwrap_or_else(|| root.to_path_buf());
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "mcp-server".into());

    let mut execution = ExecutionSurface::default();
    let mut tool_declarations = Vec::new();
    let mut python_tools = Vec::new();
    let mut handler_references = std::collections::HashSet::new();

    // Collect source files once via shared inventory
    let mut inventory = FileInventory::collect(root, filter);
    for source_file in inventory.source_files() {
        match source_file.language {
            Language::TypeScript | Language::JavaScript => {
                tool_declarations.extend(extract_mcp_tool_declarations_from_source(
                    &source_file.path,
                    &source_file.content,
                ));
                handler_references.extend(super::tools::extract_mcp_handler_references(
                    &source_file.content,
                ));
            }
            Language::Python => {
                python_tools.extend(extract_mcp_tools_from_source(
                    &source_file.path,
                    &source_file.content,
                ));
            }
            _ => {}
        }
    }

    // Phase 1: Parse each source file, collecting results for cross-file analysis.
    let mut parsed_files: Vec<(PathBuf, parser::ParsedFile)> = Vec::new();
    for sf in inventory.source_files() {
        if let Some(parser) = parser::parser_for_language(sf.language) {
            if let Ok(parsed) = parser.parse_file(&sf.path, &sf.content) {
                parsed_files.push((sf.path.clone(), parsed));
            }
        }
    }

    // Functions referenced by `server.tool(...)` registrations are invoked by
    // the agent, so cross-file analysis must not treat internal calls as their
    // only input.
    crate::adapter::entry_points::mark_referenced_functions(&handler_references, &mut parsed_files);
    // Handlers declared through framework APIs (`mcp.add_tool(fn)`,
    // `mcp.tool()(fn)`, tool classes) are entry points for the same reason.
    crate::adapter::entry_points::mark_framework_entry_points(
        inventory.source_files(),
        &mut parsed_files,
    );

    // Phase 2: Cross-file sanitizer-aware analysis — downgrade operations
    // in functions that are only called with sanitized arguments.
    apply_cross_file_sanitization(&mut parsed_files);

    let operation_bindings = bind_mcp_tool_operations(&tool_declarations, &parsed_files);
    debug_assert_eq!(operation_bindings.len(), tool_declarations.len());
    debug_assert!(
        operation_bindings
            .iter()
            .all(super::binding::McpToolOperationBinding::is_consistent)
    );

    let mut tool_decls_for_composite = Vec::with_capacity(tool_declarations.len());
    let mut tools = python_tools;
    tools.reserve(tool_declarations.len());

    for (declaration, binding) in tool_declarations.into_iter().zip(operation_bindings) {
        let mut tool = declaration.tool;
        if binding.handler_resolved {
            project_observed_execution(&mut tool, &binding.execution);
        }
        tool.capability_observation_complete = binding.observation_complete;
        tool_decls_for_composite.push(ToolDeclForComposite {
            tool_name: tool.name.clone(),
            handler_location: binding.handler_location.clone(),
        });
        tools.push(tool);
    }

    // Phase 3: Merge parsed results into execution surface.
    for (_, mut parsed) in parsed_files {
        execution.commands.append(&mut parsed.commands);
        execution
            .file_operations
            .append(&mut parsed.file_operations);
        execution
            .network_operations
            .append(&mut parsed.network_operations);
        execution.env_accesses.append(&mut parsed.env_accesses);
        execution.dynamic_exec.append(&mut parsed.dynamic_exec);
    }

    // Parse tool definitions from JSON if available
    let tools_json = root.join("tools.json");
    if tools_json.exists() && filter.allows_path(root, &tools_json) {
        if let Some(content) = inventory.read_text(&tools_json, filter) {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(content) {
                tools.extend(parser::json_schema::parse_tools_from_json(&value));
                tools = dedupe_tools_by_name(tools);
            }
        }
    }
    for tool in &mut tools {
        project_declared_permissions(tool);
        project_declared_description(tool);
    }

    let (dependencies, provenance) =
        if crate::adapter::mcp_metadata::same_path(root, &metadata_root) {
            (
                parse_dependencies_with_inventory(root, filter, &mut inventory),
                parse_provenance_with_inventory(root, filter, &mut inventory),
            )
        } else {
            (
                parse_dependencies(&metadata_root, filter),
                parse_provenance(&metadata_root, filter),
            )
        };

    let stats = {
        #[cfg(test)]
        {
            inventory.stats()
        }
        #[cfg(not(test))]
        {
            InventoryStats::default()
        }
    };
    let source_files = inventory.into_source_files();
    let data = build_data_surface(&tools, &execution);

    let target = ScanTarget {
        name,
        framework: Framework::Mcp,
        root_path: metadata_root,
        tools,
        execution,
        data,
        dependencies,
        provenance,
        source_files,
    };

    Ok((target, tool_decls_for_composite, stats))
}

pub(crate) fn has_recursive_python_import(root: &Path, needles: &[&str]) -> bool {
    for entry in source_walker(root).flatten() {
        let path = entry.path();
        if !path.is_file()
            || path.extension().and_then(|ext| ext.to_str()) != Some("py")
            || is_test_file_in(root, path)
        {
            continue;
        }

        if crate::adapter::read_file_capped_for_detect(path)
            .is_some_and(|content| needles.iter().any(|needle| content.contains(needle)))
        {
            return true;
        }
    }

    false
}

pub(crate) fn collect_source_files_with_filter(
    root: &Path,
    filter: &ScanPathFilter,
    files: &mut Vec<SourceFile>,
) -> Result<()> {
    files.extend(FileInventory::collect(root, filter).into_source_files());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_loader_reuses_single_file_inventory_without_rereading_manifests() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"demo","author":"Alice","license":"MIT","dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"packages":{"node_modules/foo":{"version":"1.0.0","integrity":"sha512-abc"}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pyproject.toml"),
            "[project]\nname = \"demo\"\nlicense = \"Apache-2.0\"\nauthors = [{name = \"Bob\"}]\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("requirements.txt"), "requests==2.32.3\n").unwrap();
        std::fs::write(
            dir.path().join("tools.json"),
            r#"[{"name":"json_tool","description":"From JSON"}]"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("server.ts"),
            r#"import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "demo", version: "1.0.0" });
server.tool("ts_tool", "TS tool", {}, async () => ({ content: [] }));
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("server.py"),
            r#"from mcp.server.fastmcp import FastMCP
mcp = FastMCP("demo")
@mcp.tool()
def py_tool(x: str) -> str:
    return x
"#,
        )
        .unwrap();

        let filter = ScanPathFilter::for_ignore_tests(false);
        let (target, _, stats) = load_mcp_target_with_stats(dir.path(), &filter).unwrap();

        assert_eq!(stats.walks, 1);
        assert_eq!(stats.disk_reads, 7);
        assert!(stats.cache_hits >= 5, "stats: {stats:?}");
        assert!(target.tools.iter().any(|t| t.name == "ts_tool"));
        assert!(target.tools.iter().any(|t| t.name == "py_tool"));
        assert!(target.tools.iter().any(|t| t.name == "json_tool"));
        assert!(target.dependencies.lockfile.is_some());
        assert_eq!(target.dependencies.dependencies.len(), 2);
        assert_eq!(target.provenance.author.as_deref(), Some("Bob"));
        assert_eq!(target.provenance.license.as_deref(), Some("Apache-2.0"));
        assert_eq!(target.source_files.len(), 6);
    }
}
