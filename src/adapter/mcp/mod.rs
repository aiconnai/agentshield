pub(crate) mod binding;
pub(crate) mod dependencies;
pub(crate) mod filter;
pub(crate) mod loader;
pub(crate) mod provenance;
pub(crate) mod tools;

#[cfg(test)]
mod tests;

use std::path::Path;

use crate::analysis::AnalysisBundle;
use crate::config::ScanPathFilter;
use crate::error::Result;
use crate::ir::*;

pub use dependencies::parse_dependencies;
pub use filter::{is_test_file, is_test_file_in};
pub use provenance::parse_provenance;
pub use tools::extract_mcp_tools_from_source;

use loader::{load_mcp_analysis_with_workspace, load_mcp_target};

use super::mcp_metadata::McpProject;
use super::python_probe::PythonImportProbe;
use super::workspace::WorkspaceSnapshot;

#[cfg(test)]
use binding::bind_mcp_tool_operations;
#[cfg(test)]
use tools::{McpToolHandler, extract_mcp_tool_declarations_from_source, parse_mcp_tool_handler};

/// MCP Server adapter.
///
/// Detects MCP servers by looking for:
/// - package.json with dependencies
/// - Python files importing FastMCP or mcp.server
/// - mcp.json / mcp-config.json manifest
pub struct McpAdapter;

impl super::Adapter for McpAdapter {
    fn framework(&self) -> Framework {
        Framework::Mcp
    }

    fn detect(&self, root: &Path) -> bool {
        self.detect_with_filter(root, &ScanPathFilter::for_ignore_tests(false))
    }

    fn detect_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> bool {
        McpProject::detect(root, filter).is_some()
    }

    fn load(&self, root: &Path, ignore_tests: bool) -> Result<Vec<ScanTarget>> {
        let filter = ScanPathFilter::for_ignore_tests(ignore_tests);
        self.load_with_filter(root, &filter)
    }

    fn load_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> Result<Vec<ScanTarget>> {
        load_mcp_target(root, filter).map(|target| vec![target])
    }
}

pub(super) struct McpAnalysisAdapter;

impl super::AnalysisAdapter for McpAnalysisAdapter {
    fn framework(&self) -> Framework {
        Framework::Mcp
    }

    fn detect_and_load_analysis(
        &self,
        _root: &Path,
        filter: &ScanPathFilter,
        directory: &super::walk::DetectionRoot<'_>,
        _python: &PythonImportProbe<'_>,
        workspace: &mut WorkspaceSnapshot,
    ) -> Option<Result<Vec<AnalysisBundle>>> {
        McpProject::detect_in(directory)
            .map(|project| Ok(load_mcp_analysis_with_workspace(project, filter, workspace)))
    }
}
