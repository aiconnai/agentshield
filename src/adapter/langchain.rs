use std::path::Path;

use crate::config::ScanPathFilter;
use crate::error::Result;
use crate::ir::*;

use super::pipeline::DetectPythonFramework;
use super::python_probe::{LANGCHAIN_IMPORTS, PythonImportProbe};

use super::walk::DetectionRoot;

/// LangChain framework adapter.
///
/// Detects LangChain projects by looking for:
/// - `pyproject.toml` with `langchain` dependency
/// - `requirements.txt` containing `langchain` or `langgraph`
/// - `langgraph.json` configuration file
/// - Python files importing `from langchain` / `from langchain_core` / `from langgraph`
pub struct LangChainAdapter;

impl DetectPythonFramework for LangChainAdapter {
    fn detect_with_python_probe(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        probe: Option<&PythonImportProbe<'_>>,
    ) -> bool {
        let Some(directory) = DetectionRoot::open(root, filter) else {
            return false;
        };
        // Check for langgraph.json configuration file
        if directory.is_file(&root.join("langgraph.json")) {
            return true;
        }

        // Check package.json for @langchain dependencies
        let package_json = root.join("package.json");
        if let Some(content) = directory.read(&package_json) {
            if content.contains("@langchain/")
                || content.contains("\"langchain\"")
                || content.contains("@langchain/core")
            {
                return true;
            }
        }

        super::pipeline::detect_python_framework(
            root,
            filter,
            &["langchain", "langgraph"],
            |trimmed| trimmed.starts_with("langchain") || trimmed.starts_with("langgraph"),
            LANGCHAIN_IMPORTS,
            probe,
        )
    }
}

impl super::Adapter for LangChainAdapter {
    fn framework(&self) -> Framework {
        Framework::LangChain
    }

    fn detect(&self, root: &Path) -> bool {
        self.detect_with_filter(root, &ScanPathFilter::for_ignore_tests(false))
    }

    fn detect_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> bool {
        self.detect_with_python_probe(root, filter, None)
    }

    fn load(&self, root: &Path, ignore_tests: bool) -> Result<Vec<ScanTarget>> {
        let filter = ScanPathFilter::for_ignore_tests(ignore_tests);
        self.load_with_filter(root, &filter)
    }

    fn load_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> Result<Vec<ScanTarget>> {
        super::pipeline::load_framework_target(
            root,
            filter,
            Framework::LangChain,
            "langchain-project",
            |lang| {
                matches!(
                    lang,
                    Language::Python | Language::TypeScript | Language::JavaScript
                )
            },
            None,
        )
    }
}

impl LangChainAdapter {
    pub(super) fn load_with_workspace(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        workspace: &mut super::workspace::WorkspaceSnapshot,
    ) -> Result<Vec<ScanTarget>> {
        super::pipeline::load_framework_target_with_workspace(
            root,
            filter,
            Framework::LangChain,
            "langchain-project",
            |lang| {
                matches!(
                    lang,
                    Language::Python | Language::TypeScript | Language::JavaScript
                )
            },
            None,
            workspace,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::Adapter;
    use std::path::PathBuf;
    use tempfile::TempDir;

    #[test]
    fn test_detect_langchain_via_pyproject() {
        let dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/langchain_project");
        let adapter = LangChainAdapter;
        assert!(adapter.detect(&dir));
    }

    #[test]
    fn test_detect_langchain_via_langgraph_json() {
        let dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/langchain_project");
        let adapter = LangChainAdapter;
        // The fixture has pyproject.toml, but langgraph.json also triggers detection
        assert!(adapter.detect(&dir));
    }

    #[test]
    fn test_detect_non_langchain_project() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/mcp_servers/safe_calculator");
        let adapter = LangChainAdapter;
        assert!(!adapter.detect(&dir));
    }

    #[test]
    fn test_load_langchain_finds_cmd_injection() {
        let dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/langchain_project");
        let adapter = LangChainAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        assert_eq!(targets.len(), 1);

        let target = &targets[0];
        assert_eq!(target.framework, Framework::LangChain);
        assert_eq!(target.name, "langchain_project");

        // Should find command injection in shell_tool.py
        assert!(
            !target.execution.commands.is_empty(),
            "expected command execution findings from shell_tool.py"
        );
        // Should find tainted command args
        assert!(
            target
                .execution
                .commands
                .iter()
                .any(|c| c.command_arg.is_tainted()),
            "expected tainted command source from subprocess.run with user input"
        );
    }

    #[test]
    fn test_load_langchain_finds_ssrf() {
        let dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/langchain_project");
        let adapter = LangChainAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        // Should find network operations in fetch_tool.py
        assert!(
            !target.execution.network_operations.is_empty(),
            "expected network operation findings from fetch_tool.py"
        );
    }

    #[test]
    fn test_load_langchain_only_python_files() {
        let dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/langchain_project");
        let adapter = LangChainAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        // All source files should be Python
        for sf in &target.source_files {
            assert_eq!(
                sf.language,
                Language::Python,
                "non-Python file found: {:?}",
                sf.path
            );
        }
    }

    #[test]
    fn test_detect_langchain_nested_python_import() {
        let tmp_root = TempDir::new().unwrap();
        let nested_dir = tmp_root.path().join("src/pkg");
        std::fs::create_dir_all(&nested_dir).unwrap();

        std::fs::write(
            nested_dir.join("tool.py"),
            "from langchain_core import chat_models\n",
        )
        .unwrap();

        let adapter = LangChainAdapter;
        assert!(adapter.detect(tmp_root.path()));
    }
}
