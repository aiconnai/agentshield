use std::path::Path;

use crate::config::ScanPathFilter;
use crate::error::Result;
use crate::ir::*;

use super::pipeline::DetectPythonFramework;
use super::python_probe::{CREWAI_IMPORTS, PythonImportProbe};

/// CrewAI framework adapter.
///
/// Detects CrewAI projects by looking for:
/// - `pyproject.toml` with `crewai` dependency or `[tool.crewai]` section
/// - `requirements.txt` containing `crewai`
/// - Python files importing `from crewai` or `from crewai_tools`
pub struct CrewAiAdapter;

impl DetectPythonFramework for CrewAiAdapter {
    fn detect_with_python_probe(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        probe: Option<&PythonImportProbe<'_>>,
    ) -> bool {
        super::pipeline::detect_python_framework(
            root,
            filter,
            &["crewai"],
            |trimmed| {
                trimmed == "crewai"
                    || trimmed.starts_with("crewai==")
                    || trimmed.starts_with("crewai>=")
                    || trimmed.starts_with("crewai[")
                    || trimmed == "crewai-tools"
                    || trimmed.starts_with("crewai-tools==")
                    || trimmed.starts_with("crewai-tools>=")
            },
            CREWAI_IMPORTS,
            probe,
        )
    }
}

impl super::Adapter for CrewAiAdapter {
    fn framework(&self) -> Framework {
        Framework::CrewAi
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
            Framework::CrewAi,
            "crewai-project",
            |lang| matches!(lang, Language::Python),
            None,
        )
    }
}

impl CrewAiAdapter {
    pub(super) fn load_with_workspace(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        workspace: &mut super::workspace::WorkspaceSnapshot,
    ) -> Result<Vec<ScanTarget>> {
        super::pipeline::load_framework_target_with_workspace(
            root,
            filter,
            Framework::CrewAi,
            "crewai-project",
            |lang| matches!(lang, Language::Python),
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
    fn test_detect_crewai_via_pyproject() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crewai_project");
        let adapter = CrewAiAdapter;
        assert!(adapter.detect(&dir));
    }

    #[test]
    fn test_detect_non_crewai_project() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/mcp_servers/safe_calculator");
        let adapter = CrewAiAdapter;
        assert!(!adapter.detect(&dir));
    }

    #[test]
    fn test_load_crewai_finds_cmd_injection() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crewai_project");
        let adapter = CrewAiAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        assert_eq!(targets.len(), 1);

        let target = &targets[0];
        assert_eq!(target.framework, Framework::CrewAi);
        assert_eq!(target.name, "crewai_project");

        // Should find command injection in vuln_tool.py
        assert!(
            !target.execution.commands.is_empty(),
            "expected command execution findings from vuln_tool.py"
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
    fn test_load_crewai_finds_ssrf() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crewai_project");
        let adapter = CrewAiAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        // Should find network operations in fetch_tool.py
        assert!(
            !target.execution.network_operations.is_empty(),
            "expected network operation findings from fetch_tool.py"
        );
    }

    #[test]
    fn test_load_crewai_parses_dependencies() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crewai_project");
        let adapter = CrewAiAdapter;
        let targets = adapter.load(&dir, false).unwrap();
        let target = &targets[0];

        assert!(
            target
                .dependencies
                .dependencies
                .iter()
                .any(|d| d.name == "crewai"),
            "expected crewai in dependencies"
        );
    }

    #[test]
    fn test_load_crewai_only_python_files() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/crewai_project");
        let adapter = CrewAiAdapter;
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
    fn test_detect_crewai_nested_python_import() {
        let tmp_root = TempDir::new().unwrap();
        let nested_dir = tmp_root.path().join("src/pkg");
        std::fs::create_dir_all(&nested_dir).unwrap();

        std::fs::write(
            nested_dir.join("tool.py"),
            "from crewai_tools import BaseTool\n",
        )
        .unwrap();

        let adapter = CrewAiAdapter;
        assert!(adapter.detect(tmp_root.path()));
    }
}
