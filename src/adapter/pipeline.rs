use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::analysis::cross_file::apply_cross_file_sanitization;
use crate::config::ScanPathFilter;
use crate::coverage::{CoverageRecorder, ParserOutcome};
use crate::error::Result;
use crate::ir::capability::{project_declared_description, project_declared_permissions};
use crate::ir::taint_builder::build_data_surface;
use crate::ir::{
    Framework, Language, ScanTarget, SourceFile, SourceLocation, ToolSurface,
    execution_surface::ExecutionSurface,
};
use crate::parser;

use super::inventory::FileInventory;
use super::python_probe::{PythonImportProbe, has_recursive_python_import};
use super::walk::{DetectionRoot, code_language};
use super::workspace::WorkspaceSnapshot;

pub(super) type ToolExtractor = fn(&Path, &str) -> Vec<ToolSurface>;

/// Declarative detection rule for framework adapters that share the standard
/// source-walking, parsing, and dependency/provenance loading pipeline.
pub(super) enum DetectorSpec {
    Python {
        pyproject_needles: &'static [&'static str],
        req_matcher: fn(&str) -> bool,
        import_needles: &'static [&'static str],
        extra_marker_files: &'static [&'static str],
        package_json_needles: &'static [&'static str],
    },
    JsTs {
        marker_files: &'static [&'static str],
        package_json_matcher: fn(&str) -> bool,
        import_needles: &'static [&'static str],
    },
}

/// Declarative specification for a framework adapter (`CrewAI`, `LangChain`,
/// `Vercel AI`, `AutoGen`, `LlamaIndex`, `Semantic Kernel`).
pub(super) struct FrameworkSpec {
    pub(super) framework: Framework,
    pub(super) default_name: &'static str,
    pub(super) keep_lang: fn(Language) -> bool,
    pub(super) extractor: Option<ToolExtractor>,
    pub(super) detector: DetectorSpec,
}

impl FrameworkSpec {
    pub(super) fn detect_in(
        &self,
        directory: &DetectionRoot<'_>,
        probe: Option<&PythonImportProbe<'_>>,
    ) -> bool {
        let root = directory.path();
        match &self.detector {
            DetectorSpec::Python {
                pyproject_needles,
                req_matcher,
                import_needles,
                extra_marker_files,
                package_json_needles,
            } => {
                if extra_marker_files
                    .iter()
                    .any(|file| directory.is_file(&root.join(file)))
                {
                    return true;
                }
                if !package_json_needles.is_empty()
                    && directory
                        .read(&root.join("package.json"))
                        .is_some_and(|content| {
                            package_json_needles
                                .iter()
                                .any(|needle| content.contains(needle))
                        })
                {
                    return true;
                }
                detect_python_framework_in(
                    directory,
                    pyproject_needles,
                    *req_matcher,
                    import_needles,
                    probe,
                )
            }
            DetectorSpec::JsTs {
                marker_files,
                package_json_matcher,
                import_needles,
            } => {
                if directory
                    .read(&root.join("package.json"))
                    .is_some_and(|content| package_json_matcher(&content))
                {
                    return true;
                }
                if marker_files
                    .iter()
                    .any(|file| directory.is_file(&root.join(file)))
                {
                    return true;
                }
                for entry in directory.walk() {
                    let path = entry.path();
                    let ext = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or_default();
                    if !matches!(ext, "ts" | "tsx" | "js" | "jsx" | "mjs") {
                        continue;
                    }
                    if directory
                        .read(path)
                        .is_some_and(|content| import_needles.iter().any(|n| content.contains(n)))
                    {
                        return true;
                    }
                }
                false
            }
        }
    }

    pub(super) fn detect_with_filter(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        probe: Option<&PythonImportProbe<'_>>,
    ) -> bool {
        let Some(directory) = DetectionRoot::open(root, filter) else {
            return false;
        };
        self.detect_in(&directory, probe)
    }

    pub(super) fn load_with_filter(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
    ) -> Result<Vec<ScanTarget>> {
        load_framework_target(
            root,
            filter,
            self.framework,
            self.default_name,
            self.keep_lang,
            self.extractor,
        )
    }

    pub(super) fn load_with_workspace(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        workspace: &mut WorkspaceSnapshot,
    ) -> Result<Vec<ScanTarget>> {
        load_framework_target_with_workspace(
            root,
            filter,
            self.framework,
            self.default_name,
            self.keep_lang,
            self.extractor,
            workspace,
        )
    }
}

macro_rules! impl_framework_adapter {
    ($adapter:ty, $spec:ident) => {
        impl super::Adapter for $adapter {
            fn framework(&self) -> Framework {
                $spec.framework
            }

            fn detect(&self, root: &Path) -> bool {
                self.detect_with_filter(root, &ScanPathFilter::for_ignore_tests(false))
            }

            fn detect_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> bool {
                $spec.detect_with_filter(root, filter, None)
            }

            fn load(&self, root: &Path, ignore_tests: bool) -> Result<Vec<ScanTarget>> {
                let filter = ScanPathFilter::for_ignore_tests(ignore_tests);
                self.load_with_filter(root, &filter)
            }

            fn load_with_filter(
                &self,
                root: &Path,
                filter: &ScanPathFilter,
            ) -> Result<Vec<ScanTarget>> {
                $spec.load_with_filter(root, filter)
            }
        }

        impl $adapter {
            pub(super) fn detect_in(
                &self,
                directory: &super::walk::DetectionRoot<'_>,
                probe: Option<&super::python_probe::PythonImportProbe<'_>>,
            ) -> bool {
                $spec.detect_in(directory, probe)
            }

            pub(super) fn load_with_workspace(
                &self,
                root: &Path,
                filter: &ScanPathFilter,
                workspace: &mut super::workspace::WorkspaceSnapshot,
            ) -> Result<Vec<ScanTarget>> {
                $spec.load_with_workspace(root, filter, workspace)
            }
        }
    };
}
pub(super) use impl_framework_adapter;

fn detect_python_framework_in(
    directory: &DetectionRoot<'_>,
    pyproject_needles: &[&str],
    req_matcher: fn(&str) -> bool,
    import_needles: &[&str],
    probe: Option<&PythonImportProbe<'_>>,
) -> bool {
    let root = directory.path();
    let pyproject = root.join("pyproject.toml");
    if directory.read(&pyproject).is_some_and(|content| {
        pyproject_needles
            .iter()
            .any(|needle| content.contains(needle))
    }) {
        return true;
    }

    let requirements = root.join("requirements.txt");
    if directory
        .read(&requirements)
        .is_some_and(|content| content.lines().any(|line| req_matcher(line.trim())))
    {
        return true;
    }

    probe.map_or_else(
        || has_recursive_python_import(directory, import_needles),
        |probe| probe.has_import(import_needles),
    )
}

pub(super) fn build_extracted_tool(
    name: String,
    description: Option<String>,
    path: &Path,
    line: usize,
) -> ToolSurface {
    ToolSurface {
        name,
        description,
        input_schema: None,
        output_schema: None,
        declared_permissions: Vec::new(),
        declared_capabilities: BTreeSet::new(),
        capability_declarations: Vec::new(),
        observed_capabilities: BTreeSet::new(),
        capability_evidence: Vec::new(),
        capability_observation_complete: false,
        defined_at: Some(SourceLocation {
            file: path.to_path_buf(),
            line,
            column: 0,
            end_line: Some(line),
            end_column: None,
        }),
    }
}

pub(super) fn load_framework_target(
    root: &Path,
    filter: &ScanPathFilter,
    framework: Framework,
    default_name: &str,
    keep_lang: fn(Language) -> bool,
    extractor: Option<ToolExtractor>,
) -> Result<Vec<ScanTarget>> {
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| default_name.into());

    let mut inventory = FileInventory::collect_matching(root, filter, keep_lang)?;

    let mut tools = Vec::new();
    if let Some(extract_fn) = extractor {
        for sf in inventory.source_files() {
            tools.extend(extract_fn(&sf.path, &sf.content));
        }
        for tool in &mut tools {
            project_declared_permissions(tool);
            project_declared_description(tool);
        }
    }

    let execution = build_execution_surface(inventory.source_files(), filter.coverage());
    let data = build_data_surface(&tools, &execution);
    let dependencies =
        super::mcp::dependencies::parse_dependency_surface(root, filter, &mut inventory);
    let provenance =
        super::mcp::provenance::parse_provenance_with_inventory(root, filter, &mut inventory);
    let source_files = inventory.into_source_files();

    Ok(vec![ScanTarget {
        name,
        framework,
        root_path: root.to_path_buf(),
        tools,
        execution,
        data,
        dependencies,
        provenance,
        source_files,
    }])
}

pub(super) fn load_framework_target_with_workspace(
    root: &Path,
    filter: &ScanPathFilter,
    framework: Framework,
    default_name: &str,
    keep_lang: fn(Language) -> bool,
    extractor: Option<ToolExtractor>,
    workspace: &mut WorkspaceSnapshot,
) -> Result<Vec<ScanTarget>> {
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| default_name.into());

    let adapter_label = framework.to_string();
    let source_files = workspace.collect_matching_sources(filter, keep_lang, &adapter_label);

    let mut tools = Vec::new();
    if let Some(extract_fn) = extractor {
        for sf in &source_files {
            tools.extend(extract_fn(&sf.path, &sf.content));
        }
        for tool in &mut tools {
            project_declared_permissions(tool);
            project_declared_description(tool);
        }
    }

    let execution =
        build_execution_surface_with_workspace(&source_files, filter.coverage(), workspace);
    let data = build_data_surface(&tools, &execution);
    let dependencies = super::mcp::dependencies::parse_dependency_surface(root, filter, workspace);
    let provenance =
        super::mcp::provenance::parse_provenance_with_inventory(root, filter, workspace);

    Ok(vec![ScanTarget {
        name,
        framework,
        root_path: root.to_path_buf(),
        tools,
        execution,
        data,
        dependencies,
        provenance,
        source_files,
    }])
}

pub(super) fn build_execution_surface_with_workspace(
    source_files: &[SourceFile],
    coverage: &CoverageRecorder,
    workspace: &mut WorkspaceSnapshot,
) -> ExecutionSurface {
    let mut parsed_files = workspace.parse_source_files(source_files, coverage);

    super::entry_points::mark_framework_entry_points(source_files, &mut parsed_files);
    apply_cross_file_sanitization(&mut parsed_files);

    let mut execution = ExecutionSurface::default();
    for (_, parsed) in parsed_files {
        execution.commands.extend(parsed.commands);
        execution.file_operations.extend(parsed.file_operations);
        execution
            .network_operations
            .extend(parsed.network_operations);
        execution.env_accesses.extend(parsed.env_accesses);
        execution.dynamic_exec.extend(parsed.dynamic_exec);
    }

    execution
}

pub(super) fn parse_source_files(
    source_files: &[SourceFile],
    coverage: &CoverageRecorder,
) -> Vec<(PathBuf, parser::ParsedFile)> {
    let mut parsed_files = Vec::new();
    for source in source_files {
        let Some(language) = code_language(source.language) else {
            continue;
        };
        let Some(parser) = parser::parser_for_language(source.language) else {
            coverage.record_parser(
                &source.path,
                language,
                ParserOutcome::Unsupported,
                Some("no code parser is available".into()),
            );
            continue;
        };
        let (outcome, detail) = match parser.parse_file_with_status(&source.path, &source.content) {
            Ok((parsed, status)) => {
                parsed_files.push((source.path.clone(), parsed));
                match status {
                    parser::ParseStatus::Complete => (ParserOutcome::Parsed, None),
                    parser::ParseStatus::Partial(reason) => {
                        (ParserOutcome::Partial, Some(reason.into()))
                    }
                }
            }
            Err(error) => {
                tracing::debug!(file = %source.path.display(), %error, "code parser failed");
                (
                    ParserOutcome::Failed,
                    Some("code parser returned an error".into()),
                )
            }
        };
        coverage.record_parser(&source.path, language, outcome, detail);
    }
    parsed_files
}

pub(super) fn build_execution_surface(
    source_files: &[SourceFile],
    coverage: &CoverageRecorder,
) -> ExecutionSurface {
    let mut parsed_files = parse_source_files(source_files, coverage);

    super::entry_points::mark_framework_entry_points(source_files, &mut parsed_files);
    apply_cross_file_sanitization(&mut parsed_files);

    let mut execution = ExecutionSurface::default();
    for (_, parsed) in parsed_files {
        execution.commands.extend(parsed.commands);
        execution.file_operations.extend(parsed.file_operations);
        execution
            .network_operations
            .extend(parsed.network_operations);
        execution.env_accesses.extend(parsed.env_accesses);
        execution.dynamic_exec.extend(parsed.dynamic_exec);
    }

    execution
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::config::ScanPathFilter;
    use crate::ir::Language;

    fn fixture_execution(fixture: &str) -> crate::ir::execution_surface::ExecutionSurface {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(fixture);
        let source_files = super::FileInventory::collect_matching(
            &root,
            &ScanPathFilter::for_ignore_tests(false),
            |language| language == Language::Python,
        )
        .unwrap()
        .into_source_files();

        super::build_execution_surface(&source_files, &Default::default())
    }

    #[test]
    fn crewai_fixture_preserves_execution_findings() {
        let execution = fixture_execution("crewai_project");

        assert!(
            execution
                .commands
                .iter()
                .any(|command| command.command_arg.is_tainted())
        );
        assert!(!execution.network_operations.is_empty());
    }

    #[test]
    fn langchain_fixture_preserves_execution_findings() {
        let execution = fixture_execution("langchain_project");

        assert!(
            execution
                .commands
                .iter()
                .any(|command| command.command_arg.is_tainted())
        );
        assert!(!execution.network_operations.is_empty());
    }
}
