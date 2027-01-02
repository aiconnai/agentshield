pub mod autogen;
pub mod crewai;
pub mod cursor_rules;
pub(crate) mod entry_points;
pub mod gpt_actions;
pub mod hermes;
pub(crate) mod inventory;
pub mod langchain;
pub mod llama_index;
pub mod mcp;
mod mcp_config;
pub(super) mod mcp_metadata;
pub mod openclaw;
mod pipeline;
mod python_probe;
pub mod semantic_kernel;
pub mod vercel_ai;
pub(crate) mod walk;
mod workspace;

use std::path::Path;

use crate::analysis::AnalysisBundle;
use crate::config::ScanPathFilter;
use crate::error::{Result, ShieldError};
use crate::ir::{Framework, ScanTarget};
use crate::parser::syntax_cache::SyntaxTreeCache;

use python_probe::PythonImportProbe;
use walk::DetectionRoot;
use workspace::{ScanContext, WorkspaceSnapshot};

pub(crate) fn validate_scan_root(root: &Path) -> Result<()> {
    checked_scan_root(root).map(drop)
}

fn checked_scan_root(root: &Path) -> Result<walk::CheckedDir> {
    walk::CheckedDir::open(root).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "cannot open scan root {} safely: {error}",
                root.to_string_lossy().escape_debug()
            ),
        )
        .into()
    })
}

/// Contextual analysis adapters load both public IR and non-serialized sidecar
/// data needed by future context-dependent detectors.
trait AnalysisAdapter: Send + Sync {
    /// The framework this adapter handles.
    fn framework(&self) -> Framework;

    /// Return analysis bundles if the adapter recognizes the directory.
    fn detect_and_load_analysis(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        directory: &DetectionRoot<'_>,
        python: &PythonImportProbe<'_>,
        workspace: &mut WorkspaceSnapshot,
    ) -> Option<Result<Vec<AnalysisBundle>>>;
}

/// An adapter detects a specific agent framework and loads its artifacts
/// into the unified IR.
pub trait Adapter: Send + Sync {
    /// The framework this adapter handles.
    fn framework(&self) -> Framework;

    /// Check if this adapter can handle the given directory.
    fn detect(&self, root: &Path) -> bool;

    /// Detect a framework and record gaps in the probe in the scan context.
    fn detect_with_filter(&self, root: &Path, _filter: &ScanPathFilter) -> bool {
        self.detect(root)
    }

    /// Load artifacts from the directory into scan targets.
    /// When `ignore_tests` is true, test files are excluded before parsing.
    fn load(&self, root: &Path, ignore_tests: bool) -> Result<Vec<ScanTarget>>;

    fn load_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> Result<Vec<ScanTarget>> {
        self.load(root, filter.ignore_tests())
    }
}

/// All registered adapters.
#[derive(Copy, Clone)]
enum AdapterSpec {
    Mcp,
    OpenClaw,
    Hermes,
    CrewAi,
    LangChain,
    GptActions,
    CursorRules,
    VercelAi,
    AutoGen,
    LlamaIndex,
    SemanticKernel,
}

impl AdapterSpec {
    fn public(self) -> Box<dyn Adapter> {
        match self {
            Self::Mcp => Box::new(mcp::McpAdapter),
            Self::OpenClaw => Box::new(openclaw::OpenClawAdapter),
            Self::Hermes => Box::new(hermes::HermesAgentAdapter),
            Self::CrewAi => Box::new(crewai::CrewAiAdapter),
            Self::LangChain => Box::new(langchain::LangChainAdapter),
            Self::GptActions => Box::new(gpt_actions::GptActionsAdapter),
            Self::CursorRules => Box::new(cursor_rules::CursorRulesAdapter),
            Self::VercelAi => Box::new(vercel_ai::VercelAiAdapter),
            Self::AutoGen => Box::new(autogen::AutoGenAdapter),
            Self::LlamaIndex => Box::new(llama_index::LlamaIndexAdapter),
            Self::SemanticKernel => Box::new(semantic_kernel::SemanticKernelAdapter),
        }
    }

    fn analysis(self) -> Box<dyn AnalysisAdapter> {
        match self {
            Self::Mcp => Box::new(mcp::McpAnalysisAdapter),
            Self::OpenClaw => Box::new(workspace_analysis_adapter(
                openclaw::OpenClawAdapter,
                |adapter, directory, _, _| adapter.detect_in(directory),
                openclaw::OpenClawAdapter::load_with_workspace,
            )),
            Self::Hermes => Box::new(workspace_analysis_adapter(
                hermes::HermesAgentAdapter,
                |adapter, directory, _, _| adapter.detect_in(directory),
                hermes::HermesAgentAdapter::load_with_workspace,
            )),
            Self::CrewAi => Box::new(workspace_analysis_adapter(
                crewai::CrewAiAdapter,
                |adapter, directory, _, python| adapter.detect_in(directory, Some(python)),
                crewai::CrewAiAdapter::load_with_workspace,
            )),
            Self::LangChain => Box::new(workspace_analysis_adapter(
                langchain::LangChainAdapter,
                |adapter, directory, _, python| adapter.detect_in(directory, Some(python)),
                langchain::LangChainAdapter::load_with_workspace,
            )),
            Self::GptActions => Box::new(workspace_analysis_adapter(
                gpt_actions::GptActionsAdapter,
                |adapter, directory, filter, _| adapter.detect_in(directory, filter),
                gpt_actions::GptActionsAdapter::load_with_workspace,
            )),
            Self::CursorRules => Box::new(workspace_analysis_adapter(
                cursor_rules::CursorRulesAdapter,
                |adapter, directory, _, _| adapter.detect_in(directory),
                cursor_rules::CursorRulesAdapter::load_with_workspace,
            )),
            Self::VercelAi => Box::new(workspace_analysis_adapter(
                vercel_ai::VercelAiAdapter,
                |adapter, directory, _, python| adapter.detect_in(directory, Some(python)),
                vercel_ai::VercelAiAdapter::load_with_workspace,
            )),
            Self::AutoGen => Box::new(workspace_analysis_adapter(
                autogen::AutoGenAdapter,
                |adapter, directory, _, python| adapter.detect_in(directory, Some(python)),
                autogen::AutoGenAdapter::load_with_workspace,
            )),
            Self::LlamaIndex => Box::new(workspace_analysis_adapter(
                llama_index::LlamaIndexAdapter,
                |adapter, directory, _, python| adapter.detect_in(directory, Some(python)),
                llama_index::LlamaIndexAdapter::load_with_workspace,
            )),
            Self::SemanticKernel => Box::new(workspace_analysis_adapter(
                semantic_kernel::SemanticKernelAdapter,
                |adapter, directory, _, python| adapter.detect_in(directory, Some(python)),
                semantic_kernel::SemanticKernelAdapter::load_with_workspace,
            )),
        }
    }
}

fn analysis_adapters() -> &'static [AdapterSpec] {
    use std::sync::OnceLock;

    static ADAPTERS: OnceLock<[AdapterSpec; 11]> = OnceLock::new();
    ADAPTERS.get_or_init(|| {
        [
            AdapterSpec::Mcp,
            AdapterSpec::OpenClaw,
            AdapterSpec::Hermes,
            AdapterSpec::CrewAi,
            AdapterSpec::LangChain,
            AdapterSpec::GptActions,
            AdapterSpec::CursorRules,
            AdapterSpec::VercelAi,
            AdapterSpec::AutoGen,
            AdapterSpec::LlamaIndex,
            AdapterSpec::SemanticKernel,
        ]
    })
}

type DetectFramework<A> =
    fn(&A, &DetectionRoot<'_>, &ScanPathFilter, &PythonImportProbe<'_>) -> bool;
type LoadWithWorkspace<A> =
    fn(&A, &Path, &ScanPathFilter, &mut WorkspaceSnapshot) -> Result<Vec<ScanTarget>>;

struct WorkspaceAnalysisAdapter<A: Adapter> {
    adapter: A,
    detect: DetectFramework<A>,
    load: LoadWithWorkspace<A>,
}

impl<A: Adapter> AnalysisAdapter for WorkspaceAnalysisAdapter<A> {
    fn framework(&self) -> Framework {
        self.adapter.framework()
    }

    fn detect_and_load_analysis(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        directory: &DetectionRoot<'_>,
        python: &PythonImportProbe<'_>,
        workspace: &mut WorkspaceSnapshot,
    ) -> Option<Result<Vec<AnalysisBundle>>> {
        (self.detect)(&self.adapter, directory, filter, python).then(|| {
            let targets = (self.load)(&self.adapter, root, filter, workspace)?;
            Ok(targets
                .into_iter()
                .map(|target| {
                    let composite_flows =
                        crate::analysis::composite_flow::compute_composite_flows_for_target_with_cache(
                            &target,
                            Some(workspace.syntax_cache_mut()),
                        );
                    let additional_dependency_lock =
                        mcp::dependencies::read_additional_dependency_lock(
                            &target.root_path,
                            filter,
                            &target.dependencies,
                        );
                    AnalysisBundle {
                        target,
                        composite_flows,
                        additional_dependency_lock,
                        interprocedural_enriched: false,
                    }
                })
                .collect())
        })
    }
}

fn workspace_analysis_adapter<A>(
    adapter: A,
    detect: DetectFramework<A>,
    load: LoadWithWorkspace<A>,
) -> impl AnalysisAdapter
where
    A: Adapter + 'static + Send + Sync,
{
    WorkspaceAnalysisAdapter {
        adapter,
        detect,
        load,
    }
}

fn all_analysis_adapters() -> Vec<Box<dyn AnalysisAdapter>> {
    analysis_adapters()
        .iter()
        .map(|spec| spec.analysis())
        .collect()
}

pub(crate) fn all_adapters() -> Vec<Box<dyn Adapter>> {
    analysis_adapters()
        .iter()
        .map(|spec| spec.public())
        .collect()
}

/// Auto-detect all matching frameworks and load scan targets from each.
///
/// Repos may contain both MCP and OpenClaw artifacts — all matching
/// adapters contribute targets rather than stopping at the first match.
pub fn auto_detect_and_load(root: &Path, ignore_tests: bool) -> Result<Vec<ScanTarget>> {
    let filter = ScanPathFilter::for_ignore_tests(ignore_tests);
    auto_detect_and_load_with_filter(root, &filter)
}

pub fn auto_detect_and_load_with_filter(
    root: &Path,
    filter: &ScanPathFilter,
) -> Result<Vec<ScanTarget>> {
    validate_scan_root(root)?;
    let adapters = all_adapters();
    let mut all_targets = Vec::new();
    let mut first_error = None;

    for adapter in &adapters {
        if adapter.detect_with_filter(root, filter) {
            match adapter.load_with_filter(root, filter) {
                Ok(targets) => all_targets.extend(targets),
                Err(e) => {
                    tracing::warn!(
                        framework = %adapter.framework(),
                        error = %e,
                        "adapter failed to load, skipping"
                    );
                    first_error.get_or_insert(e);
                }
            }
        }
    }

    if all_targets.is_empty() {
        return Err(first_error.unwrap_or_else(|| detection_error(root, filter)));
    }

    Ok(all_targets)
}

pub(crate) fn auto_detect_analysis_with_filter(
    root: &Path,
    filter: &ScanPathFilter,
) -> Result<(Vec<AnalysisBundle>, SyntaxTreeCache)> {
    let mut context = ScanContext::open(root)?;
    let directory = context.detection_root(filter);
    let python = PythonImportProbe::new(&directory);
    let adapters = all_analysis_adapters();
    let mut all_bundles = Vec::new();
    let mut first_error = None;

    for adapter in &adapters {
        if let Some(analysis) = adapter.detect_and_load_analysis(
            root,
            filter,
            &directory,
            &python,
            context.workspace_mut(),
        ) {
            match analysis {
                Ok(bundles) => all_bundles.extend(bundles),
                Err(e) => {
                    tracing::warn!(
                        framework = %adapter.framework(),
                        error = %e,
                        "analysis adapter failed to load, skipping"
                    );
                    filter.coverage().record(
                        root,
                        crate::coverage::CoverageReason::Unreadable,
                        Some(format!("{} adapter failed to load", adapter.framework())),
                    );
                    first_error.get_or_insert(e);
                }
            }
        }
    }

    if all_bundles.is_empty() {
        return Err(first_error.unwrap_or_else(|| detection_error(root, filter)));
    }

    Ok((all_bundles, context.into_syntax_cache()))
}

fn detection_error(root: &Path, filter: &ScanPathFilter) -> ShieldError {
    let coverage = filter.coverage().snapshot_details(root);
    if let Some(entry) = coverage.gaps().next() {
        std::io::Error::other(format!(
            "adapter detection incomplete at {} [{}]",
            entry.path.escape_debug(),
            entry.reason.as_str()
        ))
        .into()
    } else {
        ShieldError::NoAdapter(root.display().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::all_adapters;
    use super::all_analysis_adapters;

    #[test]
    fn adapter_registries_stay_in_sync() {
        let public = all_adapters();
        let analysis = all_analysis_adapters();
        assert_eq!(public.len(), analysis.len());
        assert!(
            public
                .iter()
                .zip(analysis.iter())
                .all(|(a, b)| a.framework() == b.framework())
        );
    }
}
