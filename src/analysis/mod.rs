pub mod composite_flow;
pub mod cross_file;
pub(crate) mod index;
pub mod interprocedural;
pub(crate) mod runtime_install;
pub(crate) mod sensitivity;

use crate::ir::ScanTarget;
use crate::ir::dependency_surface::LockfileInfo;

use self::composite_flow::CompositeFlowCandidate;

/// Internal analysis bundle emitted by adapter pipeline and consumed by
/// contextual detectors.
///
/// This remains crate-private and is never serialized.
#[derive(Debug)]
pub(crate) struct AnalysisBundle {
    pub target: ScanTarget,
    pub composite_flows: Vec<CompositeFlowCandidate>,
    /// Lockfile for the other ecosystem when the public IR already has a primary lockfile.
    pub additional_dependency_lock: Option<LockfileInfo>,
    /// True once `analyze_and_enrich_targets` has already run interprocedural
    /// taint propagation on `target`, so detectors do not re-parse sources.
    pub interprocedural_enriched: bool,
}

/// Lockfile information observed through the scan's configured readers.
#[derive(Debug)]
pub(crate) struct DependencyLockContext<'a> {
    pub additional_lock: Option<&'a LockfileInfo>,
}

/// Input passed to contextual detectors.
#[derive(Debug)]
pub(crate) struct DetectionInput<'a> {
    pub target: &'a ScanTarget,
    pub composite_flows: &'a [CompositeFlowCandidate],
    pub dependency_lock_context: Option<DependencyLockContext<'a>>,
    pub interprocedural_enriched: bool,
}
