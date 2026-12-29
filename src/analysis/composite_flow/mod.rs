//! Crate-private value-flow graph construction for composite findings.
//!
//! This module deliberately does not register a detector or add fields to the
//! serialized IR. It proves the C.0 contracts needed by SHIELD-020 while the
//! detector transport decision remains a separate API review.
// C.0 module intentionally remains test-only until C.1 chooses detector transport.
#![cfg_attr(
    not(feature = "typescript"),
    expect(
        dead_code,
        reason = "composite-flow types are exercised by the TypeScript analyzer only"
    )
)]

pub(crate) mod ast;
pub(crate) mod builder;
pub(crate) mod guard;
pub(crate) mod types;

#[cfg(test)]
mod tests;

pub use types::*;

#[cfg(feature = "typescript")]
pub fn build_composite_flow_candidates(
    tools: &[ToolFlowInput],
    sources: &[SourceUnit<'_>],
) -> Vec<CompositeFlowCandidate> {
    builder::build(tools, sources)
}

#[cfg(not(feature = "typescript"))]
pub fn build_composite_flow_candidates(
    _tools: &[ToolFlowInput],
    _sources: &[SourceUnit<'_>],
) -> Vec<CompositeFlowCandidate> {
    Vec::new()
}

#[cfg(feature = "typescript")]
pub(crate) fn build_composite_flow_candidates_with_cache(
    tools: &[ToolFlowInput],
    sources: &[SourceUnit<'_>],
    cache: Option<&mut crate::parser::syntax_cache::SyntaxTreeCache>,
) -> Vec<CompositeFlowCandidate> {
    builder::build_with_cache(tools, sources, cache)
}

#[cfg(not(feature = "typescript"))]
pub(crate) fn build_composite_flow_candidates_with_cache(
    _tools: &[ToolFlowInput],
    _sources: &[SourceUnit<'_>],
    _cache: Option<&mut crate::parser::syntax_cache::SyntaxTreeCache>,
) -> Vec<CompositeFlowCandidate> {
    Vec::new()
}

pub(crate) fn compute_composite_flows_for_target(
    target: &crate::ir::ScanTarget,
) -> Vec<CompositeFlowCandidate> {
    compute_composite_flows_for_target_with_cache(target, None)
}

pub(crate) fn compute_composite_flows_for_target_with_cache(
    target: &crate::ir::ScanTarget,
    cache: Option<&mut crate::parser::syntax_cache::SyntaxTreeCache>,
) -> Vec<CompositeFlowCandidate> {
    let source_for_composite = target
        .source_files
        .iter()
        .filter_map(|source_file| match source_file.language {
            crate::ir::Language::TypeScript | crate::ir::Language::JavaScript => Some(SourceUnit {
                path: &source_file.path,
                content: &source_file.content,
            }),
            _ => None,
        })
        .collect::<Vec<_>>();

    if source_for_composite.is_empty() {
        return Vec::new();
    }

    let mut tool_flow_inputs = Vec::new();
    for tool in &target.tools {
        if let Some(location) = &tool.defined_at {
            tool_flow_inputs.push(ToolFlowInput {
                tool_name: tool.name.clone(),
                handler: location.clone(),
            });
        }
    }

    build_composite_flow_candidates_with_cache(&tool_flow_inputs, &source_for_composite, cache)
}
