//! Immutable static-analysis symbol index and tri-state symbol resolver.
//!
//! Built once from parsed source files ahead of sanitizer resolution
//! (`cross_file`) and shared with interprocedural call resolution while
//! keeping each analysis pass's suppression/emission policy separate.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use crate::ir::ArgumentSource;
use crate::parser::ParsedFile;

/// Tri-state symbol resolution outcome shared across static analysis passes.
///
/// Separating [`Ambiguous`](Self::Ambiguous) from [`Unknown`](Self::Unknown)
/// lets conservative suppression passes invalidate homonyms explicitly while
/// emission passes skip unresolved callees without guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SymbolResolution<T> {
    /// Exactly one candidate matched without conflict.
    Resolved(T),
    /// Multiple candidates matched or collided with an entry point.
    Ambiguous,
    /// No candidate matched in the indexed scope.
    Unknown,
}

impl<T> SymbolResolution<T> {
    /// Collapse an iterator of candidate matches into a tri-state resolution.
    pub(crate) fn from_matches<I: IntoIterator<Item = T>>(matches: I) -> Self {
        let mut iter = matches.into_iter();
        let Some(first) = iter.next() else {
            return Self::Unknown;
        };
        if iter.next().is_some() {
            Self::Ambiguous
        } else {
            Self::Resolved(first)
        }
    }

    /// Return the uniquely resolved target, or `None` for `Ambiguous`/`Unknown`.
    pub(crate) fn into_resolved(self) -> Option<T> {
        match self {
            Self::Resolved(value) => Some(value),
            Self::Ambiguous | Self::Unknown => None,
        }
    }
}

/// Indexed non-entry-point function definition within a production file.
#[derive(Debug, Clone)]
pub(crate) struct IndexedFunctionDef {
    pub(crate) file_idx: usize,
    pub(crate) params: Vec<String>,
    #[allow(dead_code)]
    pub(crate) is_exported: bool,
}

/// Immutable cross-file symbol index built once from parsed files.
///
/// Test files under `scan_root` are excluded so test mocks and literal test
/// invocations never introduce homonyms or suppress production sinks.
#[derive(Debug)]
pub(crate) struct AnalysisIndex {
    production_file_indices: Vec<usize>,
    function_defs: HashMap<String, Vec<IndexedFunctionDef>>,
    entry_point_defs: Vec<(usize, Vec<String>)>,
    entry_point_names: HashSet<String>,
    call_sites: HashMap<String, Vec<Vec<ArgumentSource>>>,
}

impl AnalysisIndex {
    pub(crate) fn from_parsed_files(parsed_files: &[(PathBuf, ParsedFile)]) -> Self {
        let scan_root = common_parent(parsed_files);
        let mut production_file_indices = Vec::new();
        let mut function_defs: HashMap<String, Vec<IndexedFunctionDef>> = HashMap::new();
        let mut entry_point_defs: Vec<(usize, Vec<String>)> = Vec::new();
        let mut entry_point_names: HashSet<String> = HashSet::new();
        let mut call_sites: HashMap<String, Vec<Vec<ArgumentSource>>> = HashMap::new();

        for (idx, (path, parsed)) in parsed_files.iter().enumerate() {
            if crate::semantics::is_test_file_in(&scan_root, path) {
                continue;
            }
            production_file_indices.push(idx);

            for def in &parsed.function_defs {
                if parsed.entry_points.contains(&def.name) {
                    entry_point_defs.push((idx, def.params.clone()));
                    entry_point_names.insert(def.name.clone());
                    continue;
                }
                function_defs
                    .entry(def.name.clone())
                    .or_default()
                    .push(IndexedFunctionDef {
                        file_idx: idx,
                        params: def.params.clone(),
                        is_exported: def.is_exported,
                    });
            }

            for cs in &parsed.call_sites {
                call_sites
                    .entry(cs.callee.clone())
                    .or_default()
                    .push(cs.arguments.clone());
            }
        }

        Self {
            production_file_indices,
            function_defs,
            entry_point_defs,
            entry_point_names,
            call_sites,
        }
    }

    pub(crate) fn production_file_indices(&self) -> &[usize] {
        &self.production_file_indices
    }

    pub(crate) fn function_defs(&self) -> &HashMap<String, Vec<IndexedFunctionDef>> {
        &self.function_defs
    }

    pub(crate) fn entry_point_defs(&self) -> &[(usize, Vec<String>)] {
        &self.entry_point_defs
    }

    pub(crate) fn call_sites(&self, callee: &str) -> Option<&[Vec<ArgumentSource>]> {
        self.call_sites.get(callee).map(Vec::as_slice)
    }

    /// Resolve an unqualified function name using tri-state semantics.
    ///
    /// A name shared across multiple definitions or colliding with an entry
    /// point resolves to [`SymbolResolution::Ambiguous`].
    pub(crate) fn resolve_function(&self, name: &str) -> SymbolResolution<&IndexedFunctionDef> {
        if self.entry_point_names.contains(name) {
            return SymbolResolution::Ambiguous;
        }
        match self.function_defs.get(name) {
            Some(defs) => SymbolResolution::from_matches(defs.iter()),
            None => SymbolResolution::Unknown,
        }
    }
}

/// Deepest directory containing every parsed file, used to judge test-file
/// conventions relative to the scanned tree instead of its absolute location.
fn common_parent(parsed_files: &[(PathBuf, ParsedFile)]) -> PathBuf {
    let mut parents = parsed_files
        .iter()
        .map(|(path, _)| path.parent().map(PathBuf::from).unwrap_or_default());
    let Some(first) = parents.next() else {
        return PathBuf::new();
    };
    parents.fold(first, |common, parent| {
        common
            .components()
            .zip(parent.components())
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a)
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::FunctionDef;

    fn parsed_with_fn(name: &str, entry_point: bool) -> ParsedFile {
        let mut parsed = ParsedFile::default();
        parsed.function_defs.push(FunctionDef {
            name: name.into(),
            params: vec!["x".into()],
            is_exported: false,
            location: crate::ir::SourceLocation {
                file: PathBuf::from("test.py"),
                line: 1,
                column: 0,
                end_line: None,
                end_column: None,
            },
        });
        if entry_point {
            parsed.entry_points.insert(name.into());
        }
        parsed
    }

    #[test]
    fn symbol_resolution_distinguishes_resolved_ambiguous_and_unknown() {
        assert_eq!(
            SymbolResolution::from_matches(std::iter::empty::<usize>()),
            SymbolResolution::Unknown
        );
        assert_eq!(
            SymbolResolution::from_matches([42usize]),
            SymbolResolution::Resolved(42)
        );
        assert_eq!(
            SymbolResolution::from_matches([1usize, 2]),
            SymbolResolution::Ambiguous
        );
    }

    #[test]
    fn index_resolves_unique_flags_homonyms_and_skips_test_files() {
        let files = vec![
            (
                PathBuf::from("/repo/src/a.py"),
                parsed_with_fn("unique", false),
            ),
            (
                PathBuf::from("/repo/src/b.py"),
                parsed_with_fn("dup", false),
            ),
            (
                PathBuf::from("/repo/src/c.py"),
                parsed_with_fn("dup", false),
            ),
            (
                PathBuf::from("/repo/src/d.py"),
                parsed_with_fn("entry", true),
            ),
            (
                PathBuf::from("/repo/tests/test_a.py"),
                parsed_with_fn("unique", false),
            ),
        ];

        let index = AnalysisIndex::from_parsed_files(&files);
        assert!(matches!(
            index.resolve_function("unique"),
            SymbolResolution::Resolved(def) if def.file_idx == 0
        ));
        assert!(matches!(
            index.resolve_function("dup"),
            SymbolResolution::Ambiguous
        ));
        assert!(matches!(
            index.resolve_function("entry"),
            SymbolResolution::Ambiguous
        ));
        assert!(matches!(
            index.resolve_function("missing"),
            SymbolResolution::Unknown
        ));
    }
}
