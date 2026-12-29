//! Reusable `tree-sitter` parser and AST cache for TypeScript/JavaScript files.
//!
//! Sharing parsed trees across `TypeScriptParser`, `composite_flow`, and
//! `interprocedural` can avoid reparsing inputs within the cache budget
//! during a scan while reusing a single `tree_sitter::Parser` instance.

#[cfg(feature = "typescript")]
use std::collections::HashMap;
#[cfg(feature = "typescript")]
use std::collections::hash_map::DefaultHasher;
#[cfg(feature = "typescript")]
use std::hash::{Hash, Hasher};
#[cfg(feature = "typescript")]
use std::path::{Path, PathBuf};

#[cfg(feature = "typescript")]
use tree_sitter::{Parser, Tree};

#[cfg(feature = "typescript")]
pub(crate) struct SyntaxTreeCache {
    remaining_input: usize,
    parser: Parser,
    current_is_tsx: Option<bool>,
    trees: HashMap<(PathBuf, usize, u64), Tree>,
}

#[cfg(feature = "typescript")]
impl Default for SyntaxTreeCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "typescript")]
impl SyntaxTreeCache {
    pub(crate) fn new() -> Self {
        Self {
            remaining_input: 4 * 1024 * 1024,
            parser: Parser::new(),
            current_is_tsx: None,
            trees: HashMap::new(),
        }
    }

    /// Return a cached `tree_sitter::Tree` for `(path, content)` or parse once
    /// and store it. `Tree::clone` is an O(1) refcount copy.
    pub(crate) fn parse_ts(&mut self, path: &Path, content: &str) -> Option<Tree> {
        let key = cache_key(path, content);
        if let Some(tree) = self.trees.get(&key) {
            return Some(tree.clone());
        }

        let is_tsx = path
            .extension()
            .is_some_and(|ext| ext == "tsx" || ext == "jsx");
        if self.current_is_tsx != Some(is_tsx) {
            let lang: tree_sitter::Language = if is_tsx {
                tree_sitter_typescript::LANGUAGE_TSX.into()
            } else {
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
            };
            self.parser.set_language(&lang).ok()?;
            self.current_is_tsx = Some(is_tsx);
        }

        let tree = self.parser.parse(content, None)?;
        if self.trees.len() < 256 && content.len() <= self.remaining_input {
            self.remaining_input -= content.len();
            self.trees.insert(key, tree.clone());
        }
        Some(tree)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.trees.len()
    }
}

#[cfg(feature = "typescript")]
fn cache_key(path: &Path, content: &str) -> (PathBuf, usize, u64) {
    let mut hasher = DefaultHasher::new();
    content.hash(&mut hasher);
    (path.to_path_buf(), content.len(), hasher.finish())
}

#[cfg(not(feature = "typescript"))]
#[derive(Default)]
pub(crate) struct SyntaxTreeCache;

#[cfg(not(feature = "typescript"))]
impl SyntaxTreeCache {
    pub(crate) fn new() -> Self {
        Self
    }
}

#[cfg(all(test, feature = "typescript"))]
mod tests {
    use super::*;

    #[test]
    fn syntax_tree_cache_reuses_parsed_tree_for_identical_source() {
        let mut cache = SyntaxTreeCache::new();
        let path = Path::new("server.ts");
        let code = "export function greet(name: string) { return `hi ${name}`; }\n";

        let first = cache.parse_ts(path, code).unwrap();
        let second = cache.parse_ts(path, code).unwrap();
        cache.remaining_input = 0;
        assert!(cache.parse_ts(path, "let changed = true;").is_some());
        assert_eq!(cache.len(), 1);
        assert_eq!(first.root_node().kind(), second.root_node().kind());
        assert_eq!(first.root_node().end_byte(), second.root_node().end_byte());
    }
}
