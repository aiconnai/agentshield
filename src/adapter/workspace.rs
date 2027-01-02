//! Shared single-walk workspace snapshot, file cache, and parse cache.
//!
//! Matching adapters share the source walk and reuse cached inputs and parses
//! while budget permits. Detection probes, adapter-specific reads and separate
//! analysis passes may still read or parse independently.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::ScanPathFilter;
use crate::coverage::{CoverageRecorder, ParserOutcome};
use crate::error::Result;
use crate::ir::{Language, SourceFile};
use crate::parser::syntax_cache::SyntaxTreeCache;
use crate::parser::{self, ParsedFile};

use super::inventory::TextSource;
use super::walk::{
    CheckedDir, DetectionRoot, code_language, read_optional_text, read_source_file,
    record_unanalyzed_code, source_walker_for,
};

/// Unified per-scan context that opens [`CheckedDir`] once and shares it
/// between speculative framework detection probes and the bounded
/// [`WorkspaceSnapshot`] file/parse/syntax caches.
pub(super) struct ScanContext {
    root: Arc<CheckedDir>,
    workspace: WorkspaceSnapshot,
}

impl ScanContext {
    pub(super) fn open(root: &Path) -> Result<Self> {
        let checked = Arc::new(super::checked_scan_root(root)?);
        let workspace = WorkspaceSnapshot::new(Arc::clone(&checked));
        Ok(Self {
            root: checked,
            workspace,
        })
    }

    pub(super) fn detection_root<'a>(&self, filter: &'a ScanPathFilter) -> DetectionRoot<'a> {
        DetectionRoot::from_shared(Arc::clone(&self.root), filter)
    }

    pub(super) fn workspace_mut(&mut self) -> &mut WorkspaceSnapshot {
        &mut self.workspace
    }

    pub(super) fn into_syntax_cache(self) -> SyntaxTreeCache {
        self.workspace.into_syntax_cache()
    }
}

pub(super) struct WorkspaceSnapshot {
    root: Arc<CheckedDir>,
    remaining_input: usize,
    /// Lazily populated by a single [`source_walker_for`] pass when the first
    /// matching adapter requests walked paths.
    entries: Option<Vec<PathBuf>>,
    /// Source files read on demand, indexed by full path so multiple matching
    /// adapters reuse the exact bytes and hash without re-reading disk.
    source_files: HashMap<PathBuf, SourceFile>,
    /// Optional metadata / manifest texts cached for [`TextSource`].
    extra_texts: HashMap<PathBuf, Option<String>>,
    /// Only retain parses of resident sources.
    parsed_cache: HashMap<(PathBuf, Language), Option<ParsedFile>>,
    /// Shared `tree-sitter` syntax tree cache reused across `TypeScriptParser`,
    /// `composite_flow`, and `interprocedural` enrichment.
    syntax_cache: SyntaxTreeCache,
}

impl WorkspaceSnapshot {
    pub(super) fn new(root: impl Into<Arc<CheckedDir>>) -> Self {
        Self {
            root: root.into(),
            remaining_input: 4 * 1024 * 1024,
            entries: None,
            source_files: HashMap::new(),
            extra_texts: HashMap::new(),
            parsed_cache: HashMap::new(),
            syntax_cache: SyntaxTreeCache::new(),
        }
    }

    // Bounds retained input, not the size of expanded IR or the scan results.
    fn reserve_input(&mut self, size: usize) -> bool {
        if self.source_files.len() + self.extra_texts.len() >= 1024 || size > self.remaining_input {
            return false;
        }
        self.remaining_input -= size;
        true
    }

    pub(super) fn root(&self) -> &CheckedDir {
        &self.root
    }

    pub(super) fn shared_root(&self) -> Arc<CheckedDir> {
        Arc::clone(&self.root)
    }

    /// Return all in-scope regular file paths under the scan root, walking the
    /// filesystem at most once per scan.
    pub(super) fn entries(&mut self, filter: &ScanPathFilter) -> &[PathBuf] {
        if self.entries.is_none() {
            let paths = source_walker_for(&self.root, self.root.path(), filter)
                .map(|entry| entry.path().to_path_buf())
                .collect();
            self.entries = Some(paths);
        }
        self.entries.as_deref().unwrap_or(&[])
    }

    /// Collect matching sources and report unanalyzed code files.
    pub(super) fn collect_matching_sources(
        &mut self,
        filter: &ScanPathFilter,
        keep_language: fn(Language) -> bool,
        adapter_name: &str,
    ) -> Vec<SourceFile> {
        let paths = self.entries(filter).to_vec();
        let coverage = filter.coverage();
        let mut collected = Vec::new();

        for path in paths {
            let ext = path
                .extension()
                .map(|extension| extension.to_string_lossy())
                .unwrap_or_default();
            let lang = Language::from_extension(&ext);
            if !keep_language(lang) || lang == Language::Unknown {
                record_unanalyzed_code(coverage, &path, adapter_name);
                continue;
            }
            if let Some(sf) = self.read_source_cached(&path, lang, coverage, false) {
                collected.push(sf);
            }
        }
        collected
    }

    /// Read one specific path as a [`SourceFile`], serving from cache if an
    /// earlier adapter already read it with the same language.
    pub(super) fn read_source_cached(
        &mut self,
        path: &Path,
        language: Language,
        coverage: &CoverageRecorder,
        optional: bool,
    ) -> Option<SourceFile> {
        if let Some(existing) = self.source_files.get(path)
            && existing.language == language
        {
            return Some(existing.clone());
        }
        let sf = read_source_file(&self.root, path, language, coverage, optional)?;
        if self.reserve_input(sf.content.len()) {
            self.source_files.insert(path.to_path_buf(), sf.clone());
        }
        Some(sf)
    }

    /// Parse `source_files`, reusing any already-parsed [`ParsedFile`] and
    /// populating the shared [`SyntaxTreeCache`].
    pub(super) fn parse_source_files(
        &mut self,
        source_files: &[SourceFile],
        coverage: &CoverageRecorder,
    ) -> Vec<(PathBuf, ParsedFile)> {
        let mut parsed_files = Vec::new();
        for source in source_files {
            let Some(language) = code_language(source.language) else {
                continue;
            };
            let key = (source.path.clone(), source.language);
            let resident = self.source_files.get(&source.path).is_some_and(|sf| {
                sf.language == source.language && sf.content_hash == source.content_hash
            });
            if resident && let Some(cached) = self.parsed_cache.get(&key) {
                if let Some(parsed) = cached {
                    parsed_files.push((source.path.clone(), parsed.clone()));
                }
                continue;
            }

            let parse_result = match source.language {
                #[cfg(feature = "typescript")]
                Language::TypeScript | Language::JavaScript => {
                    Some(parser::typescript::TypeScriptParser.parse_file_with_cache(
                        &source.path,
                        &source.content,
                        Some(&mut self.syntax_cache),
                    ))
                }
                other => parser::parser_for_language(other)
                    .map(|p| p.parse_file_with_status(&source.path, &source.content)),
            };

            let Some(result) = parse_result else {
                coverage.record_parser(
                    &source.path,
                    language,
                    ParserOutcome::Unsupported,
                    Some("no code parser is available".into()),
                );
                if resident {
                    self.parsed_cache.insert(key, None);
                }
                continue;
            };

            let (outcome, detail, cached_parsed) = match result {
                Ok((parsed, status)) => {
                    let outcome = match status {
                        parser::ParseStatus::Complete => (ParserOutcome::Parsed, None),
                        parser::ParseStatus::Partial(reason) => {
                            (ParserOutcome::Partial, Some(reason.into()))
                        }
                    };
                    (outcome.0, outcome.1, Some(parsed))
                }
                Err(error) => {
                    tracing::debug!(file = %source.path.display(), %error, "code parser failed");
                    (
                        ParserOutcome::Failed,
                        Some("code parser returned an error".into()),
                        None,
                    )
                }
            };
            coverage.record_parser(&source.path, language, outcome, detail);
            if resident {
                self.parsed_cache.insert(key, cached_parsed.clone());
            }
            if let Some(parsed) = cached_parsed {
                parsed_files.push((source.path.clone(), parsed));
            }
        }
        parsed_files
    }

    pub(super) fn syntax_cache_mut(&mut self) -> &mut SyntaxTreeCache {
        &mut self.syntax_cache
    }

    pub(super) fn into_syntax_cache(self) -> SyntaxTreeCache {
        self.syntax_cache
    }
}

impl TextSource for WorkspaceSnapshot {
    fn read_text(&mut self, path: &Path, filter: &ScanPathFilter) -> Option<Cow<'_, str>> {
        if self.source_files.contains_key(path) {
            return Some(Cow::Borrowed(&self.source_files[path].content));
        }
        if !self.extra_texts.contains_key(path) {
            let text = read_optional_text(&self.root, path, filter.coverage());
            if !self.reserve_input(text.as_ref().map_or(0, String::len)) {
                return text.map(Cow::Owned);
            }
            self.extra_texts.insert(path.to_path_buf(), text);
        }
        self.extra_texts
            .get(path)
            .and_then(|opt| opt.as_deref())
            .map(Cow::Borrowed)
    }
}

#[test]
fn uncached_inputs_are_still_scanned() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.py");
    std::fs::write(&path, "print(1)").unwrap();
    let mut workspace = WorkspaceSnapshot::new(super::checked_scan_root(dir.path()).unwrap());
    workspace.remaining_input = 1;
    let filter = ScanPathFilter::for_ignore_tests(false);
    assert_eq!(workspace.read_text(&path, &filter).unwrap(), "print(1)");
    let sources = workspace.collect_matching_sources(&filter, |_| true, "test");
    assert_eq!(sources.len(), 1);
    workspace.parse_source_files(&sources, filter.coverage());
    assert!(
        workspace.extra_texts.is_empty()
            && workspace.source_files.is_empty()
            && workspace.parsed_cache.is_empty()
    );
}

#[test]
fn scan_context_shares_single_checked_dir_with_detection_root_and_workspace() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("agent.py"), "from crewai import Agent\n").unwrap();
    let filter = ScanPathFilter::for_ignore_tests(false);
    let mut ctx = ScanContext::open(dir.path()).unwrap();
    let det = ctx.detection_root(&filter);
    assert!(std::sync::Arc::ptr_eq(
        &det.checked,
        &ctx.workspace_mut().shared_root()
    ));
    let sources = ctx
        .workspace_mut()
        .collect_matching_sources(&filter, |_| true, "test");
    assert_eq!(sources.len(), 1);
}
