//! Shared single-walk file inventory for adapters.
//!
//! Collects source files once via [`super::walk::source_walker_for`] and
//! caches capped manifest/lockfile reads so metadata, dependency, provenance,
//! and tool loaders never re-walk or re-read the same files from disk.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config::ScanPathFilter;
use crate::ir::{Language, SourceFile};

use super::walk::{
    CheckedDir, read_optional_text, read_source_file, record_io_error, record_unanalyzed_code,
    source_walker_for,
};

/// Shared text reader abstraction so manifest/dependency parsers can read from
/// either a cached [`FileInventory`] or directly from disk with coverage tracking.
pub(crate) trait TextSource {
    fn read_text(&mut self, path: &Path, filter: &ScanPathFilter) -> Option<Cow<'_, str>>;
}

/// Uncached reader for metadata in a checked directory.
pub(crate) struct DirectTextSource(std::io::Result<CheckedDir>);

impl DirectTextSource {
    pub(crate) fn new(root: &Path) -> Self {
        Self(CheckedDir::open(root))
    }
}

impl TextSource for DirectTextSource {
    fn read_text(&mut self, path: &Path, filter: &ScanPathFilter) -> Option<Cow<'_, str>> {
        match &self.0 {
            Ok(root) => read_optional_text(root, path, filter.coverage()).map(Cow::Owned),
            Err(error) => {
                record_io_error(filter.coverage(), path, error);
                None
            }
        }
    }
}

impl TextSource for FileInventory {
    fn read_text(&mut self, path: &Path, filter: &ScanPathFilter) -> Option<Cow<'_, str>> {
        FileInventory::read_text(self, path, filter).map(Cow::Borrowed)
    }
}

/// Instrumentation counters for a single [`FileInventory`] lifecycle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct InventoryStats {
    pub(crate) walks: usize,
    pub(crate) disk_reads: usize,
    pub(crate) cache_hits: usize,
}

/// Cached source and manifest inventory rooted at a scan directory.
pub(crate) struct FileInventory {
    root: Arc<CheckedDir>,
    source_files: Vec<SourceFile>,
    by_path: HashMap<PathBuf, usize>,
    extra_texts: HashMap<PathBuf, Option<String>>,
    stats: InventoryStats,
}

impl FileInventory {
    /// Cache known metadata names without walking or reading the tree.
    pub(super) fn for_metadata(root: impl Into<Arc<CheckedDir>>) -> Self {
        Self {
            root: root.into(),
            source_files: Vec::new(),
            by_path: HashMap::new(),
            extra_texts: HashMap::new(),
            stats: InventoryStats::default(),
        }
    }

    /// Walk `root` once under `filter` and read every allowed source file.
    pub(crate) fn collect_matching(
        root: &Path,
        filter: &ScanPathFilter,
        keep_language: fn(Language) -> bool,
    ) -> std::io::Result<Self> {
        let root = CheckedDir::open(root)?;
        Ok(Self::collect_checked(root, filter, keep_language))
    }

    pub(super) fn collect_checked(
        root: impl Into<Arc<CheckedDir>>,
        filter: &ScanPathFilter,
        keep_language: fn(Language) -> bool,
    ) -> Self {
        let root = root.into();
        let coverage = filter.coverage();
        let mut source_files = Vec::new();
        let mut by_path = HashMap::new();
        let mut disk_reads = 0usize;

        for entry in source_walker_for(&root, root.path(), filter) {
            let path = entry.path();
            let ext = path
                .extension()
                .map(|extension| extension.to_string_lossy())
                .unwrap_or_default();
            let lang = Language::from_extension(&ext);
            if !keep_language(lang) || lang == Language::Unknown {
                record_unanalyzed_code(coverage, path, "inventory");
                continue;
            }

            if let Some(source_file) = read_source_file(&root, path, lang, coverage, false) {
                disk_reads += 1;
                let idx = source_files.len();
                by_path.insert(source_file.path.clone(), idx);
                source_files.push(source_file);
            }
        }

        Self {
            root,
            source_files,
            by_path,
            extra_texts: HashMap::new(),
            stats: InventoryStats {
                walks: 1,
                disk_reads,
                cache_hits: 0,
            },
        }
    }

    /// Return the text contents of `path`, serving from the in-memory inventory
    /// when already collected or reading once (capped, with coverage tracking).
    pub(crate) fn read_text(&mut self, path: &Path, filter: &ScanPathFilter) -> Option<&str> {
        if let Some(&idx) = self.by_path.get(path) {
            self.stats.cache_hits += 1;
            return Some(&self.source_files[idx].content);
        }
        if self.extra_texts.contains_key(path) {
            self.stats.cache_hits += 1;
            return self.extra_texts.get(path).and_then(|opt| opt.as_deref());
        }
        let text = read_optional_text(&self.root, path, filter.coverage());
        self.stats.disk_reads += usize::from(text.is_some());
        self.extra_texts.insert(path.to_path_buf(), text);
        self.extra_texts.get(path).and_then(|opt| opt.as_deref())
    }

    pub(crate) fn source_files(&self) -> &[SourceFile] {
        &self.source_files
    }

    pub(crate) fn into_source_files(self) -> Vec<SourceFile> {
        self.source_files
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> InventoryStats {
        self.stats
    }
}
