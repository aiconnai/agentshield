//! Shared single-walk file inventory for adapters.
//!
//! Collects source files once via [`super::walk::source_walker_for`] and
//! caches capped manifest/lockfile reads so metadata, dependency, provenance,
//! and tool loaders never re-walk or re-read the same files from disk.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use crate::config::ScanPathFilter;
use crate::ir::{Language, SourceFile};
use crate::semantics::is_test_file_in;

use super::walk::{read_source_file, record_walk_error, source_walker_for};

/// Shared text reader abstraction so manifest/dependency parsers can read from
/// either a cached [`FileInventory`] or directly from disk with coverage tracking.
pub(crate) trait TextSource {
    fn read_text(&mut self, path: &Path, filter: &ScanPathFilter) -> Option<Cow<'_, str>>;
}

/// Uncached reader backed by [`crate::adapter::read_file_capped_with_coverage`].
pub(crate) struct DirectTextSource;

impl TextSource for DirectTextSource {
    fn read_text(&mut self, path: &Path, filter: &ScanPathFilter) -> Option<Cow<'_, str>> {
        crate::adapter::read_file_capped_with_coverage(path, filter.coverage()).map(Cow::Owned)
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
    root: PathBuf,
    source_files: Vec<SourceFile>,
    by_path: HashMap<PathBuf, usize>,
    extra_texts: HashMap<PathBuf, Option<String>>,
    stats: InventoryStats,
}

impl FileInventory {
    /// Walk `root` once under `filter` and read every allowed source file.
    pub(crate) fn collect(root: &Path, filter: &ScanPathFilter) -> Self {
        let coverage = filter.coverage();
        let mut source_files = Vec::new();
        let mut by_path = HashMap::new();
        let mut disk_reads = 0usize;

        for item in source_walker_for(root, root, filter) {
            let entry = match item {
                Ok(entry) => entry,
                Err(err) => {
                    record_walk_error(coverage, &err);
                    continue;
                }
            };
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if filter.ignore_tests() && is_test_file_in(root, path) {
                continue;
            }
            if !filter.allows_path(root, path) {
                continue;
            }

            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_string())
                .unwrap_or_default();
            let lang = Language::from_extension(&ext);
            if matches!(lang, Language::Unknown) {
                continue;
            }

            if let Some(source_file) = read_source_file(path, lang, coverage) {
                disk_reads += 1;
                let key = inventory_key(root, &source_file.path);
                let idx = source_files.len();
                source_files.push(source_file);
                by_path.insert(key, idx);
            }
        }

        Self {
            root: root.to_path_buf(),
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
        let key = inventory_key(&self.root, path);
        if let Some(&idx) = self.by_path.get(&key) {
            self.stats.cache_hits += 1;
            return Some(&self.source_files[idx].content);
        }
        if self.extra_texts.contains_key(&key) {
            self.stats.cache_hits += 1;
            return self.extra_texts.get(&key).and_then(|opt| opt.as_deref());
        }
        if !path.exists() {
            return None;
        }
        let text = crate::adapter::read_file_capped_with_coverage(path, filter.coverage());
        self.stats.disk_reads += 1;
        self.extra_texts.insert(key.clone(), text);
        self.extra_texts.get(&key).and_then(|opt| opt.as_deref())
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

fn inventory_key(root: &Path, path: &Path) -> PathBuf {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect()
}
