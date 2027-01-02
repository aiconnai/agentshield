//! File-walk policy shared by every adapter.
//!
//! The scanned tree is untrusted input: a package must not be able to hide a
//! payload from the scan with an ignore file, a look-alike tooling directory,
//! deep nesting or an oversized file. This module owns the one policy.
//!
//! * Ignore files (`.gitignore`, `.ignore`, the global gitignore,
//!   `.git/info/exclude`, parent repositories) are never honoured, and hidden
//!   entries are walked.
//! * A directory is pruned only when it demonstrably is a dependency, build or
//!   tooling directory (see [`PRUNED_DIRS`]); everything else is walked.
//! * Files up to [`MAX_SOURCE_FILE_BYTES`] are read whole; larger files are
//!   read up to the cap. Anything pruned, truncated or unreadable is recorded
//!   in the scan's [`CoverageRecorder`] instead of being dropped silently.

mod rooted;

use std::fs::Metadata;
use std::io::{self, Read};
use std::path::Path;

use sha2::Digest;

use crate::config::ScanPathFilter;
use crate::coverage::{CoverageRecorder, DetailedCoverageReason, ParserOutcome};
use crate::ir::{Language, SourceFile};
use crate::semantics::{is_test_directory_in, is_test_file_in};

pub(super) use rooted::{CheckedDir, EntryKind, lexical_absolute};
use rooted::{WalkEntry, root_entry};

/// Largest number of bytes read from one source file (8 MiB). Larger files are
/// scanned up to this size and reported as truncated.
pub(crate) const MAX_SOURCE_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Deepest directory level walked. Symlinks are not followed, so loops cannot
/// occur; this only bounds pathological trees, and reaching it is reported.
pub(crate) const MAX_SOURCE_WALK_DEPTH: usize = 512;

/// A directory the walker prunes, with the evidence it must show first.
pub(crate) struct PrunedDir {
    name: &'static str,
    /// The directory is pruned only if at least one marker is present.
    /// `"x"` is a direct child named `x`; `"*/x"` is `x` inside any child
    /// directory; `"*.ext"` is any child whose name ends with `.ext`.
    markers: &'static [&'static str],
    /// Prune without a marker when the directory is a direct child of the
    /// scan root (the package's own dependencies).
    root_child_always: bool,
}

/// Directories pruned from the walk. This is the single list to edit.
///
/// Trade-off: an ignore file is attacker-controlled, so it cannot decide what
/// is scanned; but without it the walker would descend into dependency and
/// build trees (thousands of files, thousands of findings, a several-fold
/// slowdown). A name alone is also attacker-controlled (`.venv/payload.py`
/// run through `runpy` by a visible `server.py`), so a directory is pruned
/// only when it carries the marker the real tool leaves behind, and every
/// pruned directory is listed in the report's coverage. Markers can be forged,
/// which is why pruning is visible rather than silent.
///
/// `dist` and `build` are deliberately absent: compiled output is how many npm
/// MCP servers are distributed, so pruning them would blind the scanner to the
/// published code. Exclude them with `[scan] exclude = ["dist/**"]` when they
/// are generated from sources that are scanned directly.
pub(crate) const PRUNED_DIRS: &[PrunedDir] = &[
    PrunedDir {
        name: ".git",
        markers: &["HEAD"],
        root_child_always: false,
    },
    PrunedDir {
        name: ".venv",
        markers: &["pyvenv.cfg"],
        root_child_always: false,
    },
    PrunedDir {
        name: "venv",
        markers: &["pyvenv.cfg"],
        root_child_always: false,
    },
    PrunedDir {
        name: ".tox",
        markers: &["*/pyvenv.cfg"],
        root_child_always: false,
    },
    PrunedDir {
        name: ".nox",
        markers: &["*/pyvenv.cfg"],
        root_child_always: false,
    },
    PrunedDir {
        name: "site-packages",
        markers: &["*.dist-info", "*.egg-info"],
        root_child_always: false,
    },
    PrunedDir {
        name: "__pycache__",
        markers: &["*.pyc", "*.pyo"],
        root_child_always: false,
    },
    PrunedDir {
        name: ".mypy_cache",
        markers: &["CACHEDIR.TAG"],
        root_child_always: false,
    },
    PrunedDir {
        name: ".pytest_cache",
        markers: &["CACHEDIR.TAG"],
        root_child_always: false,
    },
    PrunedDir {
        name: ".ruff_cache",
        markers: &["CACHEDIR.TAG"],
        root_child_always: false,
    },
    PrunedDir {
        name: "node_modules",
        markers: &[
            ".package-lock.json",
            ".yarn-integrity",
            ".modules.yaml",
            ".bin",
        ],
        root_child_always: true,
    },
    PrunedDir {
        name: "target",
        markers: &["CACHEDIR.TAG", ".rustc_info.json"],
        root_child_always: false,
    },
    PrunedDir {
        name: ".next",
        markers: &["BUILD_ID", "build-manifest.json", "cache", "trace"],
        root_child_always: false,
    },
    PrunedDir {
        name: ".turbo",
        markers: &["cache", "daemon"],
        root_child_always: false,
    },
];

use std::sync::Arc;

/// A checked directory for speculative framework probes. A missing optional
/// path is normal. Other failures can make a negative detection inconclusive.
pub(super) struct DetectionRoot<'a> {
    pub(super) checked: Arc<CheckedDir>,
    filter: &'a ScanPathFilter,
}

impl<'a> DetectionRoot<'a> {
    pub(super) fn open(root: &Path, filter: &'a ScanPathFilter) -> Option<Self> {
        match CheckedDir::open(root) {
            Ok(checked) => Some(Self::from_checked(checked, filter)),
            Err(error) => {
                record_io_error(filter.coverage(), root, &error);
                None
            }
        }
    }

    pub(super) fn from_checked(checked: CheckedDir, filter: &'a ScanPathFilter) -> Self {
        Self::from_shared(Arc::new(checked), filter)
    }

    pub(super) fn from_shared(checked: Arc<CheckedDir>, filter: &'a ScanPathFilter) -> Self {
        Self { checked, filter }
    }

    pub(super) fn path(&self) -> &Path {
        self.checked.path()
    }

    pub(super) fn ancestor(&self, path: &Path) -> io::Result<Self> {
        let checked = self.checked.ancestor(path)?;
        Ok(Self::from_checked(checked, self.filter))
    }

    pub(super) fn read(&self, path: &Path) -> Option<String> {
        if self.filter.ignore_tests() && is_test_file_in(self.path(), path) {
            return None;
        }
        let (bytes, _) =
            read_capped_bytes(&self.checked, path, self.coverage_for(path), true, None)?;
        Some(decode(bytes))
    }

    pub(super) fn read_python_source(&self, path: &Path) -> Option<String> {
        if path.extension().and_then(|extension| extension.to_str()) == Some("py")
            && !is_test_file_in(self.path(), path)
        {
            self.read(path)
        } else {
            None
        }
    }

    pub(super) fn is_file(&self, path: &Path) -> bool {
        if self.filter.ignore_tests() && is_test_file_in(self.path(), path) {
            return false;
        }
        match self.checked.kind(path) {
            Ok(EntryKind::File) => true,
            Ok(EntryKind::Directory) => false,
            Ok(_) => {
                self.record_probe_error(path, &rooted::unsafe_type());
                false
            }
            Err(error) => {
                self.record_probe_error(path, &error);
                false
            }
        }
    }

    pub(super) fn entries(&self, path: &Path) -> io::Result<Vec<WalkEntry>> {
        if self.filter.ignore_tests() && is_test_directory_in(self.path(), path) {
            return Ok(Vec::new());
        }
        self.checked.entries(path).inspect_err(|error| {
            if !self.filter.excludes_directory(self.path(), path) {
                self.record_probe_error(path, error);
            }
        })
    }

    pub(super) fn walk(&self) -> SourceWalker<'_> {
        SourceWalker::new(&self.checked, self.path(), self.filter, false)
    }

    fn coverage_for(&self, path: &Path) -> Option<&CoverageRecorder> {
        self.filter
            .allows_path(self.path(), path)
            .then(|| self.filter.coverage())
    }

    fn record_probe_error(&self, path: &Path, error: &io::Error) {
        if !optional_probe_miss(error.kind()) {
            if let Some(coverage) = self.coverage_for(path) {
                record_io_error(coverage, path, error);
            }
        }
    }
}

fn optional_probe_miss(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::IsADirectory
    )
}

/// Walk a scan subtree using a boundary anchored at the requested scan root.
pub(super) fn source_walker_for<'a>(
    root: &'a CheckedDir,
    walk_root: &Path,
    filter: &'a ScanPathFilter,
) -> SourceWalker<'a> {
    filter.coverage().record_walk();
    SourceWalker::new(root, walk_root, filter, true)
}

pub(super) struct SourceWalker<'a> {
    root: &'a CheckedDir,
    filter: &'a ScanPathFilter,
    loading: bool,
    pending: Vec<(usize, WalkEntry)>,
}

impl<'a> SourceWalker<'a> {
    fn new(
        root: &'a CheckedDir,
        walk_root: &Path,
        filter: &'a ScanPathFilter,
        loading: bool,
    ) -> Self {
        Self {
            root,
            filter,
            loading,
            pending: vec![(0, root_entry(walk_root))],
        }
    }

    fn record(&self, path: &Path, reason: DetailedCoverageReason, detail: String) {
        if self.loading || reason.is_gap() {
            self.filter
                .coverage()
                .record_detailed(path, reason, Some(detail));
        }
    }
}

impl Iterator for SourceWalker<'_> {
    type Item = WalkEntry;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some((depth, entry)) = self.pending.pop() {
            let path = entry.path();
            let scan_root = self.root.path();
            if entry.kind == EntryKind::Directory {
                if self.filter.ignore_tests() && is_test_directory_in(scan_root, path) {
                    continue;
                }
                let excluded = self.filter.excludes_directory(scan_root, path);
                if depth > 0 && self.loading && excluded {
                    continue;
                }
                if depth >= MAX_SOURCE_WALK_DEPTH {
                    if !excluded {
                        self.record(
                            path,
                            DetailedCoverageReason::DepthLimit,
                            format!("walk stops at depth {MAX_SOURCE_WALK_DEPTH}"),
                        );
                    }
                    continue;
                }
                if let Some(pruned) = pruned_dir(self.root, path, depth) {
                    self.record(
                        path,
                        DetailedCoverageReason::Pruned,
                        format!("{pruned} (dependency or tooling directory)"),
                    );
                    continue;
                }
                match self.root.entries(path) {
                    Ok(entries) => self
                        .pending
                        .extend(entries.into_iter().rev().map(|entry| (depth + 1, entry))),
                    Err(error)
                        if depth == 0
                            && path != scan_root
                            && error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) if !excluded => {
                        record_io_error(self.filter.coverage(), path, &error)
                    }
                    Err(_) => {}
                }
                continue;
            }

            if self.filter.ignore_tests() && is_test_file_in(scan_root, path) {
                continue;
            }
            let allowed = self.filter.allows_path(scan_root, path);
            if self.loading && !allowed {
                continue;
            }
            if matches!(entry.kind, EntryKind::Link | EntryKind::Other) {
                if allowed {
                    self.record(
                        path,
                        DetailedCoverageReason::UnsafePath,
                        "links and special files are excluded".into(),
                    );
                }
                continue;
            }
            if path.file_name().is_some_and(|name| name == ".git") {
                continue;
            }
            return Some(entry);
        }
        None
    }
}

/// Maximum size read from small Git pointer files (`.git`, `commondir`, `gitdir`).
const MAX_GIT_POINTER_BYTES: u64 = 4096;

fn read_small_trimmed_file(root: &CheckedDir, path: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    root.open_file(path)
        .ok()?
        .0
        .take(MAX_GIT_POINTER_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_GIT_POINTER_BYTES {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// Prune genuine linked worktrees belonging to a repository within the scan
/// root. Verify the admin path and its backlink before accepting the marker.
fn is_linked_git_worktree(root: &CheckedDir, dir: &Path) -> bool {
    let Some(pointer) = read_small_trimmed_file(root, &dir.join(".git")) else {
        return false;
    };
    let Some(gitdir) = pointer
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|path| !path.is_empty())
    else {
        return false;
    };
    let (Ok(scan_root), Ok(worktree), Ok(admin)) = (
        lexical_absolute(root.path()),
        lexical_absolute(dir),
        lexical_absolute(&dir.join(gitdir)),
    ) else {
        return false;
    };
    let Some(worktrees) = admin.parent().filter(|path| path.ends_with("worktrees")) else {
        return false;
    };
    let Some(common) = worktrees.parent().filter(|path| path.ends_with(".git")) else {
        return false;
    };
    let Some(repository) = common.parent() else {
        return false;
    };
    if repository == worktree
        || !worktree.starts_with(repository)
        || !repository.starts_with(&scan_root)
    {
        return false;
    }
    let (Ok(admin_rel), Ok(common_rel)) = (
        admin.strip_prefix(&scan_root),
        common.strip_prefix(&scan_root),
    ) else {
        return false;
    };
    let admin_path = root.path().join(admin_rel);
    if !root.is_file(&admin_path.join("HEAD"))
        || !root.is_file(&root.path().join(common_rel).join("HEAD"))
    {
        return false;
    }
    let Some(commondir) = read_small_trimmed_file(root, &admin_path.join("commondir")) else {
        return false;
    };
    if !lexical_absolute(&admin.join(commondir)).is_ok_and(|path| path == common) {
        return false;
    }
    let Some(backlink) = read_small_trimmed_file(root, &admin_path.join("gitdir")) else {
        return false;
    };
    lexical_absolute(&admin.join(backlink)).is_ok_and(|path| path == worktree.join(".git"))
}

fn pruned_dir(root: &CheckedDir, path: &Path, depth: usize) -> Option<&'static str> {
    if depth == 0 {
        return None;
    }
    if let Some(name) = path.file_name().and_then(|os| os.to_str()) {
        if let Some(rule) = PRUNED_DIRS.iter().find(|rule| rule.name == name) {
            let looks_real = (rule.root_child_always && depth == 1)
                || rule
                    .markers
                    .iter()
                    .any(|marker| has_marker(root, path, marker));
            if looks_real {
                return Some(rule.name);
            }
        }
    }
    is_linked_git_worktree(root, path).then_some("git worktree")
}

fn has_marker(root: &CheckedDir, dir: &Path, marker: &str) -> bool {
    if let Some(inner) = marker.strip_prefix("*/") {
        return root.entries(dir).is_ok_and(|entries| {
            entries.into_iter().any(|entry| {
                entry.kind == EntryKind::Directory && has_marker(root, entry.path(), inner)
            })
        });
    }
    if let Some(suffix) = marker.strip_prefix('*') {
        return root.entries(dir).is_ok_and(|entries| {
            entries.into_iter().any(|entry| {
                matches!(entry.kind, EntryKind::File | EntryKind::Directory)
                    && entry
                        .path()
                        .file_name()
                        .is_some_and(|name| name.to_string_lossy().ends_with(suffix))
            })
        });
    }
    root.kind(&dir.join(marker))
        .is_ok_and(|kind| matches!(kind, EntryKind::File | EntryKind::Directory))
}

pub(super) fn record_io_error(coverage: &CoverageRecorder, path: &Path, error: &io::Error) {
    let reason = match error.kind() {
        io::ErrorKind::InvalidInput
        | io::ErrorKind::NotADirectory
        | io::ErrorKind::IsADirectory
        | io::ErrorKind::Unsupported => DetailedCoverageReason::UnsafePath,
        _ => DetailedCoverageReason::Unreadable,
    };
    coverage.record_detailed(path, reason, Some(error.to_string()));
}

fn read_capped_bytes(
    root: &CheckedDir,
    path: &Path,
    coverage: Option<&CoverageRecorder>,
    optional: bool,
    load_artifact: Option<bool>,
) -> Option<(Vec<u8>, u64)> {
    let result = (|| -> io::Result<_> {
        let (mut file, initial) = root.open_file(path)?;
        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_SOURCE_FILE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        let final_metadata = file.metadata()?;
        let observed_size = initial
            .len()
            .max(final_metadata.len())
            .max(bytes.len() as u64);
        Ok((
            bytes,
            observed_size,
            metadata_changed(&initial, &final_metadata),
        ))
    })();
    match result {
        Ok((mut bytes, size, changed)) => {
            if let Some(coverage) = coverage {
                if let Some(artifact) = load_artifact {
                    coverage.record_read(path, bytes.len(), artifact);
                }
                if changed {
                    coverage.record_detailed(
                        path,
                        DetailedCoverageReason::Unreadable,
                        Some("regular file changed while it was being read".into()),
                    );
                }
                if size > MAX_SOURCE_FILE_BYTES {
                    let analyzed_size = (bytes.len() as u64).min(MAX_SOURCE_FILE_BYTES);
                    coverage.record_detailed(
                        path,
                        DetailedCoverageReason::Truncated,
                        Some(format!("scanned the first {analyzed_size} of {size} bytes")),
                    );
                }
            }
            if changed && load_artifact.is_none() {
                return None;
            }
            bytes.truncate(MAX_SOURCE_FILE_BYTES as usize);
            Some((bytes, size))
        }
        Err(error) => {
            if let Some(coverage) = coverage {
                if !optional || !optional_probe_miss(error.kind()) {
                    record_io_error(coverage, path, &error);
                }
            }
            None
        }
    }
}

fn metadata_changed(before: &Metadata, after: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        if (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec()) {
            return true;
        }
    }
    before.len() != after.len() || before.modified().ok() != after.modified().ok()
}

pub(super) fn read_optional_text(
    root: &CheckedDir,
    path: &Path,
    coverage: &CoverageRecorder,
) -> Option<String> {
    let (bytes, _) = read_capped_bytes(root, path, Some(coverage), true, Some(true))?;
    Some(decode(bytes))
}

pub(super) fn code_language(language: Language) -> Option<&'static str> {
    match language {
        Language::Python => Some("Python"),
        Language::TypeScript => Some("TypeScript"),
        Language::JavaScript => Some("JavaScript"),
        Language::Shell => Some("Shell"),
        _ => None,
    }
}

/// Languages that are code but have no parser. Shared by inventory and adapter walks.
fn unsupported_code_language(extension: &str) -> Option<&'static str> {
    match extension.to_ascii_lowercase().as_str() {
        "c" | "h" => Some("C"),
        "cc" | "cpp" | "cxx" | "hpp" => Some("C++"),
        "cs" => Some("C#"),
        "go" => Some("Go"),
        "java" => Some("Java"),
        "kt" | "kts" => Some("Kotlin"),
        "lua" => Some("Lua"),
        "php" => Some("PHP"),
        "rb" => Some("Ruby"),
        "rs" => Some("Rust"),
        "swift" => Some("Swift"),
        _ => None,
    }
}

/// Report a file an adapter walked but does not analyze, when it is code.
///
/// This is the policy the MCP inventory applies: a source file in a language
/// without a parser is a `parser_unsupported` gap, while data files, documents
/// and images are not gaps. A code file in a language that has a parser but
/// that this adapter does not read is recorded as unanalyzed; it stays a gap
/// only if no other adapter parses the same path.
pub(super) fn record_unanalyzed_code(coverage: &CoverageRecorder, path: &Path, adapter: &str) {
    let extension = path
        .extension()
        .map(|extension| extension.to_string_lossy())
        .unwrap_or_default();
    let language = Language::from_extension(&extension);
    if let Some(name) = code_language(language) {
        coverage.record_unanalyzed(
            path,
            name,
            format!("the {adapter} adapter does not analyze {name} files"),
        );
    } else if language == Language::Unknown {
        if let Some(name) = unsupported_code_language(&extension) {
            coverage.record_parser(
                path,
                name,
                ParserOutcome::Unsupported,
                Some("no code parser is available".into()),
            );
        }
    }
}

pub(super) fn read_source_file(
    root: &CheckedDir,
    path: &Path,
    language: Language,
    coverage: &CoverageRecorder,
    optional: bool,
) -> Option<SourceFile> {
    let artifact = code_language(language).is_none();
    let (bytes, size) = read_capped_bytes(root, path, Some(coverage), optional, Some(artifact))?;
    let content_hash = hex::encode(sha2::Sha256::digest(&bytes));
    Some(SourceFile {
        path: path.to_path_buf(),
        language,
        size_bytes: size,
        content_hash,
        content: decode(bytes),
    })
}

fn decode(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}
