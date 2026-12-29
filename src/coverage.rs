//! File and parser coverage for a scan of an untrusted tree.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use serde::Serialize;

/// Maximum number of entries serialized into reports. The total is always
/// reported separately.
pub const MAX_REPORTED_COVERAGE_ENTRIES: usize = 100;

/// Why a path was not (fully) scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageReason {
    /// A well-known dependency, build or tooling directory that was pruned.
    /// Informational: it is excluded on purpose.
    Pruned,
    /// The file exceeds the size cap; only its head was scanned.
    Truncated,
    /// The walk stopped at the depth limit; deeper entries were not visited.
    DepthLimit,
    /// The file or directory could not be read.
    Unreadable,
}

impl CoverageReason {
    /// Stable machine-readable name, identical to the JSON value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pruned => "pruned",
            Self::Truncated => "truncated",
            Self::DepthLimit => "depth_limit",
            Self::Unreadable => "unreadable",
        }
    }

    /// True when the reason is a real gap in coverage rather than a
    /// deliberate, informational exclusion.
    pub const fn is_gap(self) -> bool {
        !matches!(self, Self::Pruned)
    }
}

/// One path that was not (fully) scanned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoverageEntry {
    /// Path relative to the scan root, with `/` separators.
    pub path: String,
    pub reason: CoverageReason,
    /// Human-readable detail, for example the size that was truncated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Scan coverage in the original library API shape.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScanCoverage {
    pub skipped: Vec<CoverageEntry>,
}

impl ScanCoverage {
    /// Entries that are real gaps (everything except deliberate pruning).
    pub fn gaps(&self) -> impl Iterator<Item = &CoverageEntry> {
        self.skipped.iter().filter(|entry| entry.reason.is_gap())
    }

    pub fn is_empty(&self) -> bool {
        self.skipped.is_empty()
    }
}

/// Why a path had incomplete coverage, including analysis outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DetailedCoverageReason {
    Pruned,
    Truncated,
    DepthLimit,
    Unreadable,
    /// The path could not be opened safely as a regular file or directory.
    UnsafePath,
    /// A parser recovered source or used a limited parser implementation.
    ParserPartial,
    /// A code parser did not produce analysis facts.
    ParserFailed,
    /// An in-scope code file lacks an available parser.
    ParserUnsupported,
    /// An analysis phase reached a work bound.
    AnalysisLimit,
}

impl DetailedCoverageReason {
    /// Stable machine-readable name, identical to the JSON value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsafePath => "unsafe_path",
            Self::ParserPartial => "parser_partial",
            Self::ParserFailed => "parser_failed",
            Self::ParserUnsupported => "parser_unsupported",
            Self::AnalysisLimit => "analysis_limit",
            _ => self.legacy_reason().as_str(),
        }
    }

    /// True for an incomplete observation. Deliberate pruning is informational.
    pub const fn is_gap(self) -> bool {
        !matches!(self, Self::Pruned)
    }

    const fn legacy_reason(self) -> CoverageReason {
        match self {
            Self::Pruned => CoverageReason::Pruned,
            Self::Truncated => CoverageReason::Truncated,
            Self::DepthLimit => CoverageReason::DepthLimit,
            _ => CoverageReason::Unreadable,
        }
    }
}

impl From<CoverageReason> for DetailedCoverageReason {
    fn from(reason: CoverageReason) -> Self {
        match reason {
            CoverageReason::Pruned => Self::Pruned,
            CoverageReason::Truncated => Self::Truncated,
            CoverageReason::DepthLimit => Self::DepthLimit,
            CoverageReason::Unreadable => Self::Unreadable,
        }
    }
}

/// Detailed coverage for a path relative to the scan root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetailedCoverageEntry {
    pub path: String,
    pub reason: DetailedCoverageReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Outcomes of code parsing, counted once per path. If adapters observed
/// different outcomes for a path, the least complete outcome is reported.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ParserCoverage {
    pub parsed: usize,
    pub partial: usize,
    pub failed: usize,
    pub unsupported: usize,
    /// Languages for which a code parser returned analysis facts.
    pub languages: BTreeSet<&'static str>,
}

/// Work performed while loading targets. Counts include repeated work by
/// different adapters. Speculative detection reads are excluded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ScanLoadWork {
    pub walks: usize,
    pub file_reads: usize,
    pub bytes_read: u64,
    pub parser_runs: usize,
    /// Source text bytes retained by the report, including files shared by targets.
    pub retained_source_bytes: u64,
}

/// Files and analysis outcomes observed while loading the scan targets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScanCoverageDetails {
    pub skipped: Vec<DetailedCoverageEntry>,
    pub parser: ParserCoverage,
    /// Number of distinct non-code artifacts read while loading targets.
    pub artifacts_read: usize,
    /// Number of distinct dependency lockfiles represented in the scan.
    pub lockfiles_detected: usize,
    pub load_work: ScanLoadWork,
}

impl ScanCoverageDetails {
    /// Entries that are real gaps (everything except deliberate pruning).
    pub fn gaps(&self) -> impl Iterator<Item = &DetailedCoverageEntry> {
        self.skipped.iter().filter(|entry| entry.reason.is_gap())
    }

    pub fn is_empty(&self) -> bool {
        self.skipped.is_empty()
    }
}

impl From<ScanCoverageDetails> for ScanCoverage {
    fn from(coverage: ScanCoverageDetails) -> Self {
        let mut entries = BTreeMap::new();
        for entry in coverage.skipped {
            let reason = entry.reason.legacy_reason();
            let detail = if entry.reason.as_str() == reason.as_str() {
                entry.detail
            } else if let Some(detail) = entry.detail {
                Some(format!("{}: {detail}", entry.reason.as_str()))
            } else {
                Some(entry.reason.as_str().into())
            };
            let current: &mut Option<String> = entries.entry((entry.path, reason)).or_default();
            if let Some(detail) = detail {
                if let Some(current) = current {
                    current.push_str(". ");
                    current.push_str(&detail);
                } else {
                    *current = Some(detail);
                }
            }
        }
        Self {
            skipped: entries
                .into_iter()
                .map(|((path, reason), detail)| CoverageEntry {
                    path,
                    reason,
                    detail,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ParserOutcome {
    Parsed,
    Partial,
    Failed,
    Unsupported,
}

/// One normalized parser observation per path in a full coverage report.
#[derive(Debug, Serialize)]
pub struct ParserEntry {
    pub path: String,
    pub language: &'static str,
    pub outcome: ParserOutcome,
}

/// Full machine-readable coverage report (`scan-coverage-v1`).
#[derive(Debug, Serialize)]
pub struct CoverageReport<'a> {
    pub schema_version: &'static str,
    pub coverage: &'a ScanCoverageDetails,
    pub inventory: &'a [ParserEntry],
    pub by_language: BTreeMap<&'static str, usize>,
    pub gaps_by_reason: BTreeMap<&'static str, usize>,
    pub gaps_by_directory: BTreeMap<&'a str, usize>,
}

impl<'a> CoverageReport<'a> {
    /// Build a full coverage report summarizing parser inventory and coverage gaps.
    pub fn new(coverage: &'a ScanCoverageDetails, inventory: &'a [ParserEntry]) -> Self {
        let mut report = Self {
            schema_version: "scan-coverage-v1",
            coverage,
            inventory,
            by_language: BTreeMap::new(),
            gaps_by_reason: BTreeMap::new(),
            gaps_by_directory: BTreeMap::new(),
        };
        for entry in inventory {
            *report.by_language.entry(entry.language).or_default() += 1;
        }
        for gap in coverage.gaps() {
            *report
                .gaps_by_reason
                .entry(gap.reason.as_str())
                .or_default() += 1;
            let dir = gap.path.split_once('/').map_or(".", |(dir, _)| dir);
            *report.gaps_by_directory.entry(dir).or_default() += 1;
        }
        report
    }
}

#[derive(Debug, Default)]
struct CoverageEvents {
    skipped: BTreeMap<(PathBuf, DetailedCoverageReason), Option<String>>,
    parser: BTreeMap<PathBuf, (ParserOutcome, &'static str)>,
    /// Code files an adapter walked but chose not to analyze. A file another
    /// adapter did analyze is not a gap, so these are resolved at snapshot time.
    unanalyzed: BTreeMap<PathBuf, (&'static str, String)>,
    artifacts: BTreeSet<PathBuf>,
    load_work: ScanLoadWork,
}

/// Thread-safe collector shared by every adapter through the
/// [`ScanPathFilter`](crate::config::ScanPathFilter). Cloning shares the log.
#[derive(Debug, Clone, Default)]
pub struct CoverageRecorder {
    events: Arc<Mutex<CoverageEvents>>,
}

impl CoverageRecorder {
    /// Record a skipped path. Recording the same path and reason again (several
    /// adapters can walk the same tree) keeps a single entry.
    pub fn record(&self, path: &Path, reason: CoverageReason, detail: Option<String>) {
        self.record_detailed(path, reason.into(), detail);
    }

    /// Record a path with a detailed coverage reason.
    pub fn record_detailed(
        &self,
        path: &Path,
        reason: DetailedCoverageReason,
        detail: Option<String>,
    ) {
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        events
            .skipped
            .entry((path.to_path_buf(), reason))
            .or_insert(detail);
    }

    pub(crate) fn record_parser(
        &self,
        path: &Path,
        language: &'static str,
        outcome: ParserOutcome,
        detail: Option<String>,
    ) {
        let reason = match outcome {
            ParserOutcome::Parsed => None,
            ParserOutcome::Partial => Some(DetailedCoverageReason::ParserPartial),
            ParserOutcome::Failed => Some(DetailedCoverageReason::ParserFailed),
            ParserOutcome::Unsupported => Some(DetailedCoverageReason::ParserUnsupported),
        };
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if outcome != ParserOutcome::Unsupported {
            events.load_work.parser_runs += 1;
        }
        events
            .parser
            .entry(path.to_path_buf())
            .and_modify(|observed| *observed = (*observed).max((outcome, language)))
            .or_insert((outcome, language));
        if let Some(reason) = reason {
            events
                .skipped
                .entry((path.to_path_buf(), reason))
                .or_insert(detail);
        }
    }

    /// Record a code file that the calling adapter walked but does not analyze.
    ///
    /// Several adapters can match one tree, and another one may parse the same
    /// file. The entry therefore becomes a `parser_unsupported` gap only if no
    /// adapter recorded a parser outcome for the path by the time the coverage
    /// is snapshotted.
    pub(crate) fn record_unanalyzed(
        &self,
        path: &Path,
        language: &'static str,
        detail: impl Into<String>,
    ) {
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        events
            .unanalyzed
            .entry(path.to_path_buf())
            .or_insert((language, detail.into()));
    }

    pub(crate) fn record_walk(&self) {
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        events.load_work.walks += 1;
    }

    pub(crate) fn record_read(&self, path: &Path, bytes: usize, artifact: bool) {
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        events.load_work.file_reads += 1;
        events.load_work.bytes_read += bytes as u64;
        if artifact {
            events.artifacts.insert(path.to_path_buf());
        }
    }

    /// Snapshot the log with paths made relative to `root`.
    pub fn snapshot(&self, root: &Path) -> ScanCoverage {
        self.snapshot_details(root).into()
    }

    /// Snapshot filesystem and parser coverage with paths relative to `root`.
    pub fn snapshot_details(&self, root: &Path) -> ScanCoverageDetails {
        self.snapshot_with_inventory(root, None)
    }

    pub(crate) fn snapshot_with_inventory(
        &self,
        root: &Path,
        mut inventory: Option<&mut Vec<ParserEntry>>,
    ) -> ScanCoverageDetails {
        let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        let mut skipped: Vec<_> = events
            .skipped
            .iter()
            .map(|((path, reason), detail)| DetailedCoverageEntry {
                path: relative_display(&canonical_root, root, path),
                reason: *reason,
                detail: detail.clone(),
            })
            .collect();
        let mut parser_outcomes = events.parser.clone();
        for (path, (language, detail)) in &events.unanalyzed {
            if parser_outcomes.contains_key(path) {
                continue;
            }
            parser_outcomes.insert(path.clone(), (ParserOutcome::Unsupported, *language));
            skipped.push(DetailedCoverageEntry {
                path: relative_display(&canonical_root, root, path),
                reason: DetailedCoverageReason::ParserUnsupported,
                detail: Some(detail.clone()),
            });
        }
        skipped.sort_by(|a, b| (&a.path, a.reason).cmp(&(&b.path, b.reason)));
        let mut parser = ParserCoverage::default();
        for (path, &(outcome, language)) in &parser_outcomes {
            if let Some(entries) = inventory.as_mut() {
                entries.push(ParserEntry {
                    path: relative_display(&canonical_root, root, path),
                    language,
                    outcome,
                });
            }
            match outcome {
                ParserOutcome::Parsed => parser.parsed += 1,
                ParserOutcome::Partial => parser.partial += 1,
                ParserOutcome::Failed => parser.failed += 1,
                ParserOutcome::Unsupported => parser.unsupported += 1,
            }
            if matches!(outcome, ParserOutcome::Parsed | ParserOutcome::Partial) {
                parser.languages.insert(language);
            }
        }
        ScanCoverageDetails {
            skipped,
            parser,
            artifacts_read: events.artifacts.len(),
            lockfiles_detected: 0,
            load_work: events.load_work,
        }
    }
}

fn relative_display(canonical_root: &Path, root: &Path, path: &Path) -> String {
    let relative = path
        .strip_prefix(root)
        .or_else(|_| path.strip_prefix(canonical_root))
        .unwrap_or(path);
    let parts: Vec<String> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unanalyzed_file_becomes_a_parser_unsupported_gap() {
        let recorder = CoverageRecorder::default();
        let root = Path::new("/scan");
        recorder.record_unanalyzed(&root.join("run.js"), "JavaScript", "not analyzed");

        let coverage = recorder.snapshot_details(root);

        assert_eq!(coverage.parser.unsupported, 1);
        assert_eq!(
            coverage.skipped,
            vec![DetailedCoverageEntry {
                path: "run.js".into(),
                reason: DetailedCoverageReason::ParserUnsupported,
                detail: Some("not analyzed".into()),
            }]
        );
    }

    #[test]
    fn unanalyzed_file_that_another_adapter_parsed_is_not_a_gap() {
        let recorder = CoverageRecorder::default();
        let root = Path::new("/scan");
        let path = root.join("server.ts");
        recorder.record_unanalyzed(&path, "TypeScript", "not analyzed");
        recorder.record_parser(&path, "TypeScript", ParserOutcome::Parsed, None);

        let coverage = recorder.snapshot_details(root);

        assert!(coverage.skipped.is_empty(), "{coverage:?}");
        assert_eq!(coverage.parser.parsed, 1);
        assert_eq!(coverage.parser.unsupported, 0);
    }

    #[test]
    fn unanalyzed_file_that_another_adapter_failed_to_parse_keeps_the_failure() {
        let recorder = CoverageRecorder::default();
        let root = Path::new("/scan");
        let path = root.join("server.ts");
        recorder.record_unanalyzed(&path, "TypeScript", "not analyzed");
        recorder.record_parser(
            &path,
            "TypeScript",
            ParserOutcome::Failed,
            Some("boom".into()),
        );

        let coverage = recorder.snapshot_details(root);

        assert_eq!(coverage.skipped.len(), 1, "{coverage:?}");
        assert_eq!(
            coverage.skipped[0].reason,
            DetailedCoverageReason::ParserFailed
        );
        assert_eq!(coverage.parser.failed, 1);
        assert_eq!(coverage.parser.unsupported, 0);
    }

    #[test]
    fn unanalyzed_file_is_reported_once_across_adapters() {
        let recorder = CoverageRecorder::default();
        let root = Path::new("/scan");
        let path = root.join("run.js");
        recorder.record_unanalyzed(&path, "JavaScript", "first adapter");
        recorder.record_unanalyzed(&path, "JavaScript", "second adapter");

        let coverage = recorder.snapshot_details(root);

        assert_eq!(coverage.skipped.len(), 1, "{coverage:?}");
        assert_eq!(coverage.parser.unsupported, 1);
    }
}
