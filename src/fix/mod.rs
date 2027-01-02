use std::path::{Path, PathBuf};

use crate::error::Result;
use crate::rules::Finding;
pub use crate::rules::finding::{AUTOFIXABLE_RULES, is_rule_autofixable};

pub mod dependencies;
pub mod deserializer;

pub(crate) fn supports_finding(finding: &Finding) -> bool {
    let (Some(loc), Some(evidence)) = (&finding.location, finding.evidence.first()) else {
        return false;
    };
    if loc.line == 0 {
        return false;
    }
    match finding.rule_id.as_str() {
        "SHIELD-016" => {
            loc.file.extension().is_some_and(|ext| ext == "py")
                && deserializer::replacement_for(&evidence.description).is_some()
        }
        "SHIELD-009" => loc
            .file
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|file| dependencies::supports(file, &evidence.description)),
        _ => false,
    }
}

fn selected_fix(
    content: &str,
    file: &Path,
    finding: &Finding,
    pending_import: &mut Option<(usize, &'static str)>,
) -> Option<FixOutput> {
    if !supports_finding(finding) {
        return None;
    }
    match finding.rule_id.as_str() {
        "SHIELD-016" => deserializer::fix_selected(content, file, finding, pending_import),
        "SHIELD-009" => dependencies::fix_selected(content, file, finding),
        _ => None,
    }
}

/// Summary of a fix applied to a single line or AST node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedFix {
    pub rule_id: String,
    pub description: String,
    pub line_number: usize,
}

/// A patch containing original and modified file contents along with applied fixes.
#[derive(Debug, Clone)]
pub struct FilePatch {
    pub file_path: PathBuf,
    pub original_content: String,
    pub modified_content: String,
    pub applied_fixes: Vec<AppliedFix>,
}

impl FilePatch {
    pub fn has_changes(&self) -> bool {
        self.original_content != self.modified_content
    }

    /// Write modified content to disk atomically.
    pub fn write_to_disk(&self) -> std::io::Result<()> {
        self.write(false)
    }

    /// Write a scoped patch if its canonical target still matches the original content.
    pub fn write_if_unchanged(&self) -> std::io::Result<()> {
        self.write(true)
    }

    fn write(&self, require_unchanged: bool) -> std::io::Result<()> {
        let parent = self.file_path.parent().unwrap_or_else(|| Path::new("."));
        let mut temp_file = tempfile::NamedTempFile::new_in(parent)?;

        use std::io::Write;
        temp_file.write_all(self.modified_content.as_bytes())?;
        temp_file.flush()?;
        temp_file.as_file().sync_all()?;

        if let Ok(metadata) = std::fs::metadata(&self.file_path) {
            let _ = temp_file.as_file().set_permissions(metadata.permissions());
        }

        if require_unchanged
            && (self.file_path.canonicalize()? != self.file_path
                || std::fs::read_to_string(&self.file_path)? != self.original_content)
        {
            return Err(std::io::Error::other(
                "The selected file changed during remediation. Rescan before retrying.",
            ));
        }

        temp_file.persist(&self.file_path).map_err(|e| e.error)?;
        Ok(())
    }

    /// Generate a unified diff representation of the patch.
    pub fn render_diff(&self) -> String {
        generate_unified_diff(
            &self.file_path,
            &self.original_content,
            &self.modified_content,
        )
    }
}

/// Core autofix orchestrator.
#[derive(Default)]
pub struct FixEngine;

impl FixEngine {
    pub fn new() -> Self {
        Self
    }

    /// Generate patches for a set of findings across a project root.
    pub fn generate_patches(
        &self,
        findings: &[Finding],
        project_root: &Path,
        filter_rules: Option<&[String]>,
    ) -> Result<Vec<FilePatch>> {
        let mut file_map: std::collections::HashMap<PathBuf, Vec<&Finding>> =
            std::collections::HashMap::new();

        for finding in findings {
            if !rule_is_selected(&finding.rule_id, filter_rules.unwrap_or_default()) {
                continue;
            }

            if let Some(ref loc) = finding.location {
                let resolved_path = if loc.file.exists() {
                    loc.file.clone()
                } else if project_root.join(&loc.file).exists() {
                    project_root.join(&loc.file)
                } else if let Some(file_name) = loc.file.file_name() {
                    if project_root.join(file_name).exists() {
                        project_root.join(file_name)
                    } else {
                        continue;
                    }
                } else {
                    continue;
                };

                let abs_path = resolved_path.canonicalize().unwrap_or(resolved_path);
                file_map.entry(abs_path).or_default().push(finding);
            }
        }

        Ok(file_map
            .into_iter()
            .filter_map(|(file, findings)| generate_file_patch(file, &findings))
            .collect())
    }

    /// Generate a patch confined to a single canonical file path.
    pub fn generate_file_patch(
        &self,
        findings: &[Finding],
        file: &Path,
        rules: &[String],
    ) -> Option<FilePatch> {
        let findings: Vec<_> = findings
            .iter()
            .filter(|finding| {
                rule_is_selected(&finding.rule_id, rules) && finding_is_in_file(finding, file)
            })
            .collect();
        generate_file_patch(file.to_path_buf(), &findings)
    }

    /// Generate a patch for one finding in the requested canonical file.
    pub fn generate_finding_patch(
        &self,
        finding: &Finding,
        file: &Path,
    ) -> Result<Option<FilePatch>> {
        if !finding_is_in_file(finding, file) {
            return Ok(None);
        }
        let content = std::fs::read_to_string(file)?;
        let mut pending_import = None;
        let mut fix = selected_fix(&content, file, finding, &mut pending_import);
        if let (Some(fix), Some((line, import))) = (&mut fix, pending_import)
            && let Some((offset, _)) = source_line(&fix.content, line)
        {
            fix.content.insert_str(offset, import);
        }
        Ok(fix
            .filter(|fix| fix.content != content)
            .map(|fix| FilePatch {
                file_path: file.to_path_buf(),
                original_content: content,
                modified_content: fix.content,
                applied_fixes: fix.fixes,
            }))
    }
}

pub fn finding_is_in_file(finding: &Finding, canonical_file: &Path) -> bool {
    finding.location.as_ref().is_some_and(|location| {
        location
            .file
            .canonicalize()
            .is_ok_and(|path| path == canonical_file)
    })
}

pub fn rule_is_selected(rule_id: &str, rules: &[String]) -> bool {
    rules.is_empty() || rules.iter().any(|rule| rule.eq_ignore_ascii_case(rule_id))
}

fn generate_file_patch(file_path: PathBuf, findings: &[&Finding]) -> Option<FilePatch> {
    if findings.is_empty() || !file_path.is_file() {
        return None;
    }
    let content = std::fs::read_to_string(&file_path).ok()?;
    let mut current_content = content.clone();
    let mut applied_fixes = Vec::new();

    // Never re-enable suppressed findings by applying a rule to the entire file.
    let mut ordered = findings.to_vec();
    ordered.sort_by_key(|f| std::cmp::Reverse(f.location.as_ref().map(|l| l.line)));
    // Insert imports last so the original line numbers remain valid.
    let mut pending_import = None;
    for finding in ordered {
        if let Some(patched) =
            selected_fix(&current_content, &file_path, finding, &mut pending_import)
        {
            current_content = patched.content;
            applied_fixes.extend(patched.fixes);
        }
    }

    if let Some((line, import)) = pending_import {
        let (offset, _) = source_line(&current_content, line)?;
        current_content.insert_str(offset, import);
    }
    (current_content != content).then_some(FilePatch {
        file_path,
        original_content: content,
        modified_content: current_content,
        applied_fixes,
    })
}

/// Helper struct returned by individual fixer modules.
#[derive(Debug, Clone)]
pub struct FixOutput {
    pub content: String,
    pub fixes: Vec<AppliedFix>,
}

/// Isolate a specific source line, excluding its line ending.
fn source_line(content: &str, line_number: usize) -> Option<(usize, &str)> {
    let preceding_lines = line_number.checked_sub(1)?;
    let offset = content
        .split_inclusive('\n')
        .take(preceding_lines)
        .map(str::len)
        .sum();
    Some((offset, content[offset..].lines().next()?))
}

fn replace_source_line(content: &str, offset: usize, line: &str, replacement: &str) -> String {
    let mut updated = content.to_owned();
    updated.replace_range(offset..offset + line.len(), replacement);
    updated
}

/// O(n) common-prefix/common-suffix unified diff generator.
///
/// Trimming both the unchanged prefix and unchanged suffix avoids tail
/// desynchronization on multi-line insertions or replacements so unmodified
/// trailing lines are never leaked into the rendered diff.
pub fn generate_unified_diff(file_path: &Path, original: &str, modified: &str) -> String {
    let orig_lines: Vec<&str> = original.lines().collect();
    let mod_lines: Vec<&str> = modified.lines().collect();

    let mut diff = String::new();
    diff.push_str(&format!("--- a/{}\n", file_path.display()));
    diff.push_str(&format!("+++ b/{}\n", file_path.display()));

    let prefix = orig_lines
        .iter()
        .zip(mod_lines.iter())
        .take_while(|(a, b)| a == b)
        .count();

    let mut orig_end = orig_lines.len();
    let mut mod_end = mod_lines.len();
    while orig_end > prefix
        && mod_end > prefix
        && orig_lines[orig_end - 1] == mod_lines[mod_end - 1]
    {
        orig_end -= 1;
        mod_end -= 1;
    }

    if prefix == orig_end && prefix == mod_end {
        return diff;
    }

    let orig_chunk = &orig_lines[prefix..orig_end];
    let mod_chunk = &mod_lines[prefix..mod_end];
    let start_orig = if orig_chunk.is_empty() {
        prefix
    } else {
        prefix + 1
    };
    let start_mod = if mod_chunk.is_empty() {
        prefix
    } else {
        prefix + 1
    };

    diff.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        start_orig,
        orig_chunk.len(),
        start_mod,
        mod_chunk.len()
    ));

    for line in orig_chunk {
        diff.push_str(&format!("-{line}\n"));
    }
    for line in mod_chunk {
        diff.push_str(&format!("+{line}\n"));
    }

    diff
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn test_write_to_disk_atomic() {
        let temp_dir = tempfile::tempdir().unwrap();
        let file_path = temp_dir.path().join("test_atomic.txt");

        std::fs::write(&file_path, "original").unwrap();

        let patch = FilePatch {
            file_path: file_path.clone(),
            original_content: "original".into(),
            modified_content: "modified".into(),
            applied_fixes: vec![],
        };

        patch.write_to_disk().unwrap();

        let mut content = String::new();
        std::fs::File::open(&file_path)
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert_eq!(content, "modified");
    }

    #[cfg(unix)]
    #[test]
    fn test_write_to_disk_preserves_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = tempfile::tempdir().unwrap();
        let file_path = temp_dir.path().join("test_perms.txt");

        std::fs::write(&file_path, "original").unwrap();
        let mut perms = std::fs::metadata(&file_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&file_path, perms).unwrap();

        let patch = FilePatch {
            file_path: file_path.clone(),
            original_content: "original".into(),
            modified_content: "modified".into(),
            applied_fixes: vec![],
        };

        patch.write_to_disk().unwrap();

        let new_perms = std::fs::metadata(&file_path).unwrap().permissions();
        assert_eq!(new_perms.mode() & 0o777, 0o755);
    }

    #[test]
    fn test_generate_unified_diff() {
        let orig = "line 1\nline 2\nline 3\n";
        let modified = "line 1\nline 2 modified\nline 3\n";
        let diff = generate_unified_diff(Path::new("test.txt"), orig, modified);
        assert!(diff.contains("--- a/test.txt"));
        assert!(diff.contains("+++ b/test.txt"));
        assert!(diff.contains("-line 2\n"));
        assert!(diff.contains("+line 2 modified\n"));
        assert!(
            !diff.contains("-line 3"),
            "unchanged tail must not leak into diff: {diff}"
        );
        assert!(
            !diff.contains("+line 3"),
            "unchanged tail must not leak into diff: {diff}"
        );

        // Multi-line insertion must not desynchronize and leak unchanged tail lines.
        let orig2 = "a\nb\nSECRET_TAIL=keep_private\n";
        let mod2 = "a\nins1\nins2\nb\nSECRET_TAIL=keep_private\n";
        let diff2 = generate_unified_diff(Path::new("t.txt"), orig2, mod2);
        assert!(diff2.contains("+ins1\n+ins2\n"));
        assert!(
            !diff2.contains("SECRET_TAIL"),
            "unchanged trailing line must never leak into diff: {diff2}"
        );
    }

    #[test]
    fn autofixable_rules_match_engine_dispatch() {
        assert_eq!(AUTOFIXABLE_RULES, &["SHIELD-009", "SHIELD-016"]);
        assert!(is_rule_autofixable("SHIELD-009"));
        assert!(is_rule_autofixable("SHIELD-016"));
        assert!(!is_rule_autofixable("SHIELD-003"));
    }
}
