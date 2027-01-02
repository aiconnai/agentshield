use std::path::{Path, PathBuf};

use crate::adapter::walk::{
    CheckedDir, DetectionRoot, EntryKind, read_source_file, record_unanalyzed_code,
    source_walker_for,
};
use crate::adapter::workspace::WorkspaceSnapshot;
use crate::config::ScanPathFilter;
use crate::error::Result;
use crate::ir::taint_builder::build_data_surface;
use crate::ir::*;

/// OpenClaw Skills adapter.
///
/// Detects by presence of `SKILL.md` at repository root or under
/// `.agents/skills/<skill-name>/SKILL.md`.
pub struct OpenClawAdapter;

impl super::Adapter for OpenClawAdapter {
    fn framework(&self) -> Framework {
        Framework::OpenClaw
    }

    fn detect(&self, root: &Path) -> bool {
        self.detect_with_filter(root, &ScanPathFilter::for_ignore_tests(false))
    }

    fn detect_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> bool {
        DetectionRoot::open(root, filter)
            .is_some_and(|root| !find_openclaw_skill_roots(&root).is_empty())
    }

    fn load(&self, root: &Path, ignore_tests: bool) -> Result<Vec<ScanTarget>> {
        let filter = ScanPathFilter::for_ignore_tests(ignore_tests);
        self.load_with_filter(root, &filter)
    }

    fn load_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> Result<Vec<ScanTarget>> {
        let checked = CheckedDir::open(root)?;
        let root = DetectionRoot::from_checked(checked, filter);
        let skill_roots = find_openclaw_skill_roots(&root);
        Ok(skill_roots
            .iter()
            .map(|skill_root| load_skill_target(&root.checked, skill_root, &skill_roots, filter))
            .collect())
    }
}

impl OpenClawAdapter {
    pub(super) fn detect_in(&self, directory: &DetectionRoot<'_>) -> bool {
        !find_openclaw_skill_roots(directory).is_empty()
    }

    pub(super) fn load_with_workspace(
        &self,
        _root: &Path,
        filter: &ScanPathFilter,
        workspace: &mut WorkspaceSnapshot,
    ) -> Result<Vec<ScanTarget>> {
        let det_root = DetectionRoot::from_shared(workspace.shared_root(), filter);
        let skill_roots = find_openclaw_skill_roots(&det_root);

        Ok(skill_roots
            .iter()
            .map(|skill_root| {
                let name = skill_root
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "openclaw-skill".to_owned());
                let mut source_files = Vec::new();
                // Pruning and the depth budget are relative to each skill.
                for entry in source_walker_for(&det_root.checked, skill_root, filter) {
                    let path = entry.path();
                    if skill_roots.iter().any(|other| {
                        other != skill_root
                            && other.starts_with(skill_root)
                            && path.starts_with(other)
                    }) {
                        continue;
                    }
                    let extension = path
                        .extension()
                        .map(|extension| extension.to_string_lossy())
                        .unwrap_or_default();
                    let language = Language::from_extension(&extension);
                    if !matches!(
                        language,
                        Language::Python | Language::Shell | Language::Markdown
                    ) {
                        record_unanalyzed_code(filter.coverage(), path, "OpenClaw");
                        continue;
                    }
                    if let Some(sf) =
                        workspace.read_source_cached(path, language, filter.coverage(), false)
                    {
                        source_files.push(sf);
                    }
                }
                let execution = super::pipeline::build_execution_surface_with_workspace(
                    &source_files,
                    filter.coverage(),
                    workspace,
                );
                let tools = Vec::new();
                let data = build_data_surface(&tools, &execution);
                ScanTarget {
                    name,
                    framework: Framework::OpenClaw,
                    root_path: skill_root.to_path_buf(),
                    tools,
                    execution,
                    data,
                    dependencies: Default::default(),
                    provenance: Default::default(),
                    source_files,
                }
            })
            .collect())
    }
}

fn load_skill_target(
    scan_root: &CheckedDir,
    skill_root: &Path,
    all_skill_roots: &[PathBuf],
    filter: &ScanPathFilter,
) -> ScanTarget {
    let name = skill_root
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "openclaw-skill".to_owned());
    let source_files = collect_skill_source_files(scan_root, skill_root, all_skill_roots, filter);
    let execution = super::pipeline::build_execution_surface(&source_files, filter.coverage());
    let tools = Vec::new();
    let data = build_data_surface(&tools, &execution);

    ScanTarget {
        name,
        framework: Framework::OpenClaw,
        root_path: skill_root.to_path_buf(),
        tools,
        execution,
        data,
        dependencies: Default::default(),
        provenance: Default::default(),
        source_files,
    }
}

fn collect_skill_source_files(
    scan_root: &CheckedDir,
    skill_root: &Path,
    other_skill_roots: &[PathBuf],
    filter: &ScanPathFilter,
) -> Vec<SourceFile> {
    let mut source_files = Vec::new();

    for entry in source_walker_for(scan_root, skill_root, filter) {
        let path = entry.path();
        // A nested skill is its own target.
        if other_skill_roots.iter().any(|other| {
            other != skill_root && other.starts_with(skill_root) && path.starts_with(other)
        }) {
            continue;
        }

        let extension = path
            .extension()
            .map(|extension| extension.to_string_lossy())
            .unwrap_or_default();
        let language = Language::from_extension(&extension);
        if !matches!(
            language,
            Language::Python | Language::Shell | Language::Markdown
        ) {
            // Not read, so say so instead of hiding the file from the report.
            record_unanalyzed_code(filter.coverage(), path, "OpenClaw");
            continue;
        }

        if let Some(source_file) =
            read_source_file(scan_root, path, language, filter.coverage(), false)
        {
            source_files.push(source_file);
        }
    }

    source_files
}

fn find_openclaw_skill_roots(root: &DetectionRoot<'_>) -> Vec<PathBuf> {
    let mut skills = Vec::new();

    if root.is_file(&root.path().join("SKILL.md")) {
        skills.push(root.path().to_path_buf());
    }

    let agents_dir = root.path().join(".agents").join("skills");
    if let Ok(entries) = root.entries(&agents_dir) {
        for entry in entries {
            if entry.kind == EntryKind::Directory && root.is_file(&entry.path().join("SKILL.md")) {
                skills.push(entry.path().to_path_buf());
            }
        }
    }

    skills.sort();
    skills.dedup();
    skills
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::OpenClawAdapter;
    use crate::adapter::Adapter;
    use tempfile::tempdir;

    fn write_skill(root: &Path, name: &str, source: &str) -> PathBuf {
        let skill_root = root.join(".agents").join("skills").join(name);
        std::fs::create_dir_all(&skill_root).expect("create skill dir");
        std::fs::write(skill_root.join("SKILL.md"), format!("# {name}\n"))
            .expect("write skill file");
        std::fs::write(skill_root.join("tool.py"), source).expect("write source file");
        skill_root
    }

    #[test]
    fn workspace_preserves_skill_relative_pruning() {
        let temp = tempdir().unwrap();
        let root = temp.path();
        write_skill(root, "node_modules", "print(1)");
        let filter = crate::config::ScanPathFilter::for_ignore_tests(false);
        let mut workspace = super::WorkspaceSnapshot::new(super::CheckedDir::open(root).unwrap());
        let targets = OpenClawAdapter
            .load_with_workspace(root, &filter, &mut workspace)
            .unwrap();
        assert_eq!(targets[0].source_files.len(), 2);
    }

    #[test]
    fn detects_agents_skills_layout() {
        let temp = tempdir().expect("create tempdir");
        let skill_root = write_skill(temp.path(), "mbras-harness", "def process():\n    pass\n");

        let adapter = OpenClawAdapter;
        let root = temp.path();

        assert!(adapter.detect(root));

        let targets = adapter
            .load(root, false)
            .expect("openclaw load should succeed");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].name, "mbras-harness");
        assert_eq!(targets[0].root_path, skill_root);
        assert!(!targets[0].source_files.is_empty());
    }

    #[test]
    fn loads_each_skill_as_an_isolated_target_in_stable_order() {
        let temp = tempdir().expect("create tempdir");
        let alpha = write_skill(
            temp.path(),
            "alpha",
            "import subprocess\nsubprocess.run(user_input, shell=True)\n",
        );
        let zulu = write_skill(
            temp.path(),
            "zulu",
            "import requests\nrequests.get(user_url)\n",
        );

        let targets = OpenClawAdapter
            .load(temp.path(), false)
            .expect("load isolated skills");

        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].name, "alpha");
        assert_eq!(targets[0].root_path, alpha);
        assert!(
            targets[0]
                .source_files
                .iter()
                .all(|source| source.path.starts_with(&targets[0].root_path))
        );
        assert!(!targets[0].execution.commands.is_empty());
        assert!(targets[0].execution.network_operations.is_empty());

        assert_eq!(targets[1].name, "zulu");
        assert_eq!(targets[1].root_path, zulu);
        assert!(
            targets[1]
                .source_files
                .iter()
                .all(|source| source.path.starts_with(&targets[1].root_path))
        );
        assert!(targets[1].execution.commands.is_empty());
        assert!(!targets[1].execution.network_operations.is_empty());
    }

    #[test]
    fn does_not_treat_deeper_nested_skill_as_direct_layout() {
        let temp = tempdir().expect("create tempdir");
        let nested = temp
            .path()
            .join(".agents")
            .join("skills")
            .join("group")
            .join("nested");
        std::fs::create_dir_all(&nested).expect("create nested dir");
        std::fs::write(nested.join("SKILL.md"), "# nested\n").expect("write nested skill");

        assert!(!OpenClawAdapter.detect(temp.path()));
    }

    #[test]
    fn root_skill_and_agents_skill_remain_separate_targets() {
        let temp = tempdir().expect("create tempdir");
        std::fs::write(temp.path().join("SKILL.md"), "# root\n").expect("write root skill");
        let nested = write_skill(temp.path(), "nested", "def nested():\n    pass\n");

        let targets = OpenClawAdapter
            .load(temp.path(), false)
            .expect("load root and nested skills");

        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].root_path, temp.path());
        assert_eq!(targets[1].root_path, nested);
    }
}
