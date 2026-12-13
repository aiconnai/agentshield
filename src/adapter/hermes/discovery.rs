use std::io;
use std::path::Path;

use crate::adapter::walk::{
    CheckedDir, EntryKind, read_source_file, record_io_error, record_unanalyzed_code,
    source_walker_for,
};
use crate::config::ScanPathFilter;
use crate::ir::{Language, SourceFile};

pub(super) fn collect_hermes_source_files(
    root: &CheckedDir,
    filter: &ScanPathFilter,
    source_files: &mut Vec<SourceFile>,
) {
    for path in [
        root.path().join("config.yaml"),
        root.path().join(".hermes").join("config.yaml"),
        root.path().join(".hermes.md"),
        root.path().join("SOUL.md"),
    ] {
        push_source_file(root, &path, filter, source_files, true);
    }

    collect_profile_configs(root, filter, source_files);

    for dir in [
        root.path().join("skills"),
        root.path().join("optional-skills"),
        root.path().join("optional-mcps"),
    ] {
        collect_artifact_tree(root, &dir, filter, source_files);
    }
}

fn collect_profile_configs(
    root: &CheckedDir,
    filter: &ScanPathFilter,
    source_files: &mut Vec<SourceFile>,
) {
    let profiles_dir = root.path().join("profiles");
    if filter.excludes_directory(root.path(), &profiles_dir) {
        return;
    }
    let entries = match root.entries(&profiles_dir) {
        Ok(entries) => entries,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return;
        }
        Err(error) => {
            record_io_error(filter.coverage(), &profiles_dir, &error);
            return;
        }
    };

    for entry in entries {
        if entry.kind == EntryKind::Directory {
            push_source_file(
                root,
                &entry.path().join("config.yaml"),
                filter,
                source_files,
                true,
            );
        } else if entry.kind == EntryKind::Link
            && !filter.excludes_directory(root.path(), entry.path())
        {
            filter.coverage().record_detailed(
                entry.path(),
                crate::coverage::DetailedCoverageReason::UnsafePath,
                Some("linked profile directories are excluded".into()),
            );
        }
    }
}

fn collect_artifact_tree(
    root: &CheckedDir,
    dir: &Path,
    filter: &ScanPathFilter,
    source_files: &mut Vec<SourceFile>,
) {
    if filter.excludes_directory(root.path(), dir) {
        return;
    }
    match root.kind(dir) {
        Ok(EntryKind::Directory) => {}
        Ok(EntryKind::File) => return,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            record_io_error(filter.coverage(), dir, &error);
            return;
        }
        Ok(_) => {
            filter.coverage().record_detailed(
                dir,
                crate::coverage::DetailedCoverageReason::UnsafePath,
                Some("expected a regular artifact directory".into()),
            );
            return;
        }
    }

    for entry in source_walker_for(root, dir, filter) {
        let path = entry.path();
        let language = language_for_path(path);
        if matches!(
            language,
            Language::Python
                | Language::Shell
                | Language::JavaScript
                | Language::TypeScript
                | Language::Json
                | Language::Yaml
                | Language::Markdown
        ) {
            push_source_file(root, path, filter, source_files, false);
        } else {
            record_unanalyzed_code(filter.coverage(), path, "Hermes");
        }
    }
}

fn push_source_file(
    root: &CheckedDir,
    path: &Path,
    filter: &ScanPathFilter,
    source_files: &mut Vec<SourceFile>,
    optional: bool,
) {
    if filter.allows_path(root.path(), path) {
        if let Some(source_file) = read_source_file(
            root,
            path,
            language_for_path(path),
            filter.coverage(),
            optional,
        ) {
            source_files.push(source_file);
        }
    }
}

pub(crate) fn language_for_path(path: &Path) -> Language {
    let Some(file_name) = path.file_name().map(|n| n.to_string_lossy()) else {
        return Language::Unknown;
    };

    if file_name == ".hermes.md" || file_name == "SKILL.md" || file_name == "SOUL.md" {
        return Language::Markdown;
    }

    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_string())
        .unwrap_or_default();
    Language::from_extension(&ext)
}

pub(crate) fn is_yaml_file(path: &Path) -> bool {
    matches!(language_for_path(path), Language::Yaml)
}
