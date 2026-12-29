use std::path::Path;

use serde_json::Value;
use toml_edit::{ImDocument, Item};

use crate::adapter::inventory::{DirectTextSource, TextSource};
use crate::config::ScanPathFilter;
use crate::ir::SourceLocation;
use crate::ir::dependency_surface::{Dependency, DependencySurface, LockfileFormat, LockfileInfo};

use super::provenance::find_json_key_line;

const PYTHON_LOCKFILES: &[(&str, LockfileFormat)] = &[
    ("Pipfile.lock", LockfileFormat::PipenvLock),
    ("poetry.lock", LockfileFormat::PoetryLock),
    ("uv.lock", LockfileFormat::UvLock),
];

const NPM_LOCKFILES: &[(&str, LockfileFormat)] = &[
    ("package-lock.json", LockfileFormat::NpmLock),
    ("pnpm-lock.yaml", LockfileFormat::PnpmLock),
    ("yarn.lock", LockfileFormat::YarnLock),
];

pub fn parse_dependencies(root: &Path, filter: &ScanPathFilter) -> DependencySurface {
    parse_dependency_surface(root, filter, &mut DirectTextSource::new(root))
}

pub(crate) fn parse_dependencies_with_inventory(
    root: &Path,
    filter: &ScanPathFilter,
    inventory: &mut (impl TextSource + ?Sized),
) -> (DependencySurface, Option<LockfileInfo>) {
    let surface = parse_dependency_surface(root, filter, inventory);
    let additional_lock = needs_additional_python_lock(&surface)
        .then(|| read_lockfile(root, filter, inventory, PYTHON_LOCKFILES))
        .flatten();
    (surface, additional_lock)
}

pub(crate) fn read_additional_dependency_lock(
    root: &Path,
    filter: &ScanPathFilter,
    surface: &DependencySurface,
) -> Option<LockfileInfo> {
    if !needs_additional_python_lock(surface) {
        return None;
    }
    read_lockfile(
        root,
        filter,
        &mut DirectTextSource::new(root),
        PYTHON_LOCKFILES,
    )
}

fn needs_additional_python_lock(surface: &DependencySurface) -> bool {
    surface
        .lockfile
        .as_ref()
        .is_some_and(|lock| lock.format.registry() == "npm")
        && surface
            .dependencies
            .iter()
            .any(|dep| dep.registry == "pypi")
}

pub(in crate::adapter) fn parse_dependency_surface(
    root: &Path,
    filter: &ScanPathFilter,
    source: &mut (impl TextSource + ?Sized),
) -> DependencySurface {
    let mut surface = DependencySurface::default();

    let req_file = root.join("requirements.txt");
    if filter.allows_path(root, &req_file) {
        if let Some(content) = source.read_text(&req_file, filter) {
            parse_requirements(&content, &req_file, &mut surface.dependencies);
        }
    }

    let pyproject = root.join("pyproject.toml");
    if filter.allows_path(root, &pyproject) {
        if let Some(content) = source.read_text(&pyproject, filter) {
            parse_pyproject(&content, &pyproject, &mut surface.dependencies);
        }
    }

    let pkg_json = root.join("package.json");
    let mut npm_lock = None;
    if filter.allows_path(root, &pkg_json) {
        if let Some(content) = source.read_text(&pkg_json, filter) {
            parse_package_json(&content, &pkg_json, &mut surface.dependencies);
            npm_lock = read_lockfile(root, filter, source, NPM_LOCKFILES);
        }
    }

    // Retain the legacy primary lock selection when both ecosystems have a lock.
    surface.lockfile = npm_lock.or_else(|| read_lockfile(root, filter, source, PYTHON_LOCKFILES));
    surface
}

fn parse_requirements(content: &str, path: &Path, dependencies: &mut Vec<Dependency>) {
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
            continue;
        }
        let (name, version) = if let Some((name, version)) = line.split_once("==") {
            (name.trim(), Some(version.trim()))
        } else if let Some(pos) = line.find(">=") {
            (line[..pos].trim(), Some(line[pos..].trim()))
        } else {
            (line, None)
        };

        dependencies.push(Dependency {
            name: name.into(),
            version_constraint: version.map(str::to_owned),
            locked_version: None,
            locked_hash: None,
            registry: "pypi".into(),
            is_dev: false,
            location: Some(manifest_location(path, idx + 1)),
        });
    }
}

fn parse_pyproject(content: &str, path: &Path, dependencies: &mut Vec<Dependency>) {
    let Ok(document) = ImDocument::parse(content) else {
        return;
    };
    let Some(requirements) = document
        .get("project")
        .and_then(|project| project.get("dependencies"))
        .and_then(Item::as_array)
    else {
        return;
    };

    let mut line_breaks = content.match_indices('\n').peekable();
    let mut line = 1;
    for entry in requirements {
        let Some((name, suffix)) = entry.as_str().and_then(split_python_requirement) else {
            continue;
        };
        if let Some(span) = entry.span() {
            while line_breaks
                .next_if(|(offset, _)| *offset < span.start)
                .is_some()
            {
                line += 1;
            }
        }

        dependencies.push(Dependency {
            name: name.into(),
            version_constraint: (!suffix.is_empty()).then(|| suffix.to_owned()),
            locked_version: None,
            locked_hash: None,
            registry: "pypi".into(),
            is_dev: false,
            location: Some(manifest_location(path, line)),
        });
    }
}

fn split_python_requirement(requirement: &str) -> Option<(&str, &str)> {
    let requirement = requirement.trim();
    let name_end = requirement
        .find(|ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '.' | '_' | '-'))
        .unwrap_or(requirement.len());
    let (name, suffix) = requirement.split_at(name_end);
    if !name
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
    {
        return None;
    }
    let suffix = suffix.trim_start();
    if !suffix.is_empty() && !suffix.starts_with(['[', '(', '<', '>', '=', '!', '~', '@', ';']) {
        return None;
    }
    Some((name, suffix))
}

fn parse_package_json(content: &str, path: &Path, dependencies: &mut Vec<Dependency>) {
    let Ok(manifest) = serde_json::from_str::<Value>(content) else {
        return;
    };
    for (key, is_dev) in [("dependencies", false), ("devDependencies", true)] {
        if let Some(deps) = manifest.get(key).and_then(Value::as_object) {
            for (name, version) in deps {
                dependencies.push(Dependency {
                    name: name.clone(),
                    version_constraint: version.as_str().map(str::to_owned),
                    locked_version: None,
                    locked_hash: None,
                    registry: "npm".into(),
                    is_dev,
                    location: Some(manifest_location(path, find_json_key_line(content, name))),
                });
            }
        }
    }
}

fn manifest_location(path: &Path, line: usize) -> SourceLocation {
    SourceLocation {
        file: path.to_path_buf(),
        line,
        column: 0,
        end_line: None,
        end_column: None,
    }
}

fn read_lockfile(
    root: &Path,
    filter: &ScanPathFilter,
    source: &mut (impl TextSource + ?Sized),
    candidates: &[(&str, LockfileFormat)],
) -> Option<LockfileInfo> {
    candidates.iter().find_map(|&(filename, format)| {
        let path = root.join(filename);
        if !filter.allows_path(root, &path) {
            return None;
        }
        let content = source.read_text(&path, filter)?;
        let (all_pinned, all_hashed) = detect_dependency_lock_confidence(format, &content);
        Some(LockfileInfo {
            path,
            format,
            all_pinned,
            all_hashed,
        })
    })
}

pub(crate) fn detect_dependency_lock_confidence(
    format: LockfileFormat,
    content: &str,
) -> (bool, bool) {
    match format {
        LockfileFormat::PipenvLock => detect_pipenv_lock_confidence(content),
        LockfileFormat::PoetryLock => detect_poetry_lock_confidence(content),
        LockfileFormat::UvLock => detect_uv_lock_confidence(content),
        LockfileFormat::NpmLock => detect_npm_lock_confidence(content),
        LockfileFormat::PnpmLock => detect_pnpm_lock_confidence(content),
        LockfileFormat::YarnLock => detect_yarn_lock_confidence(content),
        LockfileFormat::PipRequirements => (false, false),
    }
}

pub(crate) fn detect_pipenv_lock_confidence(content: &str) -> (bool, bool) {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return (false, false);
    };

    let mut all_pinned = true;
    let mut all_hashed = true;
    let mut packages_seen = 0usize;

    for bucket_name in ["default", "develop", "packages", "dev-packages"] {
        if let Some(bucket) = value.get(bucket_name).and_then(|v| v.as_object()) {
            for (_, meta) in bucket {
                let Some(meta_obj) = meta.as_object() else {
                    continue;
                };
                packages_seen += 1;

                let version = meta_obj
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim();
                if !is_exact_pinned_version(version) {
                    all_pinned = false;
                }

                let has_hash = meta_obj
                    .get("hashes")
                    .and_then(|v| v.as_array())
                    .is_some_and(|hashes| !hashes.is_empty());
                if !has_hash {
                    all_hashed = false;
                }
            }
        }
    }

    if packages_seen == 0 {
        (false, false)
    } else {
        (all_pinned, all_hashed)
    }
}

pub(crate) fn detect_poetry_lock_confidence(content: &str) -> (bool, bool) {
    let Ok(value) = content.parse::<toml::Value>() else {
        return (false, false);
    };

    let mut all_pinned = true;
    let mut all_hashed = true;
    let mut packages_seen = 0usize;

    let Some(packages) = value.get("package").and_then(|v| v.as_array()) else {
        return (false, false);
    };

    for pkg in packages {
        let Some(pkg_obj) = pkg.as_table() else {
            continue;
        };
        packages_seen += 1;

        let version = pkg_obj
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if !is_exact_pinned_version(version) {
            all_pinned = false;
        }

        // Poetry lockfiles typically carry checksums in package.files[].hashes entries.
        let mut package_hashed = false;
        if let Some(files) = pkg_obj.get("files").and_then(|v| v.as_array()) {
            if files.iter().any(|entry| {
                entry
                    .as_table()
                    .is_some_and(|file_entry| file_entry.get("hash").is_some())
            }) {
                package_hashed = true;
            }
        }

        if !package_hashed {
            all_hashed = false;
        }
    }

    if packages_seen == 0 {
        (false, false)
    } else {
        (all_pinned, all_hashed)
    }
}

pub(crate) fn detect_uv_lock_confidence(content: &str) -> (bool, bool) {
    let Ok(value) = content.parse::<toml::Value>() else {
        return (false, false);
    };

    let mut all_pinned = true;
    let mut all_hashed = true;
    let mut packages_seen = 0usize;

    let Some(packages) = value
        .get("package")
        .or_else(|| value.get("packages"))
        .and_then(|v| v.as_array())
    else {
        return (false, false);
    };

    for pkg in packages {
        let Some(pkg_obj) = pkg.as_table() else {
            continue;
        };
        packages_seen += 1;

        let version = pkg_obj
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if !is_exact_pinned_version(version) {
            all_pinned = false;
        }

        let has_hash = pkg_obj.get("hash").is_some()
            || pkg_obj
                .get("hashes")
                .is_some_and(|v| !v.as_array().is_none_or(|arr| arr.is_empty()))
            || pkg_obj.get("sdist").and_then(|s| s.get("hash")).is_some()
            || pkg_obj
                .get("wheels")
                .and_then(|w| w.as_array())
                .is_some_and(|arr| {
                    !arr.is_empty() && arr.iter().all(|wheel| wheel.get("hash").is_some())
                });
        if !has_hash {
            all_hashed = false;
        }
    }

    if packages_seen == 0 {
        (false, false)
    } else {
        (all_pinned, all_hashed)
    }
}

pub(crate) fn detect_npm_lock_confidence(content: &str) -> (bool, bool) {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return (false, false);
    };

    let mut all_pinned = true;
    let mut all_hashed = true;
    let mut packages_seen = 0usize;

    if let Some(packages) = value.get("packages").and_then(|v| v.as_object()) {
        for (pkg_path, pkg_value) in packages {
            if pkg_path.is_empty() {
                continue;
            }
            if let Some(pkg_obj) = pkg_value.as_object() {
                packages_seen += 1;

                let version = pkg_obj
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                if !is_exact_pinned_version(version) {
                    all_pinned = false;
                }

                let has_integrity = pkg_obj
                    .get("integrity")
                    .and_then(|v| v.as_str())
                    .is_some_and(|v| !v.trim().is_empty());
                if !has_integrity {
                    all_hashed = false;
                }
            }
        }
    }

    if let Some(dependencies) = value.get("dependencies").and_then(|v| v.as_object()) {
        for (_, dep_value) in dependencies {
            if let Some(dep_obj) = dep_value.as_object() {
                if let Some(version) = dep_obj.get("version").and_then(|v| v.as_str()) {
                    packages_seen += 1;
                    if !is_exact_pinned_version(version) {
                        all_pinned = false;
                    }

                    let has_integrity = dep_obj
                        .get("integrity")
                        .and_then(|v| v.as_str())
                        .is_some_and(|v| !v.trim().is_empty());
                    if !has_integrity {
                        all_hashed = false;
                    }
                } else if let Some(nested_deps) =
                    dep_obj.get("dependencies").and_then(|v| v.as_object())
                {
                    for (_, nested_dep_value) in nested_deps {
                        if let Some(nested_obj) = nested_dep_value.as_object() {
                            packages_seen += 1;
                            let version = nested_obj
                                .get("version")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            if !is_exact_pinned_version(version) {
                                all_pinned = false;
                            }

                            let has_integrity = nested_obj
                                .get("integrity")
                                .and_then(|v| v.as_str())
                                .is_some_and(|v| !v.trim().is_empty());
                            if !has_integrity {
                                all_hashed = false;
                            }
                        }
                    }
                }
            }
        }
    }

    if packages_seen == 0 {
        (false, false)
    } else {
        (all_pinned, all_hashed)
    }
}

pub(crate) fn detect_pnpm_lock_confidence(content: &str) -> (bool, bool) {
    let Ok(value) = serde_saphyr::from_str::<serde_json::Value>(content) else {
        return (false, false);
    };

    let mut all_pinned = true;
    let mut all_hashed = true;
    let mut packages_seen = 0usize;

    let Some(packages) = value
        .as_object()
        .and_then(|m| m.get("packages"))
        .and_then(|v| v.as_object())
    else {
        return (false, false);
    };

    for (_key, package_value) in packages {
        let Some(package_obj) = package_value.as_object() else {
            continue;
        };
        packages_seen += 1;

        let version = package_obj
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim();
        if !is_exact_pinned_version(version) {
            all_pinned = false;
        }

        let has_integrity = package_obj
            .get("resolution")
            .and_then(|v| v.as_object())
            .and_then(|r| r.get("integrity"))
            .and_then(|v| v.as_str())
            .is_some_and(|v| !v.trim().is_empty())
            || package_obj
                .get("integrity")
                .and_then(|v| v.as_str())
                .is_some_and(|v| !v.trim().is_empty());
        if !has_integrity {
            all_hashed = false;
        }
    }

    if packages_seen == 0 {
        (false, false)
    } else {
        (all_pinned, all_hashed)
    }
}

pub(crate) fn detect_yarn_lock_confidence(content: &str) -> (bool, bool) {
    let mut all_pinned = true;
    let mut all_hashed = true;
    let mut packages_seen = 0usize;

    let mut in_package_block = false;
    let mut current_has_version = false;
    let mut current_has_integrity = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let is_package_header =
            !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && line.ends_with(':');
        if is_package_header {
            if in_package_block {
                if !current_has_version {
                    all_pinned = false;
                }
                if !current_has_integrity {
                    all_hashed = false;
                }
            }

            in_package_block = !line.starts_with("__");
            current_has_version = false;
            current_has_integrity = false;
            if in_package_block {
                packages_seen += 1;
            }
            continue;
        }

        if !in_package_block {
            continue;
        }

        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            if line.starts_with("version ") {
                current_has_version = true;
            }
            if line.starts_with("resolved ") || line.starts_with("integrity ") {
                current_has_integrity = true;
            }
        }
    }

    if in_package_block {
        if !current_has_version {
            all_pinned = false;
        }
        if !current_has_integrity {
            all_hashed = false;
        }
    }

    if packages_seen == 0 {
        (false, false)
    } else {
        (all_pinned, all_hashed)
    }
}

pub(crate) fn is_exact_pinned_version(version: &str) -> bool {
    let version = version.trim();
    if version.is_empty() {
        return false;
    }

    let normalized = version
        .trim_start_matches("==")
        .trim_start_matches("~=")
        .trim_start_matches('=')
        .trim_start_matches('v')
        .trim();

    !(normalized.contains('*')
        || normalized.contains('x')
        || normalized.contains('>')
        || normalized.contains('<')
        || normalized.contains('^')
        || normalized.contains('~')
        || normalized.contains('|')
        || normalized.contains(',')
        || normalized.contains(' '))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_lock_skips_root_package() {
        let content = r#"{
            "packages": {
                "": {"name": "root"},
                "node_modules/foo": {"version": "1.0.0", "integrity": "sha512-abc"}
            }
        }"#;
        assert_eq!(detect_npm_lock_confidence(content), (true, true));
    }

    #[test]
    fn npm_lock_detects_unpinned() {
        let content = r#"{
            "packages": {
                "node_modules/foo": {"version": "1.0.0"}
            }
        }"#;
        assert_eq!(detect_npm_lock_confidence(content), (true, false));
    }

    #[test]
    fn uv_lock_requires_all_wheels_hashed() {
        let content = r#"
        [[package]]
        name = "foo"
        version = "1.0.0"
        wheels = [
            {url = "https://...", hash = "sha256:abc"},
            {url = "https://..."}
        ]
        "#;
        assert_eq!(detect_uv_lock_confidence(content), (true, false));
    }

    #[test]
    fn uv_lock_detects_sdist_hash() {
        let content = r#"
        [[package]]
        name = "foo"
        version = "1.0.0"
        [package.sdist]
        hash = "sha256:abc"
        "#;
        assert_eq!(detect_uv_lock_confidence(content), (true, true));
    }

    #[test]
    fn uv_lock_fully_pinned_and_hashed() {
        let content = r#"
        [[package]]
        name = "foo"
        version = "1.0.0"
        wheels = [
            {url = "https://...", hash = "sha256:abc"}
        ]
        "#;
        assert_eq!(detect_uv_lock_confidence(content), (true, true));
    }
}
