use std::path::{Path, PathBuf};

use crate::adapter::walk::read_source_file;
use crate::config::ScanPathFilter;
use crate::error::Result;
use crate::ir::{Language, SourceFile};

pub(crate) const OPENAPI_EXTENSIONS: &[&str] = &["json", "yaml", "yml"];

/// OpenAPI spec filenames that GPT Actions typically use.
pub(crate) const OPENAPI_FILENAMES: &[&str] = &[
    "openapi.json",
    "openapi.yaml",
    "openapi.yml",
    "swagger.json",
    "swagger.yaml",
    "swagger.yml",
];

/// Legacy ChatGPT plugin manifest filenames.
pub(crate) const PLUGIN_MANIFEST_FILENAMES: &[&str] = &["ai-plugin.json", "actions.json"];

/// OpenAI function and tool definition filenames.
pub(crate) const OPENAI_TOOL_FILENAMES: &[&str] = &[
    "tools.json",
    "functions.json",
    "assistant.json",
    "tools.yaml",
    "tools.yml",
];

/// Check whether any plugin manifest file exists under root.
pub(crate) fn has_plugin_manifest(root: &Path) -> bool {
    for filename in PLUGIN_MANIFEST_FILENAMES {
        if root.join(filename).exists() {
            return true;
        }
    }
    root.join(".well-known").join("ai-plugin.json").exists()
}

/// Collect OpenAPI spec files and plugin manifests as `SourceFile` entries.
pub(crate) fn collect_spec_source_files(root: &Path, filter: &ScanPathFilter) -> Vec<SourceFile> {
    let mut files = Vec::new();
    let coverage = filter.coverage();

    let candidates: Vec<PathBuf> = OPENAPI_FILENAMES
        .iter()
        .chain(PLUGIN_MANIFEST_FILENAMES.iter())
        .chain(OPENAI_TOOL_FILENAMES.iter())
        .map(|f| root.join(f))
        .chain(std::iter::once(
            root.join(".well-known").join("ai-plugin.json"),
        ))
        .collect();

    for path in candidates {
        if !path.exists() {
            continue;
        }
        if !filter.allows_path(root, &path) {
            continue;
        }
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default();
        let lang = Language::from_extension(&ext);

        if let Some(source_file) = read_source_file(&path, lang, coverage) {
            files.push(source_file);
        }
    }

    files
}

pub(crate) fn parse_openapi_content(spec_path: &Path, content: &str) -> Result<serde_json::Value> {
    let extension = spec_path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if OPENAPI_EXTENSIONS.contains(&extension.as_str()) && extension != "json" {
        return serde_saphyr::from_str(content).map_err(|err| crate::error::ShieldError::Parse {
            file: spec_path.display().to_string(),
            message: format!("Failed to parse OpenAPI YAML: {err}"),
        });
    }

    serde_json::from_str(content).map_err(|err| crate::error::ShieldError::Parse {
        file: spec_path.display().to_string(),
        message: format!("Failed to parse OpenAPI JSON: {err}"),
    })
}
