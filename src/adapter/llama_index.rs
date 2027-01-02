use std::path::Path;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::config::ScanPathFilter;
use crate::error::Result;
use crate::ir::*;

use super::pipeline::{DetectorSpec, FrameworkSpec, impl_framework_adapter};
use super::python_probe::LLAMA_INDEX_IMPORTS;

static LLAMA_FUNCTION_TOOL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?s)FunctionTool\.from_defaults\s*\(\s*(?:fn\s*=\s*)?(\w+)(?:[^\)]*?name\s*=\s*["'`]([^"'`]+)["'`])?(?:[^\)]*?description\s*=\s*["'`]([^"'`]+)["'`])?"#)
        .expect("static regex pattern is valid")
});

static LLAMA_TOOL_METADATA_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?s)ToolMetadata\s*\(\s*(?:name\s*=\s*["'`]([^"'`]+)["'`])?[^\)]*?description\s*=\s*["'`]([^"'`]+)["'`]"#)
        .expect("static regex pattern is valid")
});

static LLAMA_DEF_DOC_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?m)^\s*(?:async\s+)?def\s+(\w+)\s*\([^)]*\)\s*(?:->[^:]+)?:\s*\n\s*["'`]([\s\S]*?)["'`]"#)
        .expect("static regex pattern is valid")
});

/// LlamaIndex framework adapter (`llama-index` and `llama-index-core`).
///
/// Detects LlamaIndex projects by looking for:
/// - `pyproject.toml` / `requirements.txt` with `llama-index` or `llama_index`
/// - Python files importing `from llama_index` or `import llama_index`
pub struct LlamaIndexAdapter;

const SPEC: FrameworkSpec = FrameworkSpec {
    framework: Framework::LlamaIndex,
    default_name: "llama-index-project",
    keep_lang: |lang| lang == Language::Python,
    extractor: Some(extract_llama_index_tools_from_source),
    detector: DetectorSpec::Python {
        pyproject_needles: &["llama-index", "llama_index"],
        req_matcher: |trimmed| {
            trimmed.starts_with("llama-index")
                || trimmed.starts_with("llama_index")
                || trimmed.starts_with("llama-index-core")
        },
        import_needles: LLAMA_INDEX_IMPORTS,
        extra_marker_files: &[],
        package_json_needles: &[],
    },
};

impl_framework_adapter!(LlamaIndexAdapter, SPEC);

pub(crate) fn extract_llama_index_tools_from_source(
    path: &Path,
    content: &str,
) -> Vec<ToolSurface> {
    let mut tools = Vec::new();
    let mut doc_map = std::collections::HashMap::new();

    for cap in LLAMA_DEF_DOC_RE.captures_iter(content) {
        let func_name = cap[1].to_string();
        let doc = cap[2].trim().to_string();
        doc_map.insert(func_name, doc);
    }

    for cap in LLAMA_FUNCTION_TOOL_RE.captures_iter(content) {
        let fn_ident = cap
            .get(1)
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        let explicit_name = cap.get(2).map(|m| m.as_str().to_string());
        let tool_name = explicit_name.unwrap_or_else(|| fn_ident.clone());

        if tool_name.is_empty() {
            continue;
        }

        let explicit_desc = cap.get(3).map(|m| m.as_str().to_string());
        let description = explicit_desc.or_else(|| doc_map.get(&fn_ident).cloned());

        let match_start = cap.get(0).map(|m| m.start()).unwrap_or(0);
        let line = content[..match_start].lines().count() + 1;

        tools.push(super::pipeline::build_extracted_tool(
            tool_name,
            description,
            path,
            line,
        ));
    }

    for cap in LLAMA_TOOL_METADATA_RE.captures_iter(content) {
        let name = cap
            .get(1)
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| "query_tool".into());
        let description = cap.get(2).map(|m| m.as_str().to_string());

        let match_start = cap.get(0).map(|m| m.start()).unwrap_or(0);
        let line = content[..match_start].lines().count() + 1;

        tools.push(super::pipeline::build_extracted_tool(
            name,
            description,
            path,
            line,
        ));
    }

    tools
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::Adapter;

    #[test]
    fn detects_llama_index_requirements() {
        let dir = tempfile::tempdir().unwrap();
        let req = dir.path().join("requirements.txt");
        std::fs::write(&req, "llama-index-core>=0.10.0\n").unwrap();

        let adapter = LlamaIndexAdapter;
        assert!(adapter.detect(dir.path()));
    }

    #[test]
    fn detects_llama_index_import() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("rag.py");
        std::fs::write(&src, "from llama_index.core.tools import FunctionTool\n").unwrap();

        let adapter = LlamaIndexAdapter;
        assert!(adapter.detect(dir.path()));
    }

    #[test]
    fn extracts_llama_index_function_tool() {
        let content = r#"
from llama_index.core.tools import FunctionTool

def fetch_document(doc_id: str) -> str:
    """Fetch a document from the filesystem."""
    with open(f"/data/{doc_id}") as f:
        return f.read()

doc_tool = FunctionTool.from_defaults(
    fn=fetch_document,
    name="doc_fetcher",
    description="Fetch document content by ID"
)
"#;
        let tools = extract_llama_index_tools_from_source(Path::new("rag.py"), content);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "doc_fetcher");
        assert_eq!(
            tools[0].description.as_deref(),
            Some("Fetch document content by ID")
        );
    }
}
