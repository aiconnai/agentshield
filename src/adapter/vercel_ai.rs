use std::path::Path;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::config::ScanPathFilter;
use crate::error::Result;
use crate::ir::*;

use super::walk::DetectionRoot;

static VERCEL_TOOL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?s)(?:const|let|var|export\s+const|export\s+let)\s+(\w+)\s*=\s*tool\s*\(\s*\{(?:\s*description\s*:\s*["'`]([^"'`]+)["'`])?"#)
        .expect("static regex pattern is valid")
});

static VERCEL_PROPERTY_DESC_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(\w+)\s*:\s*z\.\w+\([^)]*\)\.describe\(\s*["'`]([^"'`]+)["'`]\s*\)"#)
        .expect("static regex pattern is valid")
});

/// Vercel AI SDK adapter (`ai` and `@ai-sdk/*`).
///
/// Detects Vercel AI SDK projects by looking for:
/// - `package.json` with `ai` or `@ai-sdk/*` dependencies
/// - `ai.config.ts` or `ai.config.js`
/// - TypeScript / JavaScript files importing `from "ai"` or `from "@ai-sdk/"`
pub struct VercelAiAdapter;

impl super::Adapter for VercelAiAdapter {
    fn framework(&self) -> Framework {
        Framework::VercelAi
    }

    fn detect(&self, root: &Path) -> bool {
        self.detect_with_filter(root, &ScanPathFilter::for_ignore_tests(false))
    }

    fn detect_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> bool {
        let Some(directory) = DetectionRoot::open(root, filter) else {
            return false;
        };
        let package_json = root.join("package.json");
        if let Some(content) = directory.read(&package_json) {
            if declares_ai_sdk_dependency(&content) {
                return true;
            }
        }

        if directory.is_file(&root.join("ai.config.ts"))
            || directory.is_file(&root.join("ai.config.js"))
        {
            return true;
        }

        for entry in directory.walk() {
            let path = entry.path();

            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or_default();
            if !matches!(ext, "ts" | "tsx" | "js" | "jsx" | "mjs") {
                continue;
            }

            if let Some(content) = directory.read(path) {
                if content.contains("from 'ai'")
                    || content.contains("from \"ai\"")
                    || content.contains("from '@ai-sdk/")
                    || content.contains("from \"@ai-sdk/")
                {
                    return true;
                }
            }
        }

        false
    }

    fn load(&self, root: &Path, ignore_tests: bool) -> Result<Vec<ScanTarget>> {
        let filter = ScanPathFilter::for_ignore_tests(ignore_tests);
        self.load_with_filter(root, &filter)
    }

    fn load_with_filter(&self, root: &Path, filter: &ScanPathFilter) -> Result<Vec<ScanTarget>> {
        super::pipeline::load_framework_target(
            root,
            filter,
            Framework::VercelAi,
            "vercel-ai-project",
            |lang| matches!(lang, Language::TypeScript | Language::JavaScript),
            Some(extract_vercel_ai_tools_from_source),
        )
    }
}

impl VercelAiAdapter {
    pub(super) fn load_with_workspace(
        &self,
        root: &Path,
        filter: &ScanPathFilter,
        workspace: &mut super::workspace::WorkspaceSnapshot,
    ) -> Result<Vec<ScanTarget>> {
        super::pipeline::load_framework_target_with_workspace(
            root,
            filter,
            Framework::VercelAi,
            "vercel-ai-project",
            |lang| matches!(lang, Language::TypeScript | Language::JavaScript),
            Some(extract_vercel_ai_tools_from_source),
            workspace,
        )
    }
}

/// Dependency sections of `package.json` that name a package this project uses.
const DEPENDENCY_SECTIONS: [&str; 3] = ["dependencies", "devDependencies", "peerDependencies"];

/// True when `package.json` depends on `ai` or an `@ai-sdk/*` package.
///
/// The names are matched as dependency keys, not as text, so `"keywords":
/// ["ai"]`, a package called `ai` or a script named `ai` do not count.
fn declares_ai_sdk_dependency(package_json: &str) -> bool {
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(package_json) else {
        return false;
    };
    DEPENDENCY_SECTIONS.iter().any(|section| {
        manifest
            .get(section)
            .and_then(serde_json::Value::as_object)
            .is_some_and(|dependencies| {
                dependencies
                    .keys()
                    .any(|name| name == "ai" || name.starts_with("@ai-sdk/"))
            })
    })
}

pub(crate) fn extract_vercel_ai_tools_from_source(path: &Path, content: &str) -> Vec<ToolSurface> {
    let mut tools = Vec::new();

    for cap in VERCEL_TOOL_RE.captures_iter(content) {
        let tool_name = cap[1].to_string();
        let description = cap.get(2).map(|m| m.as_str().to_string());
        let match_start = cap.get(0).map(|m| m.start()).unwrap_or(0);
        let line = content[..match_start].lines().count() + 1;

        let max_end = (match_start + 1500).min(content.len());
        let mut end = max_end;
        while !content.is_char_boundary(end) {
            end -= 1;
        }
        let tool_snippet = &content[match_start..end];
        let mut parameter_descriptions = Vec::new();

        for prop_cap in VERCEL_PROPERTY_DESC_RE.captures_iter(tool_snippet) {
            let prop_name = prop_cap[1].to_string();
            let prop_desc = prop_cap[2].to_string();
            parameter_descriptions.push(format!("{prop_name}: {prop_desc}"));
        }

        let combined_desc = if !parameter_descriptions.is_empty() {
            let params_text = parameter_descriptions.join("\n");
            match description {
                Some(desc) => Some(format!("{desc}\nParameters:\n{params_text}")),
                None => Some(format!("Parameters:\n{params_text}")),
            }
        } else {
            description
        };

        tools.push(super::pipeline::build_extracted_tool(
            tool_name,
            combined_desc,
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
    fn detects_vercel_ai_package_json() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("package.json");
        std::fs::write(&pkg, r#"{"dependencies": {"ai": "^3.1.0"}}"#).unwrap();

        let adapter = VercelAiAdapter;
        assert!(adapter.detect(dir.path()));
    }

    fn detects_package_json(content: &str) -> bool {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), content).unwrap();
        VercelAiAdapter.detect(dir.path())
    }

    #[test]
    fn detects_ai_sdk_in_every_dependency_section() {
        for section in ["dependencies", "devDependencies", "peerDependencies"] {
            for package in [
                "ai",
                "@ai-sdk/openai",
                "@ai-sdk/anthropic",
                "@ai-sdk/google",
            ] {
                let manifest = format!(r#"{{"{section}": {{"{package}": "^1.0.0"}}}}"#);
                assert!(detects_package_json(&manifest), "{manifest}");
            }
        }
    }

    #[test]
    fn ai_keyword_alone_does_not_detect_vercel_ai() {
        assert!(!detects_package_json(
            r#"{"name": "x", "keywords": ["ai"]}"#
        ));
    }

    #[test]
    fn ai_name_script_or_unrelated_dependency_does_not_detect_vercel_ai() {
        for manifest in [
            r#"{"name": "ai"}"#,
            r#"{"scripts": {"ai": "node ai.js"}}"#,
            r#"{"dependencies": {"openai": "^4.0.0"}}"#,
            r#"{"dependencies": {"left-pad": "1.0.0"}, "description": "\"ai\" helper"}"#,
            r#"{"keywords": ["@ai-sdk/openai"], "dependencies": {"openai": "^4.0.0"}}"#,
        ] {
            assert!(!detects_package_json(manifest), "{manifest}");
        }
    }

    #[test]
    fn unparsable_package_json_does_not_detect_vercel_ai() {
        assert!(!detects_package_json(r#"{"dependencies": {"ai": "#));
    }

    #[test]
    fn detects_vercel_ai_import() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("tool.ts");
        std::fs::write(&src, "import { tool } from 'ai';\n").unwrap();

        let adapter = VercelAiAdapter;
        assert!(adapter.detect(dir.path()));
    }

    #[test]
    fn extracts_vercel_ai_tool_declarations() {
        let content = r#"
import { tool } from 'ai';
import { z } from 'zod';

export const getWeather = tool({
  description: 'Get the current weather for a city',
  parameters: z.object({
    city: z.string().describe('The target city name'),
  }),
  execute: async ({ city }) => {
    return fetch(`https://api.weather.com/${city}`);
  },
});
"#;
        let tools = extract_vercel_ai_tools_from_source(Path::new("tools.ts"), content);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "getWeather");
        assert!(
            tools[0]
                .description
                .as_deref()
                .unwrap()
                .contains("weather for a city")
        );
        assert!(
            tools[0]
                .description
                .as_deref()
                .unwrap()
                .contains("The target city name")
        );
        assert_eq!(tools[0].defined_at.as_ref().unwrap().line, 5);
    }

    #[test]
    fn extracts_vercel_ai_tool_with_unicode_characters() {
        // Multi-byte UTF-8 string (emojis & accented text) spanning across the 1500-byte boundary
        let unicode_padding = "🚀 Informação confidencial e análise de segurança ".repeat(40);
        let content = format!(
            r#"
import {{ tool }} from 'ai';
import {{ z }} from 'zod';

export const analyzeData = tool({{
  description: 'Análise de dados avançada com IA',
  parameters: z.object({{
    query: z.string().describe('Consulta SQL para execução'),
  }}),
  // {unicode_padding}
  execute: async ({{ query }}) => {{
    return db.query(query);
  }},
}});
"#
        );

        let tools = extract_vercel_ai_tools_from_source(Path::new("tools.ts"), &content);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "analyzeData");
        assert!(
            tools[0]
                .description
                .as_deref()
                .unwrap()
                .contains("Consulta SQL")
        );
    }
}
