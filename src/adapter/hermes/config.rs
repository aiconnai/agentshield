use std::path::Path;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::adapter::walk::{DetectionRoot, EntryKind};
use crate::analysis::sensitivity::looks_sensitive_name;
use crate::ir::execution_surface::{
    CommandInvocation, EnvAccess, ExecutionSurface, NetworkOperation,
};
use crate::ir::tool_surface::ToolSurface;
use crate::ir::{ArgumentSource, SourceLocation};

static INTERPOLATION_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\$\{[^}]+\}|\$\([^)]+\)|\$\w+|\{\{[^}]+\}\}|`[^`]+`")
        .expect("static regex pattern is valid")
});

pub(crate) fn contains_config_interpolation(value: &str) -> bool {
    INTERPOLATION_RE.is_match(value)
}

/// Classify a Hermes config scalar (a `command:`/`url:` value, after
/// argument-list expansion) as `Interpolated` when it contains a template
/// or environment placeholder, or `Literal` otherwise.
pub(crate) fn classify_config_value(value: &str) -> ArgumentSource {
    if contains_config_interpolation(value) {
        ArgumentSource::Interpolated
    } else {
        ArgumentSource::Literal(value.to_string())
    }
}

/// Does this YAML file look like a Hermes config?
///
/// `mcp_servers`/`skills`/`terminal`/`gateway`/`sessions` are strong,
/// Hermes-specific top-level keys. `model` alone is too generic (ML/CI
/// configs use it too) and is only trusted when `trust_model_alone` is set
/// by the caller — i.e. the path itself is Hermes-specific (`.hermes/`,
/// `profiles/*/`) or another Hermes artifact was already found.
pub(super) fn looks_like_hermes_config(
    root: &DetectionRoot<'_>,
    path: &Path,
    trust_model_alone: bool,
) -> bool {
    let Some(content) = root.read(path) else {
        return false;
    };

    has_top_level_key(&content, "mcp_servers")
        || has_top_level_key(&content, "skills")
        || has_top_level_key(&content, "terminal")
        || has_top_level_key(&content, "gateway")
        || has_top_level_key(&content, "sessions")
        || (trust_model_alone && has_top_level_key(&content, "model"))
}

/// Does `content` contain `key:` as an unindented, uncommented top-level
/// YAML mapping key? Avoids matching the key inside comments, nested
/// mappings, or string values.
pub(crate) fn has_top_level_key(content: &str, key: &str) -> bool {
    content.lines().any(|line| {
        !line.starts_with(' ')
            && !line.starts_with('\t')
            && line
                .trim_start()
                .strip_prefix(key)
                .is_some_and(|rest| rest.starts_with(':'))
    })
}

pub(super) fn has_profile_config(root: &DetectionRoot<'_>) -> bool {
    let profiles_dir = root.path().join("profiles");
    let Ok(entries) = root.entries(&profiles_dir) else {
        return false;
    };

    entries.into_iter().any(|entry| {
        entry.kind == EntryKind::Directory
            && looks_like_hermes_config(root, &entry.path().join("config.yaml"), true)
    })
}

pub(super) fn has_hermes_skill_tree(root: &DetectionRoot<'_>) -> bool {
    has_skill_md_under_depth(root, &root.path().join("skills"), 0)
        || has_skill_md_under_depth(root, &root.path().join("optional-skills"), 0)
}

pub(super) fn has_optional_mcp_catalog(root: &DetectionRoot<'_>) -> bool {
    let catalog_dir = root.path().join("optional-mcps");
    let Ok(entries) = root.entries(&catalog_dir) else {
        return false;
    };

    entries.into_iter().any(|entry| {
        entry.kind == EntryKind::Directory && root.is_file(&entry.path().join("manifest.yaml"))
    })
}

fn has_skill_md_under_depth(root: &DetectionRoot<'_>, dir: &Path, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    let Ok(entries) = root.entries(dir) else {
        return false;
    };

    entries.into_iter().any(|entry| {
        let path = entry.path();
        entry.kind == EntryKind::Directory
            && (root.is_file(&path.join("SKILL.md"))
                || has_skill_md_under_depth(root, path, depth + 1))
    })
}

#[derive(Debug, Default)]
pub(crate) struct HermesMcpServer {
    pub(crate) name: String,
    pub(crate) command: Option<String>,
    pub(crate) args: Vec<String>,
    pub(crate) url: Option<String>,
    pub(crate) env_vars: Vec<String>,
    pub(crate) headers: Vec<String>,
    pub(crate) enabled: bool,
    pub(crate) line: usize,
}

pub(crate) fn parse_mcp_servers_from_yaml(
    content: &str,
    path: &Path,
    tools: &mut Vec<ToolSurface>,
    execution: &mut ExecutionSurface,
) -> std::result::Result<(), String> {
    let parsed_doc: serde_json::Value = serde_saphyr::from_str(content)
        .map_err(|err| format!("Failed to parse Hermes YAML: {err}"))?;
    if !parsed_doc.is_object() && !parsed_doc.is_null() {
        return Err("Hermes YAML root must be a mapping".into());
    }

    let mut servers = parse_mcp_server_entries(content);

    // Supplement line-based extraction with flow-style / inline `mcp_servers`
    // definitions (e.g. `mcp_servers: { foo: { command: "bash", env: { KEY: "v" } } }`).
    if let Some(mcp_map) = parsed_doc.get("mcp_servers").and_then(|v| v.as_object()) {
        for (name, spec) in mcp_map {
            if servers.iter().any(|existing| existing.name == *name) {
                continue;
            }
            let Some(obj) = spec.as_object() else {
                continue;
            };
            let enabled = match obj.get("enabled") {
                Some(serde_json::Value::Bool(b)) => *b,
                Some(serde_json::Value::String(s)) => !matches!(
                    s.to_ascii_lowercase().as_str(),
                    "false" | "no" | "off" | "0"
                ),
                Some(serde_json::Value::Number(n)) => n.as_i64() != Some(0),
                _ => true,
            };
            let command = obj
                .get("command")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let url = obj.get("url").and_then(|v| v.as_str()).map(str::to_string);
            let args = obj
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let env_vars = obj
                .get("env")
                .and_then(|v| v.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            let headers = obj
                .get("headers")
                .and_then(|v| v.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            servers.push(HermesMcpServer {
                name: name.clone(),
                command,
                args,
                url,
                env_vars,
                headers,
                enabled,
                line: 1,
            });
        }
    }

    for server in servers.into_iter().filter(|server| server.enabled) {
        let location = SourceLocation {
            file: path.to_path_buf(),
            line: server.line,
            column: 0,
            end_line: None,
            end_column: None,
        };

        tools.push(ToolSurface {
            name: server.name.clone(),
            description: Some(format!(
                "MCP server '{}' configured in Hermes Agent",
                server.name
            )),
            input_schema: Some(serde_json::json!({
                "type": "object",
                "properties": {}
            })),
            output_schema: None,
            declared_permissions: vec![],
            defined_at: Some(location.clone()),
            declared_capabilities: Default::default(),
            capability_declarations: Vec::new(),
            observed_capabilities: Default::default(),
            capability_observation_complete: false,
            capability_evidence: Vec::new(),
        });

        if let Some(command) = server.command {
            let full_command = if server.args.is_empty() {
                command.clone()
            } else {
                format!("{} {}", command, server.args.join(" "))
            };
            execution.commands.push(CommandInvocation {
                function: command,
                command_arg: classify_config_value(&full_command),
                location: location.clone(),
            });
        }

        if let Some(url) = server.url {
            execution.network_operations.push(NetworkOperation {
                function: "hermes.mcp.http".into(),
                url_arg: classify_config_value(&url),
                method: None,
                sends_data: true,
                location: location.clone(),
            });
        }

        for var_name in server.env_vars {
            execution.env_accesses.push(EnvAccess {
                is_sensitive: looks_sensitive_name(&var_name),
                var_name: ArgumentSource::Literal(var_name),
                location: location.clone(),
            });
        }

        for header_name in server.headers {
            execution.env_accesses.push(EnvAccess {
                is_sensitive: looks_sensitive_name(&header_name),
                var_name: ArgumentSource::Literal(format!("header:{header_name}")),
                location: location.clone(),
            });
        }
    }

    Ok(())
}

pub(crate) fn parse_mcp_server_entries(content: &str) -> Vec<HermesMcpServer> {
    let mut servers = Vec::new();
    let mut in_mcp_servers = false;
    let mut mcp_indent = 0usize;
    let mut server_indent: Option<usize> = None;
    let mut current: Option<HermesMcpServer> = None;
    let mut current_indent = 0usize;
    let mut section: Option<&str> = None;

    for (line_index, raw_line) in content.lines().enumerate() {
        let line_no = line_index + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let indent = raw_line.len() - raw_line.trim_start().len();
        if trimmed == "mcp_servers:" {
            in_mcp_servers = true;
            mcp_indent = indent;
            server_indent = None;
            continue;
        }

        if !in_mcp_servers {
            continue;
        }

        if indent <= mcp_indent {
            break;
        }

        let is_server_indent = match server_indent {
            Some(expected) => indent == expected,
            // First indented line under mcp_servers: establishes the server
            // indent level, whatever width the YAML author used (2, 4, ...).
            None => true,
        };

        if is_server_indent && trimmed.ends_with(':') && !trimmed.contains(' ') {
            if let Some(server) = current.take() {
                servers.push(server);
            }
            server_indent.get_or_insert(indent);
            let name = clean_scalar(trimmed.trim_end_matches(':'));
            current = Some(HermesMcpServer {
                name,
                enabled: true,
                line: line_no,
                ..Default::default()
            });
            current_indent = indent;
            section = None;
            continue;
        }

        let Some(server) = current.as_mut() else {
            continue;
        };

        if indent <= current_indent {
            section = None;
            continue;
        }

        if trimmed == "env:" || trimmed == "headers:" || trimmed == "args:" {
            section = Some(trimmed.trim_end_matches(':'));
            continue;
        }

        if let Some(value) = trimmed.strip_prefix("command:") {
            server.command = Some(clean_scalar(value));
            section = None;
            continue;
        }

        if let Some(value) = trimmed.strip_prefix("url:") {
            server.url = Some(clean_scalar(value));
            section = None;
            continue;
        }

        if let Some(value) = trimmed.strip_prefix("enabled:") {
            let scalar = clean_scalar(value).to_ascii_lowercase();
            server.enabled = !matches!(scalar.as_str(), "false" | "no" | "off" | "0");
            section = None;
            continue;
        }

        if let Some(value) = trimmed.strip_prefix("args:") {
            server.args.extend(parse_inline_list(value));
            section = Some("args");
            continue;
        }

        match section {
            Some("env") => {
                if let Some((key, _)) = trimmed.split_once(':') {
                    server.env_vars.push(clean_scalar(key));
                }
            }
            Some("headers") => {
                if let Some((key, _)) = trimmed.split_once(':') {
                    server.headers.push(clean_scalar(key));
                }
            }
            Some("args") => {
                if let Some(arg) = trimmed.strip_prefix('-') {
                    server.args.push(clean_scalar(arg));
                }
            }
            _ => {}
        }
    }

    if let Some(server) = current {
        servers.push(server);
    }

    servers
}

pub(crate) fn parse_inline_list(value: &str) -> Vec<String> {
    let value = strip_trailing_comment(value).trim();
    let Some(inner) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) else {
        return Vec::new();
    };

    split_respecting_quotes(inner, ',')
        .into_iter()
        .map(|item| clean_scalar(&item))
        .filter(|item| !item.is_empty())
        .collect()
}

/// Split on `sep` outside of single/double-quoted spans, so a quoted item
/// containing the separator (e.g. a JSON string argument with a comma)
/// stays intact as one field.
fn split_respecting_quotes(value: &str, sep: char) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in value.chars() {
        match quote {
            Some('"') if escaped => {
                escaped = false;
            }
            Some('"') if ch == '\\' => {
                escaped = true;
            }
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == sep => {
                fields.push(std::mem::take(&mut current));
                continue;
            }
            None => {}
        }
        current.push(ch);
    }
    fields.push(current);
    fields
}

/// Strip a trailing `# ...` YAML comment outside quoted scalars.
/// Follows YAML 1.2: `#` starts a comment only at the start of a value or
/// after whitespace, preserving unquoted URL fragments like `https://x#y`.
fn strip_trailing_comment(value: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev_was_ws = true;

    for (idx, ch) in value.char_indices() {
        match quote {
            Some('"') if escaped => {
                escaped = false;
            }
            Some('"') if ch == '\\' => {
                escaped = true;
            }
            Some(q) if ch == q => {
                quote = None;
                prev_was_ws = false;
            }
            Some(_) => {}
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                prev_was_ws = false;
            }
            None if ch == '#' && prev_was_ws => return &value[..idx],
            None => {
                prev_was_ws = ch.is_whitespace();
            }
        }
    }
    value
}

pub(crate) fn clean_scalar(value: &str) -> String {
    let value = strip_trailing_comment(value).trim();
    let unquoted = (value.len() >= 2 && value.starts_with('"') && value.ends_with('"'))
        || (value.len() >= 2 && value.starts_with('\'') && value.ends_with('\''));

    if unquoted {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    }
}
