use std::borrow::Cow;
use std::path::Path;

use crate::ir::tool_surface::ToolSurface;
use crate::parser::python::calls::{first_unclosed_paren, join_closed_call_arguments};

use super::docstring::python_docstring_after_def;
use super::scan::{parse_string_literal_at, skip_whitespace};
use super::{dedupe_tools_by_name, source_loc};

pub(crate) fn extract_mcp_python_decorators(path: &Path, content: &str) -> Vec<ToolSurface> {
    let mut tools = Vec::new();

    let mut pending_tool_name: Option<String> = None;
    let mut pending_description: Option<String> = None;
    let mut pending_line: Option<usize> = None;
    let mut pending_explicit_description = false;
    let normalized = crate::parser::python::scanner::normalize_python_newlines(content);
    let lines: Vec<&str> = normalized.lines().collect();

    for (line_idx, logical) in logical_lines(&lines) {
        let trimmed = logical.as_ref();

        if let Some((explicit_name, description)) = parse_python_decorator_tool(trimmed) {
            pending_tool_name = explicit_name;
            pending_explicit_description =
                description.is_some() || declares_description_kwarg(trimmed);
            pending_description = description;
            pending_line = Some(line_idx + 1);
            continue;
        }

        // A decorator applies to the next top-level function definition.
        if pending_line.is_some() {
            if let Some(name) = parse_python_function_name(trimmed) {
                let tool_name = pending_tool_name.take().unwrap_or_else(|| name.to_string());
                // Without an explicit `description=`, the framework describes
                // the tool with the function's docstring.
                let description = pending_description.take().or_else(|| {
                    if pending_explicit_description {
                        None
                    } else {
                        python_docstring_after_def(&lines, line_idx)
                    }
                });
                tools.push(ToolSurface {
                    name: tool_name,
                    description,
                    input_schema: None,
                    output_schema: None,
                    declared_permissions: Vec::new(),
                    defined_at: Some(source_loc(path, pending_line.unwrap_or(line_idx + 1))),
                    declared_capabilities: Default::default(),
                    capability_declarations: Vec::new(),
                    observed_capabilities: Default::default(),
                    capability_observation_complete: false,
                    capability_evidence: Vec::new(),
                });
                pending_line = None;
                continue;
            }

            if !trimmed.is_empty() && !trimmed.starts_with('@') && !trimmed.starts_with("\"\"\"") {
                pending_tool_name = None;
                pending_description = None;
                pending_line = None;
            }
        }
    }

    dedupe_tools_by_name(tools)
}

/// The trimmed source lines, each with the index of the line it starts on.
/// A decorator whose arguments continue on later lines
/// (`@mcp.tool(\n    name="x",\n)`) becomes one line, and the lines it spans
/// are not repeated.
fn logical_lines<'a>(lines: &[&'a str]) -> Vec<(usize, Cow<'a, str>)> {
    let mut logical = Vec::with_capacity(lines.len());
    let mut idx = 0;
    while idx < lines.len() {
        let (text, last) = match joined_decorator(lines, idx) {
            Some((joined, last)) => (Cow::Owned(joined), last),
            None => (Cow::Borrowed(lines[idx].trim()), idx),
        };
        logical.push((idx, text));
        idx = last.max(idx) + 1;
    }
    logical
}

/// `lines[idx]` joined into one line when it is a decorator whose `(` closes
/// on a later line, with the index of the line holding the `)`. `None` for any
/// other line, and for a decorator left unclosed.
fn joined_decorator(lines: &[&str], idx: usize) -> Option<(String, usize)> {
    let line = lines[idx];
    if !line.trim_start().starts_with('@') {
        return None;
    }
    let open = first_unclosed_paren(line)?;
    let (args, last) = join_closed_call_arguments(lines, idx, open)?;
    Some((format!("{}({})", line[..open].trim(), args.trim()), last))
}

pub(crate) fn parse_python_decorator_tool(line: &str) -> Option<(Option<String>, Option<String>)> {
    let trimmed = line.trim();
    if !trimmed.starts_with('@') {
        return None;
    }

    if trimmed.ends_with(".tool") || trimmed == "@tool" {
        return Some((None, None));
    }

    let call_idx = trimmed.find(".tool(").or_else(|| trimmed.find("tool("))?;
    let open_paren = trimmed[call_idx..]
        .find('(')
        .and_then(|idx| call_idx.checked_add(idx + 1))?;
    let Some((name, after_name)) = parse_string_literal_at(trimmed, open_paren) else {
        let arg_slice = &trimmed[open_paren..];
        return Some((
            parse_python_kwarg_string_arg(arg_slice, "name"),
            parse_python_kwarg_string_arg(arg_slice, "description"),
        ));
    };
    let description = parse_next_string_argument(trimmed, after_name)
        .or_else(|| parse_python_kwarg_string_arg(&trimmed[after_name..], "description"));
    Some((Some(name), description))
}

/// Whether the decorator passes a `description=` keyword, whatever its value.
/// An explicit non-literal value (`description=DESC`) still wins over the
/// docstring at runtime, so the docstring must not stand in for it.
pub(crate) fn declares_description_kwarg(line: &str) -> bool {
    let Some(open) = line.find('(') else {
        return false;
    };
    find_kwarg(&line[open + 1..], "description").is_some()
}

pub(crate) fn parse_next_string_argument(content: &str, offset: usize) -> Option<String> {
    let mut index = skip_whitespace(content, offset);
    if content[index..].starts_with(',') {
        index += 1;
    } else {
        return None;
    }

    let index = skip_whitespace(content, index);
    parse_string_literal_at(content, index).map(|(value, _)| value)
}

pub(crate) fn parse_python_kwarg_string_arg(args: &str, key: &str) -> Option<String> {
    let rest = find_kwarg(args, key)?;
    parse_string_literal_at(rest, 0).map(|(value, _)| value)
}

/// Text after `key=` for the first keyword argument named exactly `key`.
fn find_kwarg<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}=");
    let mut offset = 0;
    while let Some(rel_idx) = args[offset..].find(&needle) {
        let match_idx = offset + rel_idx;
        if match_idx == 0
            || args[..match_idx]
                .chars()
                .last()
                .is_some_and(|ch| !ch.is_alphanumeric() && ch != '_')
        {
            return Some(args[match_idx + needle.len()..].trim_start());
        }
        offset = match_idx + needle.len();
    }
    None
}

pub(crate) fn parse_python_function_name(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    let rest = trimmed
        .strip_prefix("def ")
        .or_else(|| trimmed.strip_prefix("async def "))?;

    let func = rest.split(['(', '[']).next()?.trim();
    if func.is_empty() {
        return None;
    }
    Some(func.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_mcp_python_tool_with_standalone_cr_newlines() {
        let code =
            "@mcp.tool()\rdef cr_tool(cmd: str):\r    \"\"\"CR docstring\"\"\"\r    return cmd\r";
        let tools = extract_mcp_python_decorators(Path::new("cr_tool.py"), code);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "cr_tool");
        assert_eq!(tools[0].description.as_deref(), Some("CR docstring"));
    }
}
