use std::collections::HashSet;
use std::path::Path;

use crate::parser::common::ScopedSanitizers;
use crate::parser::{FunctionDef, FunctionParam, ParsedFile};
use crate::semantics::assignment_sanitizer_label;

use super::classify::loc;
use super::patterns::{FUNC_DEF_RE, HTTP_CLIENT_CTX_RE, SANITIZER_ASSIGN_RE};
use super::scope::FunctionScopes;

/// Find `var = sanitizer(...)` assignments, recording each in the scope of the
/// function that contains it. `parsed.sanitized_vars` receives the union of
/// all scopes for callers that only need to know a name is sanitized somewhere.
///
/// String literals, docstrings, and `#` comments are masked before scanning so
/// commented-out sanitizer assignments or containment checks cannot suppress
/// real sinks.
pub(crate) fn collect_sanitizer_vars(content: &str, parsed: &mut ParsedFile) -> ScopedSanitizers {
    let masked = mask_strings_and_comments(content);
    let raw_lines: Vec<&str> = content.lines().collect();
    let masked_lines: Vec<&str> = masked.lines().collect();
    let mut line_state = super::scanner::PythonLineState::default();
    let mut starts_inside_multiline_str: Vec<bool> = Vec::with_capacity(raw_lines.len());
    for raw_line in &raw_lines {
        starts_inside_multiline_str.push(line_state.is_inside_multiline_str());
        let _ = super::scanner::strip_python_non_code_line(raw_line, &mut line_state);
    }

    let mut scopes = FunctionScopes::default();
    let mut scoped = ScopedSanitizers::default();

    for (line_idx, raw_line) in raw_lines.iter().enumerate() {
        if !starts_inside_multiline_str[line_idx] {
            scopes.advance(raw_line, line_idx);
        }
        let line = masked_lines.get(line_idx).copied().unwrap_or("");
        if line.trim().is_empty() {
            continue;
        }
        for cap in SANITIZER_ASSIGN_RE.captures_iter(line) {
            let var_name = &cap[1];
            let scope_text = scope_text_from(
                &masked_lines,
                &starts_inside_multiline_str,
                line_idx,
                scopes.current_indent(),
            );
            if let Some(label) = assignment_sanitizer_label(&cap[2], var_name, &scope_text) {
                scoped.insert(&scopes.path(), var_name, &label);
            }
        }
    }

    parsed.sanitized_vars.extend(scoped.all());
    scoped
}

/// Source text from `start` to the end of the enclosing function (or of the
/// file at module level): where a containment check on the value can appear.
fn scope_text_from(
    masked_lines: &[&str],
    starts_inside_triple: &[bool],
    start: usize,
    function_indent: Option<usize>,
) -> String {
    let end = match function_indent {
        None => masked_lines.len(),
        Some(indent) => masked_lines[start + 1..]
            .iter()
            .enumerate()
            .position(|(offset, line)| {
                let idx = start + 1 + offset;
                !starts_inside_triple.get(idx).copied().unwrap_or(false)
                    && !line.trim().is_empty()
                    && line.chars().take_while(|c| c.is_whitespace()).count() <= indent
            })
            .map_or(masked_lines.len(), |offset| start + 1 + offset),
    };
    masked_lines[start..end].join("\n")
}

pub(crate) fn collect_function_defs_and_params(
    content: &str,
    file_path: &Path,
    parsed: &mut ParsedFile,
) -> HashSet<String> {
    let mut param_names = HashSet::new();
    for cap in FUNC_DEF_RE.captures_iter(content) {
        let func_name = &cap[1];
        let params_str = &cap[2];
        // In Python, functions starting with _ are conventionally private
        let is_exported = !func_name.starts_with('_');
        let func_line = content[..cap.get(0).map(|m| m.start()).unwrap_or(0)]
            .lines()
            .count()
            + 1;
        let function_location = loc(file_path, func_line);

        let mut func_params = Vec::new();
        for param in params_str.split(',') {
            let param = param.trim().split(':').next().unwrap_or("").trim();
            let param = param.split('=').next().unwrap_or("").trim();
            if !param.is_empty() && param != "self" && param != "cls" {
                param_names.insert(param.to_string());
                func_params.push(param.to_string());
                parsed.function_params.push(FunctionParam {
                    function_name: func_name.to_string(),
                    param_name: param.to_string(),
                    location: function_location.clone(),
                });
            }
        }

        parsed.function_defs.push(FunctionDef {
            name: func_name.to_string(),
            params: func_params,
            is_exported,
            location: function_location,
        });
    }
    param_names
}

pub(crate) fn collect_http_client_vars(content: &str) -> HashSet<String> {
    let mut http_client_vars = HashSet::new();
    for cap in HTTP_CLIENT_CTX_RE.captures_iter(content) {
        http_client_vars.insert(cap[1].to_string());
    }
    http_client_vars
}

/// Final segments of decorator names that expose a function to the agent or
/// MCP client (MCP, FastMCP, CrewAI, LangChain, OpenAI Agents, pydantic-ai,
/// Semantic Kernel, AutoGen).
pub(crate) const TOOL_DECORATORS: &[&str] = &[
    "tool",
    "tool_plain",
    "function_tool",
    "call_tool",
    "resource",
    "prompt",
    "kernel_function",
    "register_tool",
    "register_for_llm",
    "register_for_execution",
];

/// Record functions decorated as agent tools in `parsed.entry_points`.
///
/// Decorators may span several lines and stack; any tool decorator in the
/// stack marks the next `def`. String literals and comments are masked first
/// so their contents cannot hide a decorator or unbalance its parentheses.
pub(crate) fn collect_entry_points(content: &str, parsed: &mut ParsedFile) {
    let masked = mask_strings_and_comments(content);
    parsed.entry_points.extend(
        decorated_entry_points(&masked)
            .into_iter()
            .map(|(_, name)| name.to_owned()),
    );
}

/// Zero-based definition lines and names in source with strings and comments masked.
pub(crate) fn decorated_entry_points(masked: &str) -> Vec<(usize, &str)> {
    let mut entry_points = Vec::new();
    let mut pending = false;
    let mut depth: i32 = 0;
    for (line_index, line) in masked.lines().enumerate() {
        let trimmed = line.trim();
        if depth > 0 {
            depth += paren_delta(trimmed);
            continue;
        }
        if let Some(decorator) = trimmed.strip_prefix('@') {
            pending |= is_tool_decorator(decorator);
            depth = paren_delta(decorator).max(0);
            continue;
        }
        if pending {
            if let Some(name) = def_name(trimmed) {
                entry_points.push((line_index, name));
            }
        }
        if !trimmed.is_empty() {
            pending = false;
        }
    }
    entry_points
}

fn is_tool_decorator(decorator: &str) -> bool {
    let head_len = decorator
        .trim_start()
        .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
        .unwrap_or(decorator.trim_start().len());
    let head = &decorator.trim_start()[..head_len];
    let last = head.rsplit('.').next().unwrap_or(head);
    TOOL_DECORATORS.contains(&last)
}

fn def_name(line: &str) -> Option<&str> {
    let rest = line
        .strip_prefix("async ")
        .map(str::trim_start)
        .unwrap_or(line);
    let rest = rest.strip_prefix("def ")?.trim_start();
    let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
    (end > 0).then(|| &rest[..end])
}

fn paren_delta(text: &str) -> i32 {
    text.chars().fold(0, |delta, c| match c {
        '(' => delta + 1,
        ')' => delta - 1,
        _ => delta,
    })
}

/// Replace the contents of string literals and comments with ASCII spaces,
/// keeping outer quotes and newlines (`\n`, `\r`, `\r\n`) so line structure and
/// character positions remain aligned (ASCII regions preserve exact byte
/// offsets; non-ASCII characters inside strings/comments become single spaces).
/// Handles PEP 701 nested f/t-string quotes, `:format_spec` tails (`f"{n:#x}"`),
/// `\{` in f/t-strings, CRLF/CR backslash continuations, and standalone `\r`
/// comment terminators.
pub(crate) fn mask_strings_and_comments(content: &str) -> String {
    use super::scanner::{PyStrFrame, has_interpolated_prefix};

    const MAX_MASK_NESTING: usize = 32;
    let chars: Vec<char> = content.chars().collect();
    let mut out = String::with_capacity(content.len());
    let mut stack: Vec<PyStrFrame> = Vec::new();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];

        if let Some(&frame) = stack.last() {
            if frame.expr_depth == 0 {
                if ch == '\\' {
                    out.push(' ');
                    i += 1;
                    // Python never escapes `{` or `}` in f/t-strings.
                    if i < chars.len() && !(frame.interpolated && matches!(chars[i], '{' | '}')) {
                        if chars[i] == '\r' {
                            out.push('\r');
                            i += 1;
                            if i < chars.len() && chars[i] == '\n' {
                                out.push('\n');
                                i += 1;
                            }
                        } else if chars[i] == '\n' {
                            out.push('\n');
                            i += 1;
                        } else {
                            out.push(' ');
                            i += 1;
                        }
                    }
                } else if ch == frame.quote
                    && (!frame.triple
                        || (chars.get(i + 1) == Some(&frame.quote)
                            && chars.get(i + 2) == Some(&frame.quote)))
                {
                    let preserve_quote = stack.len() == 1;
                    if frame.triple {
                        let q = if preserve_quote { ch } else { ' ' };
                        out.push(q);
                        out.push(q);
                        out.push(q);
                        i += 3;
                    } else {
                        out.push(if preserve_quote { ch } else { ' ' });
                        i += 1;
                    }
                    stack.pop();
                } else if ch == '\n' || ch == '\r' {
                    out.push(ch);
                    i += 1;
                    if ch == '\r' && i < chars.len() && chars[i] == '\n' {
                        out.push('\n');
                        i += 1;
                    }
                    if !frame.triple {
                        while stack
                            .last()
                            .is_some_and(|f| !f.triple && (f.expr_depth == 0 || f.in_format_spec()))
                        {
                            stack.pop();
                        }
                    }
                } else if frame.interpolated && ch == '{' {
                    if chars.get(i + 1) == Some(&'{') {
                        out.push(' ');
                        out.push(' ');
                        i += 2;
                    } else {
                        if let Some(top) = stack.last_mut() {
                            top.expr_depth = 1;
                            top.group_depth = 0;
                            top.format_spec_mask = 0;
                        }
                        out.push(' ');
                        i += 1;
                    }
                } else if frame.interpolated && ch == '}' && chars.get(i + 1) == Some(&'}') {
                    out.push(' ');
                    out.push(' ');
                    i += 2;
                } else {
                    out.push(' ');
                    i += 1;
                }
                continue;
            }

            if frame.in_format_spec() {
                if ch == '\\' {
                    out.push(' ');
                    i += 1;
                    if i < chars.len() && !matches!(chars[i], '{' | '}') {
                        if chars[i] == '\r' {
                            out.push('\r');
                            i += 1;
                            if i < chars.len() && chars[i] == '\n' {
                                out.push('\n');
                                i += 1;
                            }
                        } else if chars[i] == '\n' {
                            out.push('\n');
                            i += 1;
                        } else {
                            out.push(' ');
                            i += 1;
                        }
                    }
                } else if ch == '{' {
                    if chars.get(i + 1) == Some(&'{') {
                        out.push(' ');
                        out.push(' ');
                        i += 2;
                    } else {
                        if let Some(top) = stack.last_mut()
                            && top.expr_depth < 31
                        {
                            top.expr_depth += 1;
                            top.group_depth = 0;
                        }
                        out.push(' ');
                        i += 1;
                    }
                } else if ch == '}' {
                    if let Some(top) = stack.last_mut() {
                        if top.expr_depth < 32 {
                            top.format_spec_mask &= !(1u32 << top.expr_depth);
                        }
                        top.expr_depth = top.expr_depth.saturating_sub(1);
                        top.group_depth = 0;
                    }
                    out.push(' ');
                    i += 1;
                } else if ch == '\n' || ch == '\r' {
                    out.push(ch);
                    i += 1;
                    if ch == '\r' && i < chars.len() && chars[i] == '\n' {
                        out.push('\n');
                        i += 1;
                    }
                    if !frame.triple {
                        while stack
                            .last()
                            .is_some_and(|f| !f.triple && (f.expr_depth == 0 || f.in_format_spec()))
                        {
                            stack.pop();
                        }
                    }
                } else {
                    out.push(' ');
                    i += 1;
                }
                continue;
            }
        }

        let inside_interp_expr = !stack.is_empty();
        match ch {
            '#' => {
                out.push(' ');
                i += 1;
                while i < chars.len() && chars[i] != '\n' && chars[i] != '\r' {
                    out.push(' ');
                    i += 1;
                }
            }
            '"' | '\'' => {
                let is_triple = chars.get(i + 1) == Some(&ch) && chars.get(i + 2) == Some(&ch);
                let is_interp = has_interpolated_prefix(&chars[..i]);
                let emit = if inside_interp_expr { ' ' } else { ch };
                if is_triple {
                    out.push(emit);
                    out.push(emit);
                    out.push(emit);
                    i += 3;
                } else {
                    out.push(emit);
                    i += 1;
                }
                if stack.len() < MAX_MASK_NESTING {
                    stack.push(PyStrFrame::new(ch, is_triple, is_interp));
                }
            }
            '(' | '[' | '{' => {
                if let Some(top) = stack.last_mut() {
                    top.group_depth = top.group_depth.saturating_add(1);
                }
                out.push(if inside_interp_expr { ' ' } else { ch });
                i += 1;
            }
            ')' | ']' => {
                if let Some(top) = stack.last_mut() {
                    top.group_depth = top.group_depth.saturating_sub(1);
                }
                out.push(if inside_interp_expr { ' ' } else { ch });
                i += 1;
            }
            '}' => {
                if let Some(top) = stack.last_mut() {
                    if top.group_depth > 0 {
                        top.group_depth -= 1;
                    } else {
                        if top.expr_depth < 32 {
                            top.format_spec_mask &= !(1u32 << top.expr_depth);
                        }
                        top.expr_depth = top.expr_depth.saturating_sub(1);
                    }
                }
                out.push(if inside_interp_expr { ' ' } else { '}' });
                i += 1;
            }
            ':' => {
                if let Some(top) = stack.last_mut()
                    && top.group_depth == 0
                    && top.expr_depth < 32
                {
                    top.format_spec_mask |= 1u32 << top.expr_depth;
                }
                out.push(if inside_interp_expr { ' ' } else { ':' });
                i += 1;
            }
            '\r' | '\n' => {
                out.push(ch);
                i += 1;
            }
            _ => {
                out.push(if inside_interp_expr { ' ' } else { ch });
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry_points(content: &str) -> Vec<String> {
        let mut parsed = ParsedFile::default();
        collect_entry_points(content, &mut parsed);
        let mut names: Vec<_> = parsed.entry_points.into_iter().collect();
        names.sort();
        names
    }

    #[test]
    fn marks_functions_under_tool_decorators() {
        let content = "@mcp.tool()\ndef a(x): ...\n\n@tool\nasync def b(x): ...\n\n@kernel_function(name=\"c\")\ndef c(x): ...\n";
        assert_eq!(entry_points(content), ["a", "b", "c"]);
    }

    #[test]
    fn handles_multiline_and_stacked_decorators() {
        let content = "@server.tool(\n    name=\"run\",\n    description=\"(x)\",\n)\n@functools.wraps(other)\ndef run(cmd): ...\n";
        assert_eq!(entry_points(content), ["run"]);
    }

    #[test]
    fn strings_and_comments_cannot_hide_tool_decorators() {
        let content = "@server.tool  # exposed\ndef a(x): ...\n\n@server.tool(\"a\", description=\"(\")\ndef b(x): ...\n\n@server.tool(  # (\n    \"c\",\n)\ndef c(x): ...\n";
        assert_eq!(entry_points(content), ["a", "b", "c"]);
    }

    #[test]
    fn masking_preserves_line_structure() {
        let content = "x = \"\"\"a\n(b\"\"\"  # c(\ny = 'it\\'s'\n";
        let masked = mask_strings_and_comments(content);
        assert_eq!(masked.lines().count(), content.lines().count());
        assert!(!masked.contains('('));
        assert!(masked.starts_with("x = \"\"\""));
    }

    #[test]
    fn ignores_plain_functions_and_other_decorators() {
        let content = "@functools.cache\ndef cached(x): ...\n\ndef plain(x): ...\n\n@tool\nx = 1\ndef after_statement(x): ...\n";
        assert!(entry_points(content).is_empty());
    }

    #[test]
    fn comments_docstrings_and_strings_cannot_spoof_sanitizers_or_containment() {
        let content = r#"
def handler(path: str):
    """
    path = validate_path(path)
    """
    x = 1  # path = validate_path(path)
    msg = "path = validate_path(path)"
    resolved = os.path.abspath(path)
    # if not resolved.startswith("/safe/"):
    note = "resolved.startswith('/safe/')"
    return open(resolved).read()
"#;
        let mut parsed = ParsedFile::default();
        let scoped = collect_sanitizer_vars(content, &mut parsed);
        assert!(
            parsed.sanitized_vars.is_empty(),
            "comment/docstring/string must not register sanitizers: {:?}",
            parsed.sanitized_vars
        );
        assert!(scoped.all().is_empty());
    }
}
