//! Call recording for the Python scanner: single-line and multi-line calls
//! share one pipeline, so a call formatted across several lines is classified
//! exactly like the same call on one line.

use std::collections::{HashMap, HashSet};

use once_cell::sync::Lazy;
use regex::Regex;

use crate::ir::execution_surface::*;
use crate::ir::{ArgumentSource, SourceLocation};
use crate::parser::{CallSite, ParsedFile};

use super::classify::{
    classify_argument, command_argument_text, is_write_open_mode, split_top_level_args,
};
use super::imports::PythonImports;
use super::patterns::*;

/// How many physical lines a single call may span before it is cut off.
const MAX_CALL_LINES: usize = 60;

/// Name immediately before an opening parenthesis, e.g. `os.system` in
/// `return os.system(`.
pub(crate) static CALL_NAME_BEFORE_PAREN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(\w+(?:\.\w+)*)\s*$").expect("static regex pattern is valid"));

const NON_CALL_KEYWORDS: &[&str] = &[
    "if", "elif", "while", "for", "with", "return", "yield", "assert", "in", "and", "or", "not",
    "is", "lambda", "del", "raise", "except",
];

pub(crate) struct CallContext<'a> {
    pub(crate) param_names: &'a HashSet<String>,
    pub(crate) http_client_vars: &'a HashSet<String>,
    pub(crate) imports: &'a PythonImports,
    /// Sanitized variable names visible at the call.
    pub(crate) sanitized: &'a HashSet<String>,
    /// Variables currently bound to `pathlib.Path(...)` expressions.
    pub(crate) path_vars: &'a HashMap<String, ArgumentSource>,
    pub(crate) caller: Option<&'a str>,
}

/// Match `func_name` against `pattern` strictly on dot boundaries so
/// `"open"` never matches `"subprocess.Popen"` or `"os.popen"`.
fn matches_qualified_pattern(func_name: &str, pattern: &str) -> bool {
    func_name == pattern
        || func_name
            .strip_suffix(pattern)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// A definition header has the same `name(args)` shape as a call but is not
/// one.
pub(crate) fn is_definition_header(trimmed: &str) -> bool {
    trimmed.starts_with("def ")
        || trimmed.starts_with("async def ")
        || trimmed.starts_with("class ")
}

pub(crate) fn is_non_call_keyword(name: &str) -> bool {
    NON_CALL_KEYWORDS.contains(&name)
}

/// Byte offset of the first `(` on `line` that is still open at the end of
/// the line. Parentheses inside string literals and comments are ignored.
pub(crate) fn first_unclosed_paren(line: &str) -> Option<usize> {
    code_parens(line)
        .into_iter()
        .find_map(|(open, close)| close.is_none().then_some(open))
}

/// Every `(` on `line` outside string literals and comments, in order, with
/// the byte offset of the `)` that balances it on the same line, if any.
/// Understands PEP 701 nested f/t-string quotes, `:format_spec` tails, and `\{`.
pub(crate) fn code_parens(line: &str) -> Vec<(usize, Option<usize>)> {
    use super::scanner::{PyStrFrame, PythonLineState, has_interpolated_prefix_str};

    let indexed: Vec<(usize, char)> = line.char_indices().collect();
    let mut parens: Vec<(usize, Option<usize>)> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut state = PythonLineState::default();
    let mut i = 0usize;
    let mut escaped = false;

    while i < indexed.len() {
        let (byte_idx, ch) = indexed[i];
        let next_ch = indexed.get(i + 1).map(|&(_, c)| c);
        let next2_ch = indexed.get(i + 2).map(|&(_, c)| c);
        if let Some(&frame) = state.stack.last() {
            if frame.expr_depth == 0 {
                if escaped {
                    escaped = false;
                    i += 1;
                } else if ch == '\\' {
                    if !(frame.interpolated && matches!(next_ch, Some('{' | '}'))) {
                        escaped = true;
                    }
                    i += 1;
                } else if ch == frame.quote
                    && (!frame.triple
                        || (next_ch == Some(frame.quote) && next2_ch == Some(frame.quote)))
                {
                    i += if frame.triple { 3 } else { 1 };
                    state.stack.pop();
                } else if frame.interpolated && ch == '{' {
                    if next_ch == Some('{') {
                        i += 2;
                    } else {
                        if let Some(top) = state.stack.last_mut() {
                            top.expr_depth = 1;
                            top.group_depth = 0;
                            top.format_spec_mask = 0;
                        }
                        i += 1;
                    }
                } else if frame.interpolated && ch == '}' && next_ch == Some('}') {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if frame.in_format_spec() {
                if escaped {
                    escaped = false;
                    i += 1;
                } else if ch == '\\' {
                    if !matches!(next_ch, Some('{' | '}')) {
                        escaped = true;
                    }
                    i += 1;
                } else if ch == '{' {
                    // Inside a Python `:format_spec`, `{` always begins a nested
                    // replacement expression (`{{` is a nested expression starting
                    // with a dict/set literal, never a literal escaped brace).
                    if let Some(top) = state.stack.last_mut()
                        && top.expr_depth < 31
                    {
                        top.expr_depth += 1;
                        top.group_depth = 0;
                    }
                    i += 1;
                } else if ch == '}' {
                    if let Some(top) = state.stack.last_mut() {
                        if top.expr_depth < 32 {
                            top.format_spec_mask &= !(1u32 << top.expr_depth);
                        }
                        top.expr_depth = top.expr_depth.saturating_sub(1);
                        top.group_depth = 0;
                    }
                    i += 1;
                } else {
                    i += 1;
                }
                continue;
            }
        }

        match ch {
            '#' => break,
            '"' | '\'' => {
                let is_triple = next_ch == Some(ch) && next2_ch == Some(ch);
                let is_interp = has_interpolated_prefix_str(&line[..byte_idx]);
                i += if is_triple { 3 } else { 1 };
                if state.stack.len() < 32 {
                    state.stack.push(PyStrFrame::new(ch, is_triple, is_interp));
                }
            }
            '(' => {
                if let Some(top) = state.stack.last_mut() {
                    top.group_depth = top.group_depth.saturating_add(1);
                }
                open.push(parens.len());
                parens.push((byte_idx, None));
                i += 1;
            }
            ')' => {
                if let Some(top) = state.stack.last_mut() {
                    top.group_depth = top.group_depth.saturating_sub(1);
                }
                if let Some(pending) = open.pop() {
                    parens[pending].1 = Some(byte_idx);
                }
                i += 1;
            }
            '[' | '{' => {
                if let Some(top) = state.stack.last_mut() {
                    top.group_depth = top.group_depth.saturating_add(1);
                }
                i += 1;
            }
            ']' => {
                if let Some(top) = state.stack.last_mut() {
                    top.group_depth = top.group_depth.saturating_sub(1);
                }
                i += 1;
            }
            '}' => {
                if let Some(top) = state.stack.last_mut() {
                    if top.group_depth > 0 {
                        top.group_depth -= 1;
                    } else {
                        if top.expr_depth < 32 {
                            top.format_spec_mask &= !(1u32 << top.expr_depth);
                        }
                        top.expr_depth = top.expr_depth.saturating_sub(1);
                    }
                }
                i += 1;
            }
            ':' => {
                if let Some(top) = state.stack.last_mut()
                    && top.group_depth == 0
                    && top.expr_depth < 32
                {
                    top.format_spec_mask |= 1u32 << top.expr_depth;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    parens
}

/// Join the arguments of the call whose `(` is at byte `open` of
/// `lines[start]`, up to the balanced closing paren. Comments are dropped and
/// line breaks become spaces. Parens inside strings and comments do not count.
/// Returns the joined text and the index of the line holding the close.
pub(crate) fn join_call_arguments(lines: &[&str], start: usize, open: usize) -> (String, usize) {
    let (joined, end, _closed) = join_call_arguments_inner(lines, start, open);
    (joined, end)
}

/// Like [`join_call_arguments`], also reporting whether the call closed within
/// `MAX_CALL_LINES` so the parser can record `ParseStatus::Partial` on cutoff.
pub(crate) fn join_call_arguments_checked(
    lines: &[&str],
    start: usize,
    open: usize,
) -> (String, usize, bool) {
    join_call_arguments_inner(lines, start, open)
}

/// Like [`join_call_arguments`], but `None` when the call is not closed within
/// the lookahead window, so the caller can keep what it already has.
pub(crate) fn join_closed_call_arguments(
    lines: &[&str],
    start: usize,
    open: usize,
) -> Option<(String, usize)> {
    let (joined, end, closed) = join_call_arguments_inner(lines, start, open);
    closed.then_some((joined, end))
}

fn join_call_arguments_inner(lines: &[&str], start: usize, open: usize) -> (String, usize, bool) {
    use super::scanner::{PyStrFrame, PythonLineState, has_interpolated_prefix_str};

    let mut joined = String::new();
    let mut depth = 1usize;
    let mut state = PythonLineState::default();
    let last = (start + MAX_CALL_LINES).min(lines.len());

    for (idx, line) in lines.iter().enumerate().take(last).skip(start) {
        let text = if idx == start {
            &line[open + 1..]
        } else {
            line
        };
        // Walk the text in place: a call usually closes long before the end
        // of its line, so copying the rest of the line per call would cost
        // quadratic time on a line with many calls.
        let mut pos = 0usize;
        let mut escaped = false;

        while let Some(ch) = text[pos..].chars().next() {
            let char_start = pos;
            pos += ch.len_utf8();
            let rest = &text[pos..];

            if let Some(&frame) = state.stack.last() {
                if frame.expr_depth == 0 {
                    if escaped {
                        escaped = false;
                        joined.push(ch);
                    } else if ch == '\\' {
                        if !(frame.interpolated
                            && matches!(rest.as_bytes().first(), Some(b'{' | b'}')))
                        {
                            escaped = true;
                        }
                        joined.push(ch);
                    } else if ch == frame.quote
                        && (!frame.triple || rest.starts_with(doubled_quote(frame.quote)))
                    {
                        joined.push(ch);
                        if frame.triple {
                            joined.push_str(doubled_quote(frame.quote));
                            pos += 2;
                        }
                        state.stack.pop();
                    } else if frame.interpolated && ch == '{' {
                        if rest.starts_with('{') {
                            joined.push_str("{{");
                            pos += 1;
                        } else {
                            if let Some(top) = state.stack.last_mut() {
                                top.expr_depth = 1;
                                top.group_depth = 0;
                                top.format_spec_mask = 0;
                            }
                            joined.push('{');
                        }
                    } else if frame.interpolated && ch == '}' && rest.starts_with('}') {
                        joined.push_str("}}");
                        pos += 1;
                    } else {
                        joined.push(ch);
                    }
                    continue;
                }
                if frame.in_format_spec() {
                    if escaped {
                        escaped = false;
                        joined.push(ch);
                    } else if ch == '\\' {
                        if !matches!(rest.as_bytes().first(), Some(b'{' | b'}')) {
                            escaped = true;
                        }
                        joined.push(ch);
                    } else if ch == '{' {
                        // Inside a Python `:format_spec`, `{` always begins a nested
                        // replacement expression (never `{{` literal escaping).
                        if let Some(top) = state.stack.last_mut()
                            && top.expr_depth < 31
                        {
                            top.expr_depth += 1;
                            top.group_depth = 0;
                        }
                        joined.push('{');
                    } else if ch == '}' {
                        if let Some(top) = state.stack.last_mut() {
                            if top.expr_depth < 32 {
                                top.format_spec_mask &= !(1u32 << top.expr_depth);
                            }
                            top.expr_depth = top.expr_depth.saturating_sub(1);
                            top.group_depth = 0;
                        }
                        joined.push('}');
                    } else {
                        joined.push(ch);
                    }
                    continue;
                }
            }

            match ch {
                '#' => break,
                '"' | '\'' => {
                    let is_triple = rest.starts_with(doubled_quote(ch));
                    let is_interp = has_interpolated_prefix_str(&text[..char_start]);
                    joined.push(ch);
                    if is_triple {
                        joined.push_str(doubled_quote(ch));
                        pos += 2;
                    }
                    if state.stack.len() < 32 {
                        state.stack.push(PyStrFrame::new(ch, is_triple, is_interp));
                    }
                }
                '(' | '[' | '{' => {
                    if let Some(top) = state.stack.last_mut() {
                        top.group_depth = top.group_depth.saturating_add(1);
                    } else {
                        depth += 1;
                    }
                    joined.push(ch);
                }
                ')' | ']' => {
                    if let Some(top) = state.stack.last_mut() {
                        top.group_depth = top.group_depth.saturating_sub(1);
                    } else {
                        depth -= 1;
                        if depth == 0 {
                            return (joined, idx, true);
                        }
                    }
                    joined.push(ch);
                }
                '}' => {
                    if let Some(top) = state.stack.last_mut() {
                        if top.group_depth > 0 {
                            top.group_depth -= 1;
                        } else {
                            if top.expr_depth < 32 {
                                top.format_spec_mask &= !(1u32 << top.expr_depth);
                            }
                            top.expr_depth = top.expr_depth.saturating_sub(1);
                        }
                    } else {
                        depth -= 1;
                        if depth == 0 {
                            return (joined, idx, true);
                        }
                    }
                    joined.push('}');
                }
                ':' => {
                    if let Some(top) = state.stack.last_mut()
                        && top.group_depth == 0
                        && top.expr_depth < 32
                    {
                        top.format_spec_mask |= 1u32 << top.expr_depth;
                    }
                    joined.push(':');
                }
                _ => joined.push(ch),
            }
        }

        state.unwind_single_line_at_eol(escaped);
        joined.push(' ');
    }

    (joined, last.saturating_sub(1), false)
}

/// The two quote characters that, after `quote`, open or close a
/// triple-quoted string.
fn doubled_quote(quote: char) -> &'static str {
    if quote == '"' { "\"\"" } else { "''" }
}

/// Record one call: its call site, and every sink family it belongs to.
pub(crate) fn record_call(
    ctx: &CallContext<'_>,
    raw_name: &str,
    args_str: &str,
    call_location: SourceLocation,
    parsed: &mut ParsedFile,
) {
    // Sink patterns are written against canonical names (`subprocess.run`),
    // so resolve import aliases before matching them.
    let canonical = ctx.imports.canonical_call_name(raw_name);
    let func_name = canonical.as_str();

    let arg_source = classify_argument(
        command_argument_text(args_str),
        ctx.param_names,
        ctx.sanitized,
    );

    // Record CallSite for cross-file analysis
    let all_args = split_top_level_args(args_str)
        .iter()
        .map(|a| classify_argument(a.trim(), ctx.param_names, ctx.sanitized))
        .collect::<Vec<_>>();
    parsed.call_sites.push(CallSite {
        callee: raw_name.to_string(),
        arguments: all_args,
        caller: ctx.caller.map(str::to_string),
        location: call_location.clone(),
    });

    // Subprocess/command execution
    if SUBPROCESS_PATTERNS
        .iter()
        .any(|p| matches_qualified_pattern(func_name, p))
    {
        parsed.commands.push(CommandInvocation {
            function: func_name.to_string(),
            command_arg: arg_source.clone(),
            location: call_location.clone(),
        });
    }

    // Network operations
    if NETWORK_PATTERNS
        .iter()
        .any(|p| matches_qualified_pattern(func_name, p))
    {
        let sends_data = func_name.contains("post")
            || func_name.contains("put")
            || func_name.contains("patch")
            || args_str.contains("data=")
            || args_str.contains("json=");
        let method = if func_name.contains("get") {
            Some("GET".into())
        } else if func_name.contains("post") {
            Some("POST".into())
        } else if func_name.contains("put") {
            Some("PUT".into())
        } else {
            None
        };
        parsed.network_operations.push(NetworkOperation {
            function: func_name.to_string(),
            url_arg: arg_source.clone(),
            method,
            sends_data,
            location: call_location.clone(),
        });
    }

    // Dynamic exec
    if DYNAMIC_EXEC_PATTERNS.contains(&func_name) {
        parsed.dynamic_exec.push(DynamicExec {
            function: func_name.to_string(),
            code_arg: arg_source.clone(),
            location: call_location.clone(),
        });
    }

    // Tracked `pathlib.Path` variable I/O (`p.read_text()`, `p.write_text()`, `p.open(...)`)
    if let Some((obj, method)) = raw_name.rsplit_once('.') {
        if let Some(bound_path) = ctx.path_vars.get(obj) {
            if method == "open" {
                let op_type = if is_write_open_mode(args_str, 0) {
                    FileOpType::Write
                } else {
                    FileOpType::Read
                };
                parsed.file_operations.push(FileOperation {
                    operation: op_type,
                    path_arg: bound_path.clone(),
                    location: call_location.clone(),
                });
            } else if let Some(op_type) = pathlib_io_method_op(method) {
                parsed.file_operations.push(FileOperation {
                    operation: op_type,
                    path_arg: bound_path.clone(),
                    location: call_location.clone(),
                });
            }
        }
    }

    // File operations (`open`, `io.open`, `codecs.open`, `builtins.open`).
    // Exact qualified match prevents `repo.open()` or `tar.open()` from false-matching.
    if FILE_READ_PATTERNS.contains(&func_name) {
        let op_type = if is_write_open_mode(args_str, 1) {
            FileOpType::Write
        } else {
            FileOpType::Read
        };
        let primary = command_argument_text(args_str).trim();
        let path_arg = if matches!(arg_source, ArgumentSource::Unknown) {
            ctx.path_vars
                .get(primary)
                .cloned()
                .unwrap_or_else(|| arg_source.clone())
        } else {
            arg_source.clone()
        };
        parsed.file_operations.push(FileOperation {
            operation: op_type,
            path_arg,
            location: call_location.clone(),
        });
    }

    record_http_client_call(ctx, raw_name, args_str, &arg_source, &call_location, parsed);
}

/// HTTP client variable method calls (FN-1 fix): `client.get(url)` where
/// `client` was bound from `async with AsyncClient() as client:`.
fn record_http_client_call(
    ctx: &CallContext<'_>,
    raw_name: &str,
    args_str: &str,
    arg_source: &ArgumentSource,
    call_location: &SourceLocation,
    parsed: &mut ParsedFile,
) {
    let Some((obj, method)) = raw_name.rsplit_once('.') else {
        return;
    };
    if !ctx.http_client_vars.contains(obj) || !HTTP_CLIENT_METHODS.contains(&method) {
        return;
    }
    let sends_data = method == "post"
        || method == "put"
        || method == "patch"
        || args_str.contains("data=")
        || args_str.contains("json=");
    let http_method = match method {
        "get" => Some("GET".into()),
        "post" => Some("POST".into()),
        "put" => Some("PUT".into()),
        "delete" => Some("DELETE".into()),
        "head" => Some("HEAD".into()),
        "patch" => Some("PATCH".into()),
        _ => None,
    };
    parsed.network_operations.push(NetworkOperation {
        function: raw_name.to_string(),
        url_arg: arg_source.clone(),
        method: http_method,
        sends_data,
        location: call_location.clone(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_first_unclosed_paren() {
        assert_eq!(first_unclosed_paren("return os.system("), Some(16));
        assert_eq!(first_unclosed_paren("f(a) + g("), Some(8));
        assert_eq!(first_unclosed_paren("f(a)"), None);
        assert_eq!(first_unclosed_paren("x = \"(\"  # (("), None);
    }

    #[test]
    fn pairs_code_parens_with_their_close_on_the_line() {
        assert_eq!(
            code_parens("str(run(a, \"(\")), b(  # ("),
            vec![(3, Some(15)), (7, Some(14)), (19, None)]
        );
        assert_eq!(code_parens("x = \"f(a)\""), vec![]);
        assert_eq!(code_parens("a) (b"), vec![(3, None)]);
    }

    #[test]
    fn joins_arguments_to_the_balanced_close() {
        let lines = [
            "os.system(",
            "    \"ls \"",
            "    + user",
            "    + \" -la\"",
            ")",
            "next()",
        ];
        let (args, end) = join_call_arguments(&lines, 0, 9);
        assert_eq!(
            args.split_whitespace().collect::<Vec<_>>().join(" "),
            "\"ls \" + user + \" -la\""
        );
        assert_eq!(end, 4);
    }

    #[test]
    fn ignores_parens_in_strings_and_comments() {
        let lines = [
            "run(",
            "    \"a ) b\"  # ) here",
            "    + user,",
            "    shell=True)",
            "x",
        ];
        let (args, end) = join_call_arguments(&lines, 0, 3);
        assert!(args.contains("+ user"));
        assert!(args.contains("shell=True"));
        assert!(!args.contains("here"));
        assert_eq!(end, 3);
    }

    #[test]
    fn handles_nested_brackets_and_triple_quotes() {
        let lines = [
            "f(",
            "    \"\"\"a ) \"b\" (\"\"\" + [1, (2)],",
            "    x)",
            "y",
        ];
        let (args, end) = join_call_arguments(&lines, 0, 1);
        assert!(args.contains("[1, (2)]"));
        assert!(args.trim_end().ends_with("x"));
        assert_eq!(end, 2);
    }

    #[test]
    fn unterminated_call_is_cut_off_at_end_of_input() {
        let lines = ["f(", "    a,"];
        let (args, end) = join_call_arguments(&lines, 0, 1);
        assert!(args.contains('a'));
        assert_eq!(end, 1);
    }
}
