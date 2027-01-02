use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::ir::ArgumentSource;
use crate::ir::execution_surface::*;
use crate::parser::ParsedFile;
use crate::parser::common::ScopedSanitizers;
use crate::semantics::looks_sensitive_name;

use super::calls::{
    CALL_NAME_BEFORE_PAREN_RE, CallContext, code_parens, first_unclosed_paren,
    is_definition_header, is_non_call_keyword, join_call_arguments_checked,
    join_closed_call_arguments, record_call,
};
use super::classify::{classify_argument, is_write_open_mode, loc, loc_from_range};
use super::imports::PythonImports;
use super::patterns::*;
use super::scope::FunctionScopes;

const MAX_PY_STR_NESTING: usize = 32;

pub(crate) fn has_interpolated_prefix(before: &[char]) -> bool {
    let mut prefix_count = 0usize;
    let mut saw_interp = false;
    let mut idx = before.len();
    while idx > 0 && prefix_count < 2 {
        let ch = before[idx - 1];
        if matches!(
            ch,
            'r' | 'R' | 'u' | 'U' | 'b' | 'B' | 'f' | 'F' | 't' | 'T'
        ) {
            if matches!(ch, 'f' | 'F' | 't' | 'T') {
                saw_interp = true;
            }
            prefix_count += 1;
            idx -= 1;
        } else {
            break;
        }
    }
    if prefix_count == 0 {
        return false;
    }
    let valid_boundary = idx == 0 || (!before[idx - 1].is_alphanumeric() && before[idx - 1] != '_');
    valid_boundary && saw_interp
}

pub(crate) fn has_interpolated_prefix_str(before: &str) -> bool {
    let bytes = before.as_bytes();
    let mut prefix_count = 0usize;
    let mut saw_interp = false;
    let mut idx = bytes.len();
    while idx > 0 && prefix_count < 2 {
        let b = bytes[idx - 1];
        if matches!(
            b,
            b'r' | b'R' | b'u' | b'U' | b'b' | b'B' | b'f' | b'F' | b't' | b'T'
        ) {
            if matches!(b, b'f' | b'F' | b't' | b'T') {
                saw_interp = true;
            }
            prefix_count += 1;
            idx -= 1;
        } else {
            break;
        }
    }
    if prefix_count == 0 || !saw_interp {
        return false;
    }
    if idx == 0 {
        return true;
    }
    !before[..idx]
        .chars()
        .next_back()
        .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
}

/// Normalize Python universal newlines (`\r\n` and standalone `\r` per PEP 278)
/// to `\n` so line-based scanner/def passes split lines identically to Python.
pub(crate) fn normalize_python_newlines(content: &str) -> std::borrow::Cow<'_, str> {
    if !content.contains('\r') {
        return std::borrow::Cow::Borrowed(content);
    }
    let mut out = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    std::borrow::Cow::Owned(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PyStrFrame {
    pub(crate) quote: char,
    pub(crate) triple: bool,
    pub(crate) interpolated: bool,
    pub(crate) expr_depth: usize,
    pub(crate) group_depth: usize,
    pub(crate) format_spec_mask: u32,
}

impl PyStrFrame {
    pub(crate) fn new(quote: char, triple: bool, interpolated: bool) -> Self {
        Self {
            quote,
            triple,
            interpolated,
            expr_depth: 0,
            group_depth: 0,
            format_spec_mask: 0,
        }
    }

    #[inline]
    pub(crate) fn in_format_spec(&self) -> bool {
        self.expr_depth > 0
            && self.expr_depth < 32
            && (self.format_spec_mask & (1u32 << self.expr_depth)) != 0
    }
}

/// Multiline lexical state carried across Python lines when stripping
/// non-executable text (triple-quoted strings, PEP 701 nested f/t-string
/// expressions and `:format_spec` tails, and backslash-continued quotes).
#[derive(Debug, Default, Clone)]
pub(crate) struct PythonLineState {
    pub(crate) stack: Vec<PyStrFrame>,
}

impl PythonLineState {
    pub(crate) fn is_inside_multiline_str(&self) -> bool {
        !self.stack.is_empty()
    }

    /// Unwind non-triple string frames at an unescaped end-of-line so malformed
    /// or unterminated single-line quotes or format specs cannot swallow the
    /// remainder of the file. Multiline `{...}` expressions inside f/t-strings
    /// (`expr_depth > 0 && !in_format_spec()`) remain open per PEP 701.
    pub(crate) fn unwind_single_line_at_eol(&mut self, escaped: bool) {
        if !escaped {
            while self
                .stack
                .last()
                .is_some_and(|f| !f.triple && (f.expr_depth == 0 || f.in_format_spec()))
            {
                self.stack.pop();
            }
        }
    }
}

/// Strip Python non-executable text (non-interpolated docstrings/multiline
/// literals and inline `#` comments outside string literals) while preserving
/// line and column positions of real code, handling backslash line-continuations
/// (`'a\\\n"""'`), `\{` literal backslashes before `{` in f/t-strings, format
/// specs containing `#` or quotes (`f"{addr:#x}"`, `f"{dt:%d %b '%y}"`), PEP 701
/// nested quotes inside f/t-string `{...}` expressions (`f"{""""""}"`,
/// `f"{"#"}"`), and keeping `f"""..."""` / `t"""..."""` content inspectable.
pub(crate) fn strip_python_non_code_line(line: &str, state: &mut PythonLineState) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut escaped = false;

    while i < chars.len() {
        let ch = chars[i];

        if let Some(&frame) = state.stack.last() {
            if frame.expr_depth == 0 {
                let mask_body = frame.triple && !frame.interpolated;
                if escaped {
                    escaped = false;
                    out.push(if mask_body { ' ' } else { ch });
                    i += 1;
                } else if ch == '\\' {
                    // Python never escapes `{` or `}` in f/t-strings: `\{` is a
                    // literal backslash immediately followed by an expression.
                    if !(frame.interpolated && matches!(chars.get(i + 1), Some(&'{' | &'}'))) {
                        escaped = true;
                    }
                    out.push(if mask_body { ' ' } else { ch });
                    i += 1;
                } else if ch == frame.quote
                    && (!frame.triple
                        || (chars.get(i + 1) == Some(&frame.quote)
                            && chars.get(i + 2) == Some(&frame.quote)))
                {
                    if frame.triple {
                        out.push(ch);
                        out.push(ch);
                        out.push(ch);
                        i += 3;
                    } else {
                        out.push(ch);
                        i += 1;
                    }
                    state.stack.pop();
                } else if frame.interpolated && ch == '{' {
                    if chars.get(i + 1) == Some(&'{') {
                        out.push('{');
                        out.push('{');
                        i += 2;
                    } else {
                        if let Some(top) = state.stack.last_mut() {
                            top.expr_depth = 1;
                            top.group_depth = 0;
                            top.format_spec_mask = 0;
                        }
                        out.push('{');
                        i += 1;
                    }
                } else if frame.interpolated && ch == '}' && chars.get(i + 1) == Some(&'}') {
                    out.push('}');
                    out.push('}');
                    i += 2;
                } else {
                    out.push(if mask_body { ' ' } else { ch });
                    i += 1;
                }
                continue;
            }

            if frame.in_format_spec() {
                if escaped {
                    escaped = false;
                    out.push(ch);
                    i += 1;
                } else if ch == '\\' {
                    if !matches!(chars.get(i + 1), Some(&'{' | &'}')) {
                        escaped = true;
                    }
                    out.push(ch);
                    i += 1;
                } else if ch == '{' {
                    // Inside a Python `:format_spec`, `{` always begins a nested
                    // replacement expression (`{{` opens an expression starting
                    // with a dict/set literal, never a literal escaped brace).
                    if let Some(top) = state.stack.last_mut()
                        && top.expr_depth < 31
                    {
                        top.expr_depth += 1;
                        top.group_depth = 0;
                    }
                    out.push('{');
                    i += 1;
                } else if ch == '}' {
                    if let Some(top) = state.stack.last_mut() {
                        if top.expr_depth < 32 {
                            top.format_spec_mask &= !(1u32 << top.expr_depth);
                        }
                        top.expr_depth = top.expr_depth.saturating_sub(1);
                        top.group_depth = 0;
                    }
                    out.push('}');
                    i += 1;
                } else {
                    // Format specs treat `#` and quotes as formatting text, not
                    // comments or string delimiters.
                    out.push(ch);
                    i += 1;
                }
                continue;
            }
        }

        // Top-level code OR inside an interpolated `{...}` expression
        match ch {
            '#' => break,
            '"' | '\'' => {
                let is_triple = chars.get(i + 1) == Some(&ch) && chars.get(i + 2) == Some(&ch);
                let is_interp = has_interpolated_prefix(&chars[..i]);
                if is_triple {
                    out.push(ch);
                    out.push(ch);
                    out.push(ch);
                    i += 3;
                } else {
                    out.push(ch);
                    i += 1;
                }
                if state.stack.len() < MAX_PY_STR_NESTING {
                    state.stack.push(PyStrFrame::new(ch, is_triple, is_interp));
                }
            }
            '(' | '[' | '{' => {
                if let Some(top) = state.stack.last_mut() {
                    top.group_depth = top.group_depth.saturating_add(1);
                }
                out.push(ch);
                i += 1;
            }
            ')' | ']' => {
                if let Some(top) = state.stack.last_mut() {
                    top.group_depth = top.group_depth.saturating_sub(1);
                }
                out.push(ch);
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
                out.push('}');
                i += 1;
            }
            ':' => {
                if let Some(top) = state.stack.last_mut()
                    && top.group_depth == 0
                    && top.expr_depth < 32
                {
                    top.format_spec_mask |= 1u32 << top.expr_depth;
                }
                out.push(':');
                i += 1;
            }
            _ => {
                out.push(ch);
                i += 1;
            }
        }
    }

    state.unwind_single_line_at_eol(escaped);
    out
}

fn is_pathlib_ctor_name(callee: &str, imports: &PythonImports) -> bool {
    matches!(
        callee,
        "Path" | "pathlib.Path" | "PurePath" | "pathlib.PurePath" | "PosixPath" | "WindowsPath"
    ) || imports.canonical_call_name(callee) == "pathlib.Path"
}

fn find_balanced_paren_end(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (rel_idx, ch) in s[open_idx..].char_indices() {
        let abs_idx = open_idx + rel_idx;
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(abs_idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_pathlib_ctor_call<'a>(
    expr: &'a str,
    imports: &PythonImports,
) -> Option<(&'a str, &'a str)> {
    let trimmed = expr.trim_start();
    let trimmed = trimmed.strip_prefix('(').unwrap_or(trimmed).trim_start();
    let open_idx = trimmed.find('(')?;
    let callee = trimmed[..open_idx].trim();
    if callee.is_empty()
        || !callee
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
        || !is_pathlib_ctor_name(callee, imports)
    {
        return None;
    }
    let close_idx = find_balanced_paren_end(trimmed, open_idx)?;
    Some((&trimmed[open_idx + 1..close_idx], &trimmed[close_idx + 1..]))
}

fn find_io_method_in_tail(tail: &str) -> Option<(&str, &str)> {
    let mut depth = 0isize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let bytes = tail.as_bytes();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let ch = tail[idx..].chars().next()?;
        let ch_len = ch.len_utf8();
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            idx += ch_len;
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                idx += ch_len;
            }
            '(' | '[' | '{' => {
                depth += 1;
                idx += ch_len;
            }
            ')' => {
                if depth > 0 {
                    depth -= 1;
                }
                idx += ch_len;
            }
            ']' | '}' => {
                depth -= 1;
                idx += ch_len;
            }
            ',' | ';' if depth <= 0 => break,
            '.' if depth <= 0 => {
                let after_dot = &tail[idx + 1..];
                let method_len = after_dot
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                if method_len > 0 {
                    let method = &after_dot[..method_len];
                    let after_method = after_dot[method_len..].trim_start();
                    if after_method.starts_with('(')
                        && (method == "open" || pathlib_io_method_op(method).is_some())
                    {
                        let rel_open = after_dot.len() - after_method.len();
                        let abs_open = idx + 1 + rel_open;
                        if let Some(close_idx) = find_balanced_paren_end(tail, abs_open) {
                            return Some((method, &tail[abs_open + 1..close_idx]));
                        }
                        return Some((method, ""));
                    }
                }
                idx += ch_len;
            }
            _ => idx += ch_len,
        }
    }
    None
}

fn split_top_level_assignment(trimmed: &str) -> Option<(&str, &str)> {
    let bytes = trimmed.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (idx, ch) in trimmed.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            '=' if depth == 0 => {
                let prev = idx.checked_sub(1).and_then(|p| bytes.get(p).copied());
                let next = bytes.get(idx + 1).copied();
                if matches!(prev, Some(b'=' | b'!' | b'<' | b'>')) || next == Some(b'=') {
                    continue;
                }
                return Some((trimmed[..idx].trim(), trimmed[idx + 1..].trim()));
            }
            _ => {}
        }
    }
    None
}

fn update_path_vars(
    trimmed: &str,
    imports: &PythonImports,
    param_names: &HashSet<String>,
    sanitized: &HashSet<String>,
    path_vars: &mut HashMap<String, ArgumentSource>,
) {
    let Some((lhs, rhs)) = split_top_level_assignment(trimmed) else {
        return;
    };
    let var_name = lhs.split(':').next().unwrap_or(lhs).trim();
    if var_name.is_empty()
        || !var_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return;
    }

    if let Some((inner_args, tail)) = extract_pathlib_ctor_call(rhs, imports) {
        if find_io_method_in_tail(tail).is_some() {
            path_vars.remove(var_name);
        } else {
            let src = classify_argument(inner_args, param_names, sanitized);
            path_vars.insert(var_name.to_string(), src);
        }
    } else if path_vars.contains_key(var_name) {
        let keeps_same_path = rhs.strip_prefix(var_name).is_some_and(|rest| {
            let rest = rest.trim_start();
            rest.starts_with('.') || rest.starts_with('/')
        });
        if !keeps_same_path {
            path_vars.remove(var_name);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_chained_pathlib_io(
    line: &str,
    file_path: &Path,
    line_num: usize,
    imports: &PythonImports,
    param_names: &HashSet<String>,
    sanitized: &HashSet<String>,
    parsed: &mut ParsedFile,
) {
    let mut search_from = 0usize;
    while let Some(rel_open) = line[search_from..].find('(') {
        let open_idx = search_from + rel_open;
        let before = &line[..open_idx];
        let Some(name_match) = CALL_NAME_BEFORE_PAREN_RE.find(before) else {
            search_from = open_idx + 1;
            continue;
        };
        let callee = name_match.as_str().trim_end();
        if !is_pathlib_ctor_name(callee, imports) {
            search_from = open_idx + 1;
            continue;
        }
        let Some(close_idx) = find_balanced_paren_end(line, open_idx) else {
            search_from = open_idx + 1;
            continue;
        };
        let inner_args = &line[open_idx + 1..close_idx];
        let tail = &line[close_idx + 1..];
        if let Some((method, op_args)) = find_io_method_in_tail(tail) {
            let op_type = if method == "open" {
                if is_write_open_mode(op_args, 0) {
                    FileOpType::Write
                } else {
                    FileOpType::Read
                }
            } else {
                pathlib_io_method_op(method).expect("matched method has FileOpType")
            };
            parsed.file_operations.push(FileOperation {
                operation: op_type,
                path_arg: classify_argument(inner_args, param_names, sanitized),
                location: loc_from_range(
                    file_path,
                    line_num,
                    line,
                    name_match.start(),
                    close_idx + 1,
                ),
            });
        }
        search_from = close_idx + 1;
    }
}

/// How many parentheses deep a nested call may sit on its line and still be
/// recorded. Each nested call re-reads its arguments to the balanced close, so
/// without a bound a line of `f(f(f(...)))` costs quadratic time.
pub(crate) const MAX_NESTED_CALL_DEPTH: usize = 16;

/// The `(` offset and arguments of the call that `CALL_RE` or `GITPYTHON_RE`
/// matched as `call` on `lines[line_idx]`. Both regexes stop at the first
/// `)`, which cuts short a call that nests another (`open(expand(p), "a")`)
/// or holds a `)` in a string, so the arguments are re-read up to the
/// balanced close. `captured`, the regex's own arguments, stands when the
/// call does not close within the lookahead window.
fn balanced_call_arguments(
    lines: &[&str],
    line_idx: usize,
    call: regex::Match<'_>,
    captured: &str,
) -> (usize, String) {
    let open = call.start()
        + call
            .as_str()
            .find('(')
            .expect("call match contains its opening paren");
    let args = join_closed_call_arguments(lines, line_idx, open)
        .map_or_else(|| captured.to_string(), |(joined, _end)| joined);
    (open, args)
}

/// Record the calls that open inside the arguments of a call `CALL_RE`
/// matched on `lines[line_idx]`. `CALL_RE` matches never overlap, so in
/// `str(subprocess.run(user, shell=True))` it sees only `str`. `outer_calls`
/// holds the `(` offset and match end of each `CALL_RE` match; a nested call
/// whose `(` is one of those was already recorded and is skipped. Calls
/// written inside string literals are not calls, and calls deeper than
/// [`MAX_NESTED_CALL_DEPTH`] are not recorded. `outer_calls` must be in line
/// order. Returns the `(` offsets of the calls recorded here.
fn record_nested_calls(
    ctx: &CallContext<'_>,
    lines: &[&str],
    line_idx: usize,
    file_path: &Path,
    outer_calls: &[(usize, usize)],
    parsed: &mut ParsedFile,
    truncated: &mut bool,
) -> Vec<usize> {
    let line = lines[line_idx];
    let parens = code_parens(line);
    // An outer call spans to its balanced `)`, or to the end of the line when
    // it closes on a later one. `CALL_RE` stops at the first `)`, which may
    // come earlier.
    let spans: Vec<(usize, usize)> = outer_calls
        .iter()
        .map(|&(open, match_end)| {
            let balanced_end = parens
                .binary_search_by_key(&open, |&(paren, _)| paren)
                .ok()
                .map(|idx| parens[idx].1.map_or(line.len(), |close| close + 1));
            (
                open,
                balanced_end.map_or(match_end, |end| end.max(match_end)),
            )
        })
        .collect();

    let mut recorded = Vec::new();
    // Furthest end of the spans opened before the current `(`.
    let mut covered_to = 0;
    let mut next_span = 0;
    // Closing offsets of the parentheses that enclose the current `(`.
    let mut enclosing: Vec<usize> = Vec::new();
    for &(paren, close) in &parens {
        while enclosing.last().is_some_and(|&end| end < paren) {
            enclosing.pop();
        }
        let depth = enclosing.len();
        enclosing.push(close.unwrap_or(usize::MAX));
        while let Some(&(open, end)) = spans.get(next_span) {
            if open >= paren {
                break;
            }
            covered_to = covered_to.max(end);
            next_span += 1;
        }

        let nested = covered_to > paren;
        let is_outer = outer_calls
            .binary_search_by_key(&paren, |&(open, _)| open)
            .is_ok();
        if !nested || is_outer {
            continue;
        }
        if depth > MAX_NESTED_CALL_DEPTH {
            *truncated = true;
            continue;
        }
        let Some(name_match) = CALL_NAME_BEFORE_PAREN_RE.find(&line[..paren]) else {
            continue;
        };
        let name = name_match.as_str().trim_end();
        if is_non_call_keyword(name) {
            continue;
        }
        let (args, _end_line, closed) = join_call_arguments_checked(lines, line_idx, paren);
        if !closed {
            *truncated = true;
        }
        let end = close.map_or(line.len(), |close| close + 1);
        let call_location = loc_from_range(file_path, line_idx + 1, line, name_match.start(), end);
        record_call(ctx, name, &args, call_location, parsed);
        recorded.push(paren);
    }
    recorded
}

pub(crate) fn scan_python_source(
    content: &str,
    file_path: &Path,
    param_names: &HashSet<String>,
    http_client_vars: &HashSet<String>,
    scoped_sanitizers: &ScopedSanitizers,
    parsed: &mut ParsedFile,
) -> bool {
    let mut truncated = false;
    let raw_lines: Vec<&str> = content.lines().collect();
    let mut line_state = PythonLineState::default();
    let mut masked_lines: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut starts_inside_multiline_str: Vec<bool> = Vec::with_capacity(raw_lines.len());
    for raw_line in &raw_lines {
        starts_inside_multiline_str.push(line_state.is_inside_multiline_str());
        masked_lines.push(strip_python_non_code_line(raw_line, &mut line_state));
        if line_state.stack.len() >= MAX_PY_STR_NESTING {
            truncated = true;
        }
    }
    let masked_refs: Vec<&str> = masked_lines.iter().map(String::as_str).collect();

    let imports = PythonImports::from_source(content);
    let mut scopes = FunctionScopes::default();
    // Sanitized names and `Path(...)` bindings visible in the active function.
    let mut visible_scope = String::new();
    let mut sanitized = scoped_sanitizers.view("");
    let mut path_vars: HashMap<String, ArgumentSource> = HashMap::new();

    for (line_idx, raw_line) in raw_lines.iter().enumerate() {
        let line_num = line_idx + 1;
        let line = masked_refs[line_idx];
        let trimmed = line.trim();

        if !starts_inside_multiline_str[line_idx] {
            scopes.advance(raw_line, line_idx);
        }
        let scope_path = scopes.path();
        if scope_path != visible_scope {
            sanitized = scoped_sanitizers.view(&scope_path);
            path_vars.clear();
            visible_scope = scope_path;
        }

        // Skip full-line comments and blanked docstring lines
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // A definition header has the same `name(args)` shape as a call
        // for the regex below. It establishes scope, but is not a call
        // site and must not participate in cross-file analysis.
        if FUNC_DEF_RE.is_match(raw_line) {
            continue;
        }

        update_path_vars(trimmed, &imports, param_names, &sanitized, &mut path_vars);
        scan_chained_pathlib_io(
            line,
            file_path,
            line_num,
            &imports,
            param_names,
            &sanitized,
            parsed,
        );

        // Check env var access
        for cap in ENV_ACCESS_RE.captures_iter(line) {
            let var_name = cap
                .get(1)
                .or_else(|| cap.get(2))
                .or_else(|| cap.get(3))
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            let is_sensitive = looks_sensitive_name(&var_name);
            parsed.env_accesses.push(EnvAccess {
                var_name: ArgumentSource::Literal(var_name),
                is_sensitive,
                location: loc(file_path, line_num),
            });
        }

        let ctx = CallContext {
            param_names,
            http_client_vars,
            imports: &imports,
            sanitized: &sanitized,
            path_vars: &path_vars,
            caller: scopes.current_name(),
        };

        // Check function calls. Calls that close on this line are matched by
        // `CALL_RE`; a call whose parenthesis stays open is joined with its
        // continuation lines below.
        // `(` offset and match end of each `CALL_RE` match.
        let mut outer_calls: Vec<(usize, usize)> = Vec::new();
        for cap in CALL_RE.captures_iter(line) {
            let name_match = cap.get(1).expect("call name capture");
            let call_range = cap.get(0).expect("call capture");
            let call_location = loc_from_range(
                file_path,
                line_num,
                line,
                call_range.start(),
                call_range.end(),
            );
            let (open, args) = balanced_call_arguments(&masked_refs, line_idx, call_range, &cap[2]);
            record_call(&ctx, name_match.as_str(), &args, call_location, parsed);
            outer_calls.push((open, call_range.end()));
        }
        let nested_opens = record_nested_calls(
            &ctx,
            &masked_refs,
            line_idx,
            file_path,
            &outer_calls,
            parsed,
            &mut truncated,
        );

        // GitPython command execution (FN-2 fix):
        // Detect `repo.git.log(...)`, `repo.git.add(...)`, etc.
        for cap in GITPYTHON_RE.captures_iter(line) {
            if GITPYTHON_NON_EXEC_METHODS.contains(&&cap[2]) {
                continue;
            }
            let full_call = format!("{}.git.{}", &cap[1], &cap[2]);
            let call_range = cap.get(0).expect("GitPython call capture");
            let (_open, args) =
                balanced_call_arguments(&masked_refs, line_idx, call_range, &cap[3]);
            let arg_source = classify_argument(&args, param_names, &sanitized);
            parsed.commands.push(CommandInvocation {
                function: full_call,
                command_arg: arg_source,
                location: loc_from_range(
                    file_path,
                    line_num,
                    line,
                    call_range.start(),
                    call_range.end(),
                ),
            });
        }

        // Multi-line calls, e.g. black-formatted:
        //   os.system(
        //       "ls "
        //       + user
        //   )
        // `CALL_RE` cannot see these because `(` and `)` are on different
        // lines. Join the arguments up to the balanced closing paren.
        if !is_definition_header(trimmed) {
            if let Some(open) = first_unclosed_paren(line) {
                let already_recorded = outer_calls.iter().any(|&(outer, _)| outer == open)
                    || nested_opens.contains(&open);
                if let Some(name_match) = CALL_NAME_BEFORE_PAREN_RE.find(&line[..open]) {
                    let name_start = name_match.start();
                    if !already_recorded && !is_non_call_keyword(name_match.as_str().trim_end()) {
                        let (args, _end_line, closed) =
                            join_call_arguments_checked(&masked_refs, line_idx, open);
                        if !closed {
                            truncated = true;
                        }
                        let call_location =
                            loc_from_range(file_path, line_num, line, name_start, line.len());
                        record_call(
                            &ctx,
                            name_match.as_str().trim_end(),
                            &args,
                            call_location,
                            parsed,
                        );
                    }
                }
            }
        }
    }
    truncated
}
