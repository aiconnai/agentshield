use crate::ir::ArgumentSource;
use crate::ir::SourceLocation;
use std::path::Path;

/// Classify a call argument string to determine its source.
pub(crate) fn classify_argument(
    args_str: &str,
    param_names: &std::collections::HashSet<String>,
    sanitized_vars: &std::collections::HashSet<String>,
) -> ArgumentSource {
    let first_arg = split_top_level_args(args_str)
        .first()
        .copied()
        .unwrap_or("")
        .trim();

    if first_arg.is_empty() {
        return ArgumentSource::Unknown;
    }

    // Check if this is a sanitized variable first. Only pure references to a
    // sanitized variable (plain identifier, attribute chain / zero-arg method
    // call, or single literal subscript with no trailing operators) stay
    // sanitized; compound expressions like `safe[:0] + user_path` or
    // `safe.strip() + user_path` must stay tainted.
    if let Some(sanitized_ident) = pure_sanitized_base_ident(first_arg)
        && let Some(sanitizer) = sanitized_label_for_var(sanitized_ident, sanitized_vars)
    {
        return ArgumentSource::Sanitized { sanitizer };
    }

    let ident = first_arg.split('.').next().unwrap_or(first_arg);
    let ident = ident.split('[').next().unwrap_or(ident);

    // String literal. Single quote tokens can appear when a regex-level parse
    // sees an incomplete multiline literal; keep those conservative.
    if let Some(val) = python_string_literal(first_arg) {
        return ArgumentSource::Literal(val);
    }

    // `["git", "status"]` / `("git", "status")`: a sequence of string
    // literals is as fixed as one literal.
    if let Some(val) = literal_sequence(first_arg) {
        return ArgumentSource::Literal(val);
    }

    // f-string or format
    if first_arg.starts_with("f\"") || first_arg.starts_with("f'") || first_arg.contains(".format(")
    {
        return ArgumentSource::Interpolated;
    }

    // A quoted piece that is not a single literal is a concatenation or
    // `%` formatting carrying non-literal data (`"ls " + user + " -la"`).
    // An incomplete lone quote token stays `Unknown` (still tainted).
    if (first_arg.starts_with('"') || first_arg.starts_with('\''))
        && (first_arg.contains('+') || first_arg.contains('%'))
    {
        return ArgumentSource::Interpolated;
    }

    // os.environ / env var
    if first_arg.contains("os.environ") || first_arg.contains("os.getenv") {
        return ArgumentSource::EnvVar {
            name: first_arg.to_string(),
        };
    }

    // Known function parameter
    if param_names.contains(ident) {
        return ArgumentSource::Parameter {
            name: ident.to_string(),
        };
    }

    ArgumentSource::Unknown
}

/// Split call arguments on the commas that are not nested inside brackets or
/// string literals. Like `str::split(',')`, an empty input yields one empty
/// piece; a trailing comma does not add a phantom argument.
pub(crate) fn split_top_level_args(args: &str) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0;

    for (idx, ch) in args.char_indices() {
        if let Some(current) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == current {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                pieces.push(&args[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    pieces.push(&args[start..]);
    if pieces.len() > 1 && pieces.last().is_some_and(|last| last.trim().is_empty()) {
        pieces.pop();
    }
    pieces
}

/// Keyword names that carry the command, URL, or path of a call.
const PRIMARY_KEYWORDS: &[&str] = &["url", "args", "command", "cmd"];

/// The argument text to classify as the call's primary argument: the first
/// positional argument, or the value of a well-known keyword
/// (`url=...`, `args=...`) when every argument is a keyword.
pub(crate) fn command_argument_text(args: &str) -> &str {
    let pieces = split_top_level_args(args);
    let mut keyword_value = None;
    for piece in &pieces {
        let piece = piece.trim();
        match keyword_argument(piece) {
            None => return piece,
            Some((name, value)) => {
                if keyword_value.is_none() && PRIMARY_KEYWORDS.contains(&name) {
                    keyword_value = Some(value);
                }
            }
        }
    }
    keyword_value.unwrap_or_else(|| pieces.first().copied().unwrap_or("").trim())
}

/// `(name, value)` for a `name=value` keyword argument.
fn keyword_argument(piece: &str) -> Option<(&str, &str)> {
    let (name, value) = piece.split_once('=')?;
    let name = name.trim();
    let is_name = !name.is_empty() && name.chars().all(|ch| ch.is_alphanumeric() || ch == '_');
    (is_name && !value.starts_with('=')).then_some((name, value.trim()))
}

/// Inspect whether `open(...)` / `Path.open(...)` specifies a write/append/exclusive
/// mode (`w`, `a`, `x`, `+`) via its `mode=...` keyword or positional mode parameter
/// (`1` for builtin `open(path, mode)`, `0` for `Path.open(mode)`).
pub(crate) fn is_write_open_mode(args_str: &str, positional_mode_index: usize) -> bool {
    let mut positional_idx = 0usize;
    for piece in split_top_level_args(args_str) {
        let trimmed = piece.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, value)) = keyword_argument(trimmed) {
            if name == "mode" {
                return python_string_literal(value)
                    .is_some_and(|mode| mode.contains(['w', 'a', 'x', '+']));
            }
            continue;
        }
        if positional_idx == positional_mode_index {
            return python_string_literal(trimmed)
                .is_some_and(|mode| mode.contains(['w', 'a', 'x', '+']));
        }
        positional_idx += 1;
    }
    false
}

/// Value of `arg` when it is entirely string literals: one literal, or
/// several adjacent ones that Python joins implicitly (`"ls " "-la"`).
pub(crate) fn python_string_literal(arg: &str) -> Option<String> {
    let mut value = String::new();
    let mut rest = arg;
    loop {
        let (inner, consumed) = crate::parser::common::leading_string_literal(rest)?;
        value.push_str(inner);
        rest = rest[consumed..].trim_start();
        if rest.is_empty() {
            return Some(value);
        }
    }
}

/// Elements of a list or tuple display (`[...]`, `(...)`) joined with spaces
/// when every element is a string literal. `None` for an empty display, a
/// non-literal element (names, f-strings, concatenation, `*args`, a
/// comprehension), or text that merely starts with a bracket (`[a][0]`,
/// `["a"] + extra`).
fn literal_sequence(arg: &str) -> Option<String> {
    let arg = arg.trim();
    let close = match arg.chars().next()? {
        '[' => ']',
        '(' => ')',
        _ => return None,
    };
    if !arg.ends_with(close) || matching_close(arg)? != arg.len() - 1 {
        return None;
    }
    let inner = arg[1..arg.len() - 1].trim();
    if inner.is_empty() {
        return None;
    }
    let elements = split_top_level_args(inner)
        .into_iter()
        .map(|piece| python_string_literal(piece.trim()))
        .collect::<Option<Vec<_>>>()?;
    Some(elements.join(" "))
}

/// Byte index of the bracket that closes the one `text` starts with, skipping
/// string literals.
fn matching_close(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if let Some(current) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == current {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

pub(crate) use crate::parser::common::sanitized_label_for_var;

fn split_leading_ident(text: &str) -> Option<(&str, &str)> {
    let mut chars = text.char_indices();
    let (_, first) = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    let end = chars
        .find(|&(_, ch)| !(ch.is_ascii_alphanumeric() || ch == '_'))
        .map_or(text.len(), |(idx, _)| idx);
    Some((&text[..end], &text[end..]))
}

fn is_pure_subscript_literal(inner: &str) -> bool {
    let inner = inner.trim();
    if inner.is_empty() {
        return false;
    }
    if python_string_literal(inner).is_some() {
        return true;
    }
    let digits = inner.strip_prefix('-').unwrap_or(inner);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_pure_literal_arg(piece: &str) -> bool {
    let trimmed = piece.trim();
    if trimmed.is_empty() {
        return false;
    }
    let value = keyword_argument(trimmed).map_or(trimmed, |(_, v)| v);
    if python_string_literal(value).is_some() || matches!(value, "True" | "False" | "None") {
        return true;
    }
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty() {
        return false;
    }
    let mut saw_dot = false;
    digits.bytes().all(|b| {
        if b == b'.' && !saw_dot {
            saw_dot = true;
            true
        } else {
            b.is_ascii_digit()
        }
    })
}

/// Extract the leading identifier when `expr` is strictly a reference to that
/// variable (plain name, attribute chain with zero-arg or all-literal method
/// calls such as `safe.with_suffix(".json")`, or a literal subscript) with no
/// outer binary operators or non-literal arguments.
fn pure_sanitized_base_ident(expr: &str) -> Option<&str> {
    let trimmed = expr.trim();
    let (base, mut rest) = split_leading_ident(trimmed)?;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return Some(base);
        }
        if let Some(after_dot) = rest.strip_prefix('.') {
            let (_, after_attr) = split_leading_ident(after_dot.trim_start())?;
            let after_attr = after_attr.trim_start();
            if after_attr.starts_with('(') {
                let close = matching_close(after_attr)?;
                let inner = after_attr[1..close].trim();
                if !inner.is_empty()
                    && !split_top_level_args(inner)
                        .into_iter()
                        .all(is_pure_literal_arg)
                {
                    return None;
                }
                rest = &after_attr[close + 1..];
            } else {
                rest = after_attr;
            }
        } else if rest.starts_with('[') {
            let close = matching_close(rest)?;
            if !is_pure_subscript_literal(&rest[1..close]) {
                return None;
            }
            rest = &rest[close + 1..];
        } else {
            return None;
        }
    }
}

pub(crate) fn loc(file: &Path, line: usize) -> SourceLocation {
    SourceLocation {
        file: file.to_path_buf(),
        line,
        column: 0,
        end_line: Some(line),
        end_column: Some(0),
    }
}

pub(crate) fn loc_from_range(
    file: &Path,
    line: usize,
    source_line: &str,
    start_byte: usize,
    end_byte: usize,
) -> SourceLocation {
    SourceLocation {
        file: file.to_path_buf(),
        line,
        column: source_line[..start_byte].chars().count(),
        end_line: Some(line),
        end_column: Some(source_line[..end_byte].chars().count()),
    }
}

#[cfg(test)]
mod tests {
    use super::{command_argument_text, python_string_literal, split_top_level_args};

    #[test]
    fn splits_only_top_level_commas() {
        assert_eq!(
            split_top_level_args("\"a, b\" + x, f(1, 2), [3, 4]"),
            vec!["\"a, b\" + x", " f(1, 2)", " [3, 4]"]
        );
        assert_eq!(split_top_level_args(""), vec![""]);
        assert_eq!(split_top_level_args("a, b,"), vec!["a", " b"]);
        assert_eq!(split_top_level_args("a"), vec!["a"]);
    }

    #[test]
    fn primary_argument_skips_keywords_before_positional_values() {
        assert_eq!(command_argument_text("cmd, shell=True"), "cmd");
        assert_eq!(command_argument_text("shell=True, args=cmd"), "cmd");
        assert_eq!(command_argument_text("timeout=5, url=target"), "target");
        assert_eq!(command_argument_text("a == b"), "a == b");
        assert_eq!(command_argument_text("\"echo a, b\""), "\"echo a, b\"");
    }

    #[test]
    fn joins_adjacent_literals() {
        assert_eq!(
            python_string_literal("\"ls -la\"").as_deref(),
            Some("ls -la")
        );
        assert_eq!(
            python_string_literal("\"ls \" '-la'").as_deref(),
            Some("ls -la")
        );
        assert_eq!(
            python_string_literal("\"\"\"a\"\"\" \"b\"").as_deref(),
            Some("ab")
        );
    }

    #[test]
    fn rejects_anything_beyond_literals() {
        assert_eq!(python_string_literal("\"ls \" + user"), None);
        assert_eq!(python_string_literal("\"ls \" user"), None);
        assert_eq!(python_string_literal("\"ls \" \"open"), None);
        assert_eq!(python_string_literal("user"), None);
    }

    #[test]
    fn compound_expressions_on_sanitized_vars_remain_tainted() {
        use super::classify_argument;
        use crate::ir::ArgumentSource;
        use std::collections::HashSet;

        let params: HashSet<String> = ["user_path".to_string()].into_iter().collect();
        let sanitized: HashSet<String> =
            ["safe".to_string(), "safe::path:validate_path".to_string()]
                .into_iter()
                .collect();

        assert!(matches!(
            classify_argument("safe", &params, &sanitized),
            ArgumentSource::Sanitized { .. }
        ));
        assert!(matches!(
            classify_argument("safe.as_posix()", &params, &sanitized),
            ArgumentSource::Sanitized { .. }
        ));
        assert!(matches!(
            classify_argument("safe[0]", &params, &sanitized),
            ArgumentSource::Sanitized { .. }
        ));
        assert!(matches!(
            classify_argument("safe.with_suffix(\".json\")", &params, &sanitized),
            ArgumentSource::Sanitized { .. }
        ));
        assert!(matches!(
            classify_argument("safe.encode(\"utf-8\")", &params, &sanitized),
            ArgumentSource::Sanitized { .. }
        ));

        for bypass in [
            "safe[:0] + user_path",
            "safe.strip() + user_path",
            "safe.with_suffix(\".json\") + user_path",
            "safe / user_path",
            "safe.replace('a', user_path)",
            "safe[user_path]",
        ] {
            let src = classify_argument(bypass, &params, &sanitized);
            assert!(
                src.is_tainted(),
                "compound expression {bypass:?} must remain tainted, got {src:?}"
            );
        }
    }
}
