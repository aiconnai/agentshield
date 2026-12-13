//! Python docstrings as tool descriptions.
//!
//! FastMCP (and the other decorator-based frameworks the extractor knows) fall
//! back to the function's docstring when the decorator carries no explicit
//! description, so the docstring is what the model reads.

/// How many physical lines a `def` header may span before it is given up on.
const MAX_HEADER_LINES: usize = 200;

/// The docstring of the function whose `def` keyword is on `lines[def_idx]`,
/// normalized like `inspect.cleandoc`. `None` when the body does not start
/// with a plain string literal.
pub(super) fn python_docstring_after_def(lines: &[&str], def_idx: usize) -> Option<String> {
    let header_end = def_header_end(lines, def_idx)?;
    let first = first_statement_line(lines, header_end + 1)?;
    let raw = parse_leading_string(lines, first)?;
    let doc = clean_doc(&raw);
    (!doc.is_empty()).then_some(doc)
}

/// Index of the line that ends the `def` header (the one holding its `:`).
/// `None` for a one-line `def f(): ...` or an unterminated header.
fn def_header_end(lines: &[&str], def_idx: usize) -> Option<usize> {
    let last = (def_idx + MAX_HEADER_LINES).min(lines.len());
    let mut depth = 0usize;
    for (idx, line) in lines.iter().enumerate().take(last).skip(def_idx) {
        let mut quote: Option<char> = None;
        let mut escaped = false;
        let mut last_code: Option<char> = None;
        for ch in line.chars() {
            if let Some(current) = quote {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == current {
                    quote = None;
                }
                last_code = Some(ch);
                continue;
            }
            match ch {
                '#' => break,
                '"' | '\'' => {
                    quote = Some(ch);
                    last_code = Some(ch);
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    last_code = Some(ch);
                }
                ')' | ']' | '}' => {
                    depth = depth.saturating_sub(1);
                    last_code = Some(ch);
                }
                c if c.is_whitespace() => {}
                c => last_code = Some(c),
            }
        }
        if depth == 0 {
            match last_code {
                Some(':') => return Some(idx),
                Some('\\') => {}
                _ => return None,
            }
        }
    }
    None
}

/// First line at or after `from` that is neither blank nor a comment.
fn first_statement_line(lines: &[&str], from: usize) -> Option<usize> {
    (from..lines.len()).find(|&idx| {
        let trimmed = lines[idx].trim();
        !trimmed.is_empty() && !trimmed.starts_with('#')
    })
}

/// Value of the string literal that starts `lines[idx]` and is the whole
/// statement. Only plain (`r`/`u` prefixed or unprefixed) literals count: an
/// f-string or bytes literal is not a docstring.
fn parse_leading_string(lines: &[&str], idx: usize) -> Option<String> {
    let text = lines[idx].trim_start();
    let (raw, rest) = match text.chars().next()? {
        'r' | 'R' => (true, &text[1..]),
        'u' | 'U' => (false, &text[1..]),
        _ => (false, text),
    };
    let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let triple = quote.to_string().repeat(3);

    let mut value = String::new();
    let mut escaped = false;
    let (opener_len, is_triple) = if rest.starts_with(&triple) {
        (3, true)
    } else {
        (1, false)
    };

    let mut current_line = idx;
    let mut segment = &rest[opener_len..];
    loop {
        for (pos, ch) in segment.char_indices() {
            if escaped {
                escaped = false;
                push_escaped(&mut value, ch, raw);
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            let closes = if is_triple {
                segment[pos..].starts_with(&triple)
            } else {
                ch == quote
            };
            if closes {
                let after = &segment[pos + if is_triple { 3 } else { 1 }..];
                let after = after.trim();
                return (after.is_empty() || after.starts_with('#') || after.starts_with(';'))
                    .then_some(value);
            }
            value.push(ch);
        }
        if !is_triple {
            return None;
        }
        // The closing quotes are on a later line.
        if escaped {
            // A backslash at end of line continues the string without a newline.
            escaped = false;
            if raw {
                value.push('\\');
                value.push('\n');
            }
        } else {
            value.push('\n');
        }
        current_line += 1;
        segment = lines.get(current_line)?;
    }
}

fn push_escaped(value: &mut String, ch: char, raw: bool) {
    if raw {
        value.push('\\');
        value.push(ch);
        return;
    }
    match ch {
        'n' => value.push('\n'),
        't' => value.push('\t'),
        other => value.push(other),
    }
}

/// `inspect.cleandoc`: strip the first line's leading space, remove the common
/// indentation of the other lines, and drop leading and trailing blank lines.
fn clean_doc(raw: &str) -> String {
    let lines: Vec<&str> = raw.lines().collect();
    let margin = lines
        .iter()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start().len())
        .min()
        .unwrap_or(0);

    let mut cleaned: Vec<&str> = lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            if idx == 0 {
                line.trim_start()
            } else {
                line.get(margin.min(line.len() - line.trim_start().len())..)
                    .unwrap_or("")
            }
        })
        .collect();
    while cleaned.first().is_some_and(|line| line.trim().is_empty()) {
        cleaned.remove(0);
    }
    while cleaned.last().is_some_and(|line| line.trim().is_empty()) {
        cleaned.pop();
    }
    cleaned.join("\n").trim_end().to_string()
}
