//! Resolve aliases and operands of common value-preserving expressions.
//! Calls with unknown return semantics contribute no value dependencies.

use std::collections::BTreeMap;

use super::{Operand, Value, Variables, identifier};

const MAX_EXPRESSION_DEPTH: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Syntax {
    Python,
    JavaScript,
}

pub(super) fn evaluate(
    text: &str,
    variables: &Variables,
    syntax: Syntax,
    line: usize,
    column: usize,
) -> Value {
    Expression {
        variables,
        syntax,
        line,
        column,
        depth: 0,
    }
    .evaluate(text)
}

#[derive(Clone, Copy)]
struct Expression<'a> {
    variables: &'a Variables,
    syntax: Syntax,
    line: usize,
    column: usize,
    depth: usize,
}

impl Expression<'_> {
    fn evaluate(self, text: &str) -> Value {
        if self.depth == MAX_EXPRESSION_DEPTH {
            return Value::limited();
        }
        let text = text.trim();
        if let Some(value) = self.variables.get(text) {
            return value.clone();
        }
        let nested = Self {
            depth: self.depth + 1,
            ..self
        };
        if let Some(value) = self.environment(text) {
            return value;
        }
        if let Some((_, after)) = text.split_once(' ') {
            if text.starts_with("await ") {
                return nested.evaluate(after);
            }
        }

        if let Some(literal) = exact_string(text) {
            let opener = match literal.interpolation {
                Interpolation::None => return Value::default(),
                Interpolation::Python => "{",
                Interpolation::JavaScript => "${",
            };
            return Value::combine(
                interpolations(literal.body, opener)
                    .into_iter()
                    .map(|field| {
                        let expression = if literal.interpolation == Interpolation::Python {
                            field.split(['!', ':']).next().unwrap_or(field)
                        } else {
                            field
                        };
                        nested.evaluate(expression)
                    }),
            )
            .format();
        }

        if let Some((left, right)) = split_once_top_level(text, b'+') {
            let looks_like_concat =
                leading_string(left.trim()).is_some() || leading_string(right.trim()).is_some();
            let value = Value::combine([nested.evaluate(left), nested.evaluate(right)]);
            if looks_like_concat {
                return value.format();
            }
            // A numeric addition does not establish unescaped string reflection.
            return value;
        }

        if self.syntax == Syntax::Python {
            if let Some((format, values)) = split_once_top_level(text, b'%') {
                if let Some(literal) = exact_string(format.trim()) {
                    if literal
                        .body
                        .split("%%")
                        .any(|piece| piece.contains("%s") || piece.contains("%r"))
                    {
                        return nested.evaluate(values).format();
                    }
                    return Value::default();
                }
            }
        }

        if let Some((callee, arguments)) = call_parts(text) {
            if self.syntax == Syntax::Python {
                if let Some(receiver) = callee.strip_suffix(".format") {
                    return nested.format_call(receiver, arguments);
                }
            }
            return match callee {
                "str" | "String" => nested.evaluate(arguments),
                "JSON.stringify" | "json.dumps" => comma_parts(arguments)
                    .next()
                    .map(|value| nested.evaluate(value).serialized())
                    .unwrap_or_default(),
                _ => Value::default(),
            };
        }

        if let Some(inner) = enclosed(text, b'{', b'}') {
            let fields = comma_parts(inner)
                .filter_map(|item| {
                    if let Some((key, expr)) = split_once_top_level(item, b':') {
                        let key = key.trim();
                        let key = exact_string(key).map(|literal| literal.body).or_else(|| {
                            (self.syntax == Syntax::JavaScript && identifier(key)).then_some(key)
                        })?;
                        Some((key, nested.evaluate(expr)))
                    } else if self.syntax == Syntax::JavaScript && identifier(item) {
                        Some((item, nested.evaluate(item)))
                    } else {
                        None
                    }
                })
                .map(|(key, value)| (key.to_owned(), value))
                .collect::<BTreeMap<_, _>>();
            return Value::object(fields);
        }
        if let Some(inner) = enclosed(text, b'(', b')').or_else(|| enclosed(text, b'[', b']')) {
            let mut items = comma_parts(inner);
            let Some(first) = items.next() else {
                return Value::default();
            };
            let first = nested.evaluate(first);
            if text.starts_with('(') && top_level_separator(inner, b",").is_none() {
                return first;
            }
            return Value::combine(
                std::iter::once(first).chain(items.map(|expr| nested.evaluate(expr))),
            );
        }

        if let Some((object, member)) = split_once_top_level(text, b'.') {
            if self.variables.contains_key(object.trim()) {
                return nested.select_member(nested.evaluate(object), member);
            }
        }
        if let Some((object, member)) = split_once_top_level(text, b'[') {
            if let Some(literal) = member
                .trim()
                .strip_suffix(']')
                .and_then(|item| exact_string(item.trim()))
            {
                if self.variables.contains_key(object.trim()) {
                    return nested.evaluate(object).field(literal.body);
                }
            }
        }
        Value::default()
    }

    fn select_member(self, object: Value, member: &str) -> Value {
        let mut value = object;
        for name in member.split('.').map(str::trim) {
            if !identifier(name) {
                return Value::default();
            }
            value = value.field(name);
        }
        value
    }

    fn environment(self, text: &str) -> Option<Value> {
        let literal_key = |text| {
            exact_string(text)
                .filter(|string| string.interpolation == Interpolation::None)
                .map(|string| string.body)
        };
        let name = match self.syntax {
            Syntax::Python => {
                if !text.starts_with("os.") {
                    return None;
                }
                if let Some(index) = text
                    .strip_prefix("os.environ")
                    .and_then(|rest| enclosed(rest.trim(), b'[', b']'))
                {
                    literal_key(index.trim())?
                } else {
                    let (callee, args) = call_parts(text)?;
                    if !matches!(callee, "os.getenv" | "os.environ.get") {
                        return None;
                    }
                    literal_key(comma_parts(args).next()?)?
                }
            }
            Syntax::JavaScript => {
                let suffix = text.strip_prefix("process.env")?.trim_start();
                if let Some(member) = suffix.strip_prefix('.') {
                    let member = member.trim_start();
                    identifier(member).then_some(member)?
                } else {
                    literal_key(enclosed(suffix, b'[', b']')?.trim())?
                }
            }
        };
        let environment_root = match self.syntax {
            Syntax::Python => "os",
            Syntax::JavaScript => "process",
        };
        if self.variables.contains_key(environment_root) {
            return None;
        }
        Some(Value::environment(name, self.line, self.column))
    }

    fn format_call(self, receiver: &str, arguments: &str) -> Value {
        let receiver = receiver.trim();
        let Some(literal) = exact_string(receiver) else {
            return self.evaluate(receiver).format();
        };
        let arguments: Vec<_> = comma_parts(arguments).collect();
        let mut implicit_index = 0;
        Value::combine(
            interpolations(literal.body, "{")
                .into_iter()
                .filter_map(|field| {
                    let field = field.split(['!', ':', '.', '[']).next()?.trim();
                    let operand = if field.is_empty() {
                        let index = implicit_index;
                        implicit_index += 1;
                        *arguments.get(index)?
                    } else if let Ok(index) = field.parse::<usize>() {
                        *arguments.get(index)?
                    } else {
                        let keyword = arguments.iter().find_map(|argument| {
                            assignment(argument).filter(|(name, _)| *name == field)
                        })?;
                        keyword.1
                    };
                    Some(self.evaluate(operand))
                }),
        )
        .format()
    }
}

pub(super) fn operands(
    arguments: &str,
    variables: &Variables,
    syntax: Syntax,
    line: usize,
    column: usize,
) -> (Vec<Operand>, bool) {
    let mut has_spread = false;
    let operands = comma_parts(arguments)
        .map(|operand| {
            let keyword = (syntax == Syntax::Python)
                .then(|| assignment(operand))
                .flatten();
            let expression = keyword.map_or(operand, |(_, expression)| expression);
            if expression.starts_with('*') || expression.starts_with("...") {
                has_spread = true;
            }
            Operand {
                keyword: keyword.map(|(name, _)| name.to_owned()),
                value: evaluate(expression, variables, syntax, line, column),
            }
        })
        .collect();
    (operands, has_spread)
}

pub(super) fn call_parts(text: &str) -> Option<(&str, &str)> {
    let (head, tail) = split_once_top_level(text, b'(')?;
    let head = head.trim();
    if head.is_empty() {
        return None;
    }
    let arguments = enclosed(&text[text.len() - tail.len() - 1..], b'(', b')')?;
    Some((head, arguments))
}

pub(super) fn assignment(text: &str) -> Option<(&str, &str)> {
    let (lhs, rhs) = split_once_top_level(text, b'=')?;
    let lhs = lhs.trim();
    let rhs = rhs.trim();
    if rhs.starts_with('=') || rhs.starts_with('>') {
        return None;
    }
    Some((lhs, rhs))
}

pub(super) fn comma_parts(text: &str) -> impl Iterator<Item = &str> {
    let mut start = 0;
    let positions = top_level_positions(text, b",", usize::MAX);
    positions
        .into_iter()
        .chain(std::iter::once(text.len()))
        .filter_map(move |end| {
            let piece = text[start..end].trim();
            start = end + 1;
            (!piece.is_empty()).then_some(piece)
        })
}

pub(super) fn enclosed(text: &str, open: u8, close: u8) -> Option<&str> {
    let bytes = text.as_bytes();
    if bytes.first() != Some(&open) || bytes.last() != Some(&close) {
        return None;
    }
    (matching_close(text, 0) == Some(bytes.len() - 1)).then(|| &text[1..text.len() - 1])
}

pub(super) fn split_once_top_level(text: &str, delimiter: u8) -> Option<(&str, &str)> {
    let position = top_level_separator(text, &[delimiter])?;
    Some((&text[..position], &text[position + 1..]))
}

pub(super) fn top_level_separator(text: &str, delimiters: &[u8]) -> Option<usize> {
    if let [delimiter] = delimiters {
        if !text.as_bytes().contains(delimiter) {
            return None;
        }
    }
    top_level_positions(text, delimiters, 1).into_iter().next()
}

fn top_level_positions(text: &str, delimiters: &[u8], limit: usize) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        let current = bytes[cursor];
        if delimiters.contains(&current) {
            found.push(cursor);
            if found.len() == limit {
                break;
            }
        }
        cursor = match current {
            b'\'' | b'"' | b'`' => quote_end(bytes, cursor).unwrap_or(bytes.len()),
            b'(' | b'[' | b'{' => matching_close(text, cursor).map_or(bytes.len(), |end| end + 1),
            _ => cursor + 1,
        };
    }
    found
}

pub(super) fn matching_close(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut stack = vec![*bytes.get(start)?];
    let mut cursor = start + 1;
    while let Some(&current) = bytes.get(cursor) {
        match current {
            b'\'' | b'"' | b'`' => {
                cursor = quote_end(bytes, cursor)?;
                continue;
            }
            b'(' | b'[' | b'{' => stack.push(current),
            b')' | b']' | b'}' => {
                let expected = match stack.pop()? {
                    b'(' => b')',
                    b'[' => b']',
                    b'{' => b'}',
                    _ => return None,
                };
                if current != expected {
                    return None;
                }
                if stack.is_empty() {
                    return Some(cursor);
                }
            }
            _ => {}
        }
        cursor += 1;
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Interpolation {
    Python,
    JavaScript,
    None,
}

struct StringLiteral<'a> {
    body: &'a str,
    end: usize,
    interpolation: Interpolation,
}

fn exact_string(text: &str) -> Option<StringLiteral<'_>> {
    leading_string(text).filter(|literal| literal.end == text.len())
}

fn leading_string(text: &str) -> Option<StringLiteral<'_>> {
    let bytes = text.as_bytes();
    let quote = bytes
        .iter()
        .position(|byte| !matches!(byte, b'f' | b'F' | b'r' | b'R' | b'b' | b'B' | b'u' | b'U'))?;
    let delimiter = bytes[quote];
    if quote > 2 || !matches!(delimiter, b'\'' | b'"' | b'`') {
        return None;
    }
    let end = quote_end(bytes, quote)?;
    let width = quote_width(bytes, quote);
    let interpolation = if delimiter == b'`' {
        Interpolation::JavaScript
    } else if bytes[..quote]
        .iter()
        .any(|byte| matches!(byte, b'f' | b'F'))
    {
        Interpolation::Python
    } else {
        Interpolation::None
    };
    Some(StringLiteral {
        body: &text[quote + width..end - width],
        end,
        interpolation,
    })
}

fn quote_width(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    if quote != b'`' && bytes.get(start + 1) == Some(&quote) && bytes.get(start + 2) == Some(&quote)
    {
        3
    } else {
        1
    }
}

fn quote_end(bytes: &[u8], start: usize) -> Option<usize> {
    let width = quote_width(bytes, start);
    let mut cursor = start + width;
    let delimiter = &bytes[start..start + width];
    while cursor < bytes.len() {
        if bytes[cursor] == b'\\' {
            cursor += 2;
            continue;
        }
        if bytes[cursor..].starts_with(delimiter) {
            return Some(cursor + width);
        }
        cursor += 1;
    }
    None
}

fn interpolations<'a>(text: &'a str, opener: &str) -> Vec<&'a str> {
    let mut cursor = 0;
    let mut fields = Vec::new();
    while let Some(offset) = text[cursor..].find(opener) {
        let start = cursor + offset;
        let expression_start = start + opener.len();
        if opener == "{" && text[expression_start..].starts_with('{') {
            cursor = expression_start + 1;
            continue;
        }
        if opener == "${"
            && text[..start]
                .bytes()
                .rev()
                .take_while(|byte| *byte == b'\\')
                .count()
                % 2
                == 1
        {
            cursor = expression_start;
            continue;
        }
        let Some(end) = matching_close(text, expression_start - 1) else {
            break;
        };
        fields.push(&text[expression_start..end]);
        cursor = end + 1;
    }
    fields
}
