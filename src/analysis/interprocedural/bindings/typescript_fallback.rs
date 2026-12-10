//! Conservative bindings for straight-line statements without the TypeScript AST feature.

use std::collections::HashSet;

use crate::adapter::mcp::tools::{
    McpToolHandler, extract_mcp_tool_declarations_from_source, source_loc_span,
};
use crate::ir::SourceFile;

use super::super::typescript::TS_FUNC_DEF_RE;
use super::expression::{
    Syntax, assignment, call_parts, comma_parts, enclosed, evaluate, matching_close, operands,
    split_once_top_level, top_level_separator,
};
use super::{
    Call, Parameter, Scope, Value, blank_ranges, identifier, mask_js_non_code, return_value,
};

pub(super) fn scopes(file: &SourceFile) -> Vec<Scope> {
    let cleaned = mask_js_non_code(&file.content, false);
    let declarations = mask_js_non_code(&file.content, true);
    let mut scopes = Vec::new();
    let mut function_bodies = Vec::new();
    let mut named_handlers = HashSet::new();

    for tool in extract_mcp_tool_declarations_from_source(&file.path, &file.content) {
        match tool.handler {
            Some(McpToolHandler::Named { symbol }) => {
                named_handlers.insert(symbol);
            }
            Some(McpToolHandler::Inline { location }) => {
                let mut lines = cleaned
                    .split_inclusive('\n')
                    .take(location.line.saturating_sub(1));
                let start = lines.by_ref().map(str::len).sum::<usize>() + location.column;
                let end = cleaned
                    .split_inclusive('\n')
                    .take(location.end_line.unwrap_or(location.line).saturating_sub(1))
                    .map(str::len)
                    .sum::<usize>()
                    + location.end_column.unwrap_or(location.column);
                let Some(handler) = cleaned.get(start..end) else {
                    continue;
                };
                let Some((parameter_list, body)) = inline_handler(handler) else {
                    continue;
                };
                let mut scope = Scope::new(None, location, parameters(parameter_list), false);
                scope.tool_inputs(true);
                if let Some(inner) = enclosed(body, b'{', b'}') {
                    let offset = start + handler.len() - body.len() + 1;
                    analyze_block(file, &mut scope, inner, offset);
                } else {
                    let offset = start + handler.len() - body.len();
                    let location = source_loc_span(&file.path, &cleaned, offset, end);
                    let value = evaluate(
                        body,
                        &scope.variables(),
                        Syntax::JavaScript,
                        location.line,
                        location.column,
                    );
                    scope.record_return(location, value);
                }
                scopes.push(scope);
                function_bodies.push(start..end);
            }
            None => {}
        }
    }

    let mut previous_end = 0;
    for definition in TS_FUNC_DEF_RE.captures_iter(&declarations) {
        let Some(name) = definition.get(1).or_else(|| definition.get(3)) else {
            continue;
        };
        let Some(parameter_list) = definition.get(2).or_else(|| definition.get(4)) else {
            continue;
        };
        let Some(header) = definition.get(0) else {
            continue;
        };
        let start = header.start() + header.as_str().len() - header.as_str().trim_start().len();
        if start < previous_end {
            continue;
        }
        let Some((open, close)) = block_span(&cleaned, header.end()) else {
            continue;
        };
        let name = name.as_str();
        let mut scope = Scope::new(
            Some(name.to_owned()),
            source_loc_span(&file.path, &cleaned, start, close + 1),
            parameters(&cleaned[parameter_list.range()]),
            true,
        );
        if named_handlers.contains(name) {
            scope.tool_inputs(true);
        }
        analyze_block(file, &mut scope, &cleaned[open + 1..close], open + 1);
        scopes.push(scope);
        function_bodies.push(start..close + 1);
        previous_end = close + 1;
    }

    let mut module = Scope::new(
        None,
        source_loc_span(&file.path, &cleaned, 0, cleaned.len()),
        Vec::new(),
        false,
    );
    let top_level = blank_ranges(&cleaned, function_bodies);
    analyze_block(file, &mut module, &top_level, 0);
    scopes.push(module);
    scopes
}

fn block_span(source: &str, after_signature: usize) -> Option<(usize, usize)> {
    let tail = source.get(after_signature..)?.trim_start();
    let open = after_signature + (source.len() - after_signature - tail.len());
    if tail.starts_with('{') {
        return Some((open, matching_close(source, open)?));
    }
    if let Some(annotation) = tail.strip_prefix(':') {
        let (type_text, _) = split_once_top_level(annotation, b'{')?;
        if !type_text.contains(';') {
            let open = open + 1 + type_text.len();
            return Some((open, matching_close(source, open)?));
        }
    }
    None
}

fn inline_handler(handler: &str) -> Option<(&str, &str)> {
    let head = handler
        .strip_prefix("async ")
        .map(str::trim_start)
        .unwrap_or(handler);
    if head.starts_with('(') {
        let close = matching_close(head, 0)?;
        let body = head[close + 1..]
            .trim_start()
            .strip_prefix("=>")?
            .trim_start();
        return Some((&head[1..close], body));
    }
    let (parameter, body) = head.split_once("=>")?;
    identifier(parameter.trim()).then(|| (parameter.trim(), body.trim_start()))
}

fn parameters(parameters: &str) -> Vec<Parameter> {
    comma_parts(parameters)
        .map(|item| {
            let pattern = split_once_top_level(item, b':')
                .or_else(|| assignment(item))
                .map_or(item, |(name, _)| name)
                .trim();
            let mut names = Vec::new();
            if identifier(pattern) {
                names.push(pattern.to_owned());
            } else if let Some(fields) = enclosed(pattern, b'{', b'}') {
                for field in comma_parts(fields) {
                    let name = split_once_top_level(field, b':')
                        .map_or(field, |(_, alias)| alias)
                        .trim();
                    if identifier(name) {
                        names.push(name.to_owned());
                    }
                }
            }
            Parameter::positional(names)
        })
        .collect()
}

fn analyze_block(file: &SourceFile, scope: &mut Scope, body: &str, body_offset: usize) {
    let mut variables = scope.variables();
    let mut tail = body;
    while !tail.is_empty() {
        let end = top_level_separator(tail, b"\n;").unwrap_or(tail.len());
        let statement = tail[..end].trim();
        let offset = body_offset + body.len() - tail.len() + tail[..end].len()
            - tail[..end].trim_start().len();
        tail = tail.get(end + 1..).unwrap_or_default();
        if statement.is_empty() {
            continue;
        }
        let location = source_loc_span(&file.path, &file.content, offset, offset + statement.len());
        let returned = return_value(statement);
        let declaration = ["const ", "let ", "var "]
            .into_iter()
            .find_map(|prefix| statement.strip_prefix(prefix))
            .unwrap_or(statement);
        let write = assignment(declaration).filter(|(binding, _)| identifier(binding));
        let expression = returned
            .or(write.map(|(_, expression)| expression))
            .unwrap_or(statement);
        let call = expression
            .strip_prefix("await ")
            .map(str::trim_start)
            .unwrap_or(expression);
        if let Some((name, args)) = call_parts(call) {
            if name.split('.').all(identifier) {
                let call_offset = offset + (call.as_ptr() as usize - statement.as_ptr() as usize);
                let call_location = source_loc_span(
                    &file.path,
                    &file.content,
                    call_offset,
                    call_offset + call.len(),
                );
                let (operands, has_spread) = operands(
                    args,
                    &variables,
                    Syntax::JavaScript,
                    call_location.line,
                    call_location.column,
                );
                scope.record_call(Call {
                    name: name.to_owned(),
                    location: call_location,
                    operands,
                    has_spread,
                    local_name_shadowed: variables.contains_key(name),
                });
            }
        }
        if let Some((binding, expression)) = write {
            let value = evaluate(
                expression,
                &variables,
                Syntax::JavaScript,
                location.line,
                location.column,
            );
            scope.observe(&value, &location);
            variables.insert(binding.to_owned(), value);
        }
        if let Some(expression) = returned {
            let value = evaluate(
                expression,
                &variables,
                Syntax::JavaScript,
                location.line,
                location.column,
            );
            scope.record_return(location, value);
            break;
        }
        if statement.ends_with('}')
            && statement.contains('{')
            && write.is_none()
            && call_parts(call).is_none()
        {
            // Nested control flow may write to any visible binding.
            variables
                .values_mut()
                .for_each(|value| *value = Value::default());
        }
    }
}
