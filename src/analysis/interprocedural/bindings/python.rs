use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use crate::ir::SourceFile;
use crate::parser::python::PythonParser;
use crate::parser::python::calls::join_call_arguments;
use crate::parser::python::defs::{decorated_entry_points, mask_strings_and_comments};
use crate::parser::python::patterns::FUNC_DEF_RE;
use crate::parser::python::scanner::{
    PythonLineState, normalize_python_newlines, strip_python_non_code_line,
};
use crate::parser::python::scope::FunctionScopes;
use crate::parser::{CallSite, LanguageParser};

use super::expression::{
    Syntax, assignment, comma_parts, evaluate, operands, split_once_top_level,
};
use super::{Call, Parameter, Scope, Value, Variables, identifier, line_location, return_value};

pub(super) fn scopes(file: &SourceFile) -> Vec<Scope> {
    let Ok(parsed) = PythonParser.parse_file(&file.path, &file.content) else {
        return Vec::new();
    };
    let normalized = normalize_python_newlines(&file.content);
    let content = normalized.as_ref();
    let raw_lines: Vec<_> = content.lines().collect();
    let mut line_state = PythonLineState::default();
    let cleansed: Vec<_> = raw_lines
        .iter()
        .map(|line| strip_python_non_code_line(line, &mut line_state))
        .collect();
    let lines: Vec<_> = cleansed.iter().map(String::as_str).collect();
    let masked = mask_strings_and_comments(content);
    let mask: Vec<_> = masked.lines().collect();
    let tool_lines: HashSet<_> = decorated_entry_points(&masked)
        .into_iter()
        .map(|(line, _)| line)
        .collect();
    let mut calls: HashMap<usize, Vec<CallSite>> = HashMap::new();
    for call in parsed.call_sites {
        calls.entry(call.location.line).or_default().push(call);
    }

    let location = line_location(file, 1, 0);
    let mut scopes = vec![Scope::new(None, location, Vec::new(), false)];
    let mut bindings = vec![PythonBindings::default()];
    let mut scope_tracker = FunctionScopes::default();
    let mut scope_indices = HashMap::from([(String::new(), 0)]);
    let mut line_index = 0;
    while line_index < lines.len() {
        let start = line_index;
        let end = statement_end(&mask, start);
        line_index = end + 1;
        if mask[start].trim().is_empty() {
            continue;
        }
        let statement = if start == end {
            Cow::Borrowed(lines[start])
        } else {
            Cow::Owned(lines[start..=end].join("\n"))
        };
        let trimmed = statement.trim();
        let indent = lines[start].len() - lines[start].trim_start().len();
        // Use masked text for scope detection so quoted code cannot open a scope.
        let masked = if start == end {
            Cow::Borrowed(mask[start])
        } else {
            Cow::Owned(mask[start..=end].join(" "))
        };
        scope_tracker.advance(&masked, start);
        let scope_key = scope_tracker.path();

        if let Some(definition) = FUNC_DEF_RE.captures(&statement) {
            let name = &definition[1];
            let directly_callable = indent == 0;
            let mut scope = Scope::new(
                Some(name.to_owned()),
                line_location(file, start + 1, indent),
                parameters(&definition[2]),
                directly_callable,
            );
            if tool_lines.contains(&start) {
                scope.tool_inputs(false);
                if !directly_callable {
                    scope.tool_inputs.remove("self");
                    scope.tool_inputs.remove("cls");
                }
            }
            if let Some((outer, _)) = scope_key.rsplit_once('/') {
                let state = &mut bindings[scope_indices[outer]];
                state.enter(indent);
                state.assign(name, Value::default());
            }
            scope_indices.insert(scope_key, scopes.len());
            bindings.push(PythonBindings::new(scope.variables()));
            scopes.push(scope);
            continue;
        }

        let Some(&scope_index) = scope_indices.get(&scope_key) else {
            continue;
        };
        let scope = &mut scopes[scope_index];
        let state = &mut bindings[scope_index];
        state.enter(indent);
        let variables = &state.variables;

        for current in start..=end {
            for call in calls.remove(&(current + 1)).into_iter().flatten() {
                if let Some(call) = bind_call(call, current, &lines, &mask, variables) {
                    scope.record_call(call);
                }
            }
        }

        if let Some(expr) = return_value(trimmed) {
            let location = line_location(file, start + 1, indent);
            let value = evaluate(expr, variables, Syntax::Python, start + 1, indent);
            scope.record_return(location, value);
        }

        if let Some((target, expression)) = assignment(trimmed) {
            let target = target.split(':').next().unwrap_or(target).trim();
            if identifier(target) {
                let value = evaluate(expression, variables, Syntax::Python, start + 1, indent);
                scope.observe(&value, &line_location(file, start + 1, indent));
                state.assign(target, value);
            } else if let Some(base) = target
                .split(['.', '['])
                .next()
                .filter(|base| identifier(base.trim()))
            {
                // The analyzer does not model writes to individual object properties.
                state.assign(base.trim(), Value::default());
            }
        }
    }
    scopes
}

fn bind_call(
    site: CallSite,
    index: usize,
    lines: &[&str],
    mask: &[&str],
    variables: &Variables,
) -> Option<Call> {
    let column = site.location.column;
    let (byte, _) = lines[index].char_indices().nth(column)?;
    let (masked_byte, _) = mask[index].char_indices().nth(column)?;
    let source_after_name = lines[index].get(byte..)?.strip_prefix(&site.callee)?;
    mask[index].get(masked_byte..)?.strip_prefix(&site.callee)?;
    let suffix = source_after_name.trim_start();
    if !suffix.starts_with('(') {
        return None;
    }
    let open = lines[index].len() - suffix.len();
    let (arguments, _) = join_call_arguments(lines, index, open);
    let (operands, has_spread) = operands(
        &arguments,
        variables,
        Syntax::Python,
        index + 1,
        site.location.column,
    );
    Some(Call {
        local_name_shadowed: variables.contains_key(&site.callee),
        name: site.callee,
        location: site.location,
        operands,
        has_spread,
    })
}

fn statement_end(lines: &[&str], start: usize) -> usize {
    // The Python call parser uses the same bound for joined arguments.
    let mut nesting = 0usize;
    for (index, line) in lines.iter().enumerate().skip(start).take(60) {
        for b in line.bytes() {
            match b {
                b'(' | b'[' | b'{' => nesting += 1,
                b')' | b']' | b'}' => nesting = nesting.saturating_sub(1),
                _ => {}
            }
        }
        if nesting == 0 {
            return index;
        }
    }
    start
}

fn parameters(text: &str) -> Vec<Parameter> {
    let mut positional = true;
    let mut parameters: Vec<Parameter> = Vec::new();
    for item in comma_parts(text) {
        if item == "/" {
            for parameter in &mut parameters {
                parameter.keyword = false;
            }
            continue;
        }
        if item.starts_with('*') {
            positional = false;
            continue;
        }
        let name = split_once_top_level(item, b':')
            .or_else(|| assignment(item))
            .map_or(item, |(name, _)| name)
            .trim();
        if identifier(name) {
            parameters.push(Parameter {
                names: vec![name.to_owned()],
                positional,
                keyword: true,
            });
        }
    }
    parameters
}

#[derive(Default)]
struct PythonBindings {
    variables: Variables,
    blocks: Vec<(usize, HashSet<String>)>,
}

impl PythonBindings {
    fn new(variables: Variables) -> Self {
        Self {
            variables,
            ..Self::default()
        }
    }

    fn enter(&mut self, indent: usize) {
        while self.blocks.last().is_some_and(|(level, _)| *level > indent) {
            let (_, assigned) = self.blocks.pop().expect("nonempty binding blocks");
            for name in assigned {
                // A conditional reassignment makes the binding uncertain outside its block.
                self.variables.insert(name, Value::default());
            }
        }
        if self.blocks.last().is_none_or(|(level, _)| *level < indent) {
            self.blocks.push((indent, HashSet::new()));
        }
    }

    fn assign(&mut self, name: &str, value: Value) {
        if let Some((_, assigned)) = self.blocks.last_mut() {
            assigned.insert(name.to_owned());
        }
        self.variables.insert(name.to_owned(), value);
    }
}
