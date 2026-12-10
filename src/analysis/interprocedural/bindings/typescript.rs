use std::collections::{HashMap, HashSet};

use tree_sitter::{Node, Parser};

use crate::analysis::composite_flow::ast::{
    binding_names, call_arguments, call_name, function_body, function_is_top_level, function_name,
    is_function, location, named_children, text,
};
use crate::ir::SourceFile;

use super::expression::{Syntax, evaluate};
use super::{Call, Operand, Parameter, Scope, Value, Variables};

const MAX_SYNTAX_DEPTH: usize = 128;

pub(super) fn scopes(file: &SourceFile) -> Vec<Scope> {
    let mut parser = Parser::new();
    let jsx = file
        .path
        .extension()
        .is_some_and(|ext| ext == "tsx" || ext == "jsx");
    let language = if jsx {
        tree_sitter_typescript::LANGUAGE_TSX
    } else {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT
    };
    if parser.set_language(&language.into()).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(&file.content, None) else {
        return Vec::new();
    };
    let root = tree.root_node();
    let mut functions = Vec::new();
    let mut inline_handlers = HashSet::new();
    let mut named_handlers = HashSet::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if is_function(node) {
            functions.push(node);
        }
        if let Some(handler) = registered_handler(node, &file.content) {
            if is_function(handler) {
                inline_handlers.insert(handler.id());
            } else if handler.kind() == "identifier" {
                named_handlers.insert(text(handler, &file.content));
            }
        }
        pending.extend(named_children(node).into_iter().rev());
    }
    let mut names = HashMap::new();
    for name in functions
        .iter()
        .filter_map(|node| function_name(*node, &file.content))
    {
        *names.entry(name).or_insert(0usize) += 1;
    }

    let mut scopes = Vec::with_capacity(functions.len() + 1);
    let mut module = Scope::new(None, location(&file.path, root), Vec::new(), false);
    analyze_body(root, file, &mut module);
    scopes.push(module);

    for function in functions {
        if function.has_error() {
            continue;
        }
        let Some(body) = function_body(function) else {
            continue;
        };
        let name = function_name(function, &file.content);
        let directly_callable = matches!(
            function.kind(),
            "function_declaration" | "arrow_function" | "function_expression"
        ) && function_is_top_level(function)
            && node_is_top_level_definition(function);

        let mut scope = Scope::new(
            name,
            location(&file.path, function),
            parameters(function, &file.content),
            directly_callable,
        );
        if inline_handlers.contains(&function.id())
            || (directly_callable
                && scope.name.as_deref().is_some_and(|name| {
                    named_handlers.contains(name) && names.get(name) == Some(&1)
                }))
        {
            scope.tool_inputs(true);
        }
        analyze_body(body, file, &mut scope);
        if body.kind() != "statement_block" {
            let value = evaluate_node(body, file, &scope.variables());
            scope.record_return(location(&file.path, body), value);
        }
        scopes.push(scope);
    }
    scopes
}

fn registered_handler<'a>(node: Node<'a>, source: &str) -> Option<Node<'a>> {
    let name = call_name(node, source)?;
    let args = call_arguments(node);
    let registration = name == "addTool"
        || name
            .rsplit_once('.')
            .is_some_and(|(_, method)| matches!(method, "tool" | "registerTool" | "addTool"));
    if registration
        && args
            .first()
            .is_some_and(|argument| argument.kind() == "string")
    {
        return args.last().copied();
    }
    if name == "tool" {
        let options = *args.first()?;
        if options.kind() == "object" {
            return named_children(options).into_iter().find_map(|pair| {
                let key = pair.child_by_field_name("key")?;
                (text(key, source).trim_matches(['\'', '"']) == "execute")
                    .then(|| pair.child_by_field_name("value"))
                    .flatten()
            });
        }
    }
    None
}

fn node_is_top_level_definition(function: Node<'_>) -> bool {
    let mut parent = function.parent();
    if parent.is_some_and(|node| node.kind() == "variable_declarator") {
        parent = parent
            .and_then(|node| node.parent())
            .and_then(|node| node.parent());
    }
    if parent.is_some_and(|node| node.kind() == "export_statement") {
        parent = parent.and_then(|node| node.parent());
    }
    parent.is_some_and(|node| node.kind() == "program")
}

fn parameters(function: Node<'_>, source: &str) -> Vec<Parameter> {
    if let Some(parameter) = function.child_by_field_name("parameter") {
        return vec![Parameter::positional(binding_names(parameter, source))];
    }
    function
        .child_by_field_name("parameters")
        .map(named_children)
        .unwrap_or_default()
        .into_iter()
        .map(|parameter| Parameter::positional(binding_names(parameter, source)))
        .collect()
}

fn analyze_body(body: Node<'_>, file: &SourceFile, scope: &mut Scope) {
    let mut variables = scope.variables();
    let mut assigned = HashSet::new();
    if matches!(body.kind(), "statement_block" | "program") {
        for statement in named_children(body) {
            visit(statement, file, scope, &mut variables, &mut assigned, 0);
            if matches!(statement.kind(), "return_statement" | "throw_statement") {
                break;
            }
        }
    } else {
        visit(body, file, scope, &mut variables, &mut assigned, 0);
    }
}

fn visit(
    node: Node<'_>,
    file: &SourceFile,
    scope: &mut Scope,
    variables: &mut Variables,
    assigned: &mut HashSet<String>,
    depth: usize,
) {
    if depth >= MAX_SYNTAX_DEPTH || node.is_error() || primitive_literal(node) {
        return;
    }
    if is_function(node) {
        if let Some(name) = node.child_by_field_name("name") {
            if scope.name.is_some() {
                bind(
                    text(name, &file.content),
                    Value::default(),
                    variables,
                    assigned,
                );
            }
        }
        return;
    }
    if node.kind() == "if_statement" {
        if let Some(condition) = node.child_by_field_name("condition") {
            visit(condition, file, scope, variables, assigned, depth + 1);
        }
        let mut changed = HashSet::new();
        for branch in ["consequence", "alternative"] {
            if let Some(branch) = node.child_by_field_name(branch) {
                visit(
                    branch,
                    file,
                    scope,
                    &mut variables.clone(),
                    &mut changed,
                    depth + 1,
                );
            }
        }
        for name in changed {
            bind(&name, Value::default(), variables, assigned);
        }
        return;
    }
    if matches!(node.kind(), "statement_block" | "switch_body") {
        let children = named_children(node);
        // Case clauses share the switch body's lexical scope.
        let case_statements = (node.kind() == "switch_body").then(|| {
            children
                .iter()
                .filter(|child| matches!(child.kind(), "switch_case" | "switch_default"))
                .flat_map(|clause| named_children(*clause))
                .collect::<Vec<_>>()
        });
        let lexical_names: HashSet<_> = case_statements
            .as_ref()
            .unwrap_or(&children)
            .iter()
            .filter(|child| child.kind() == "lexical_declaration")
            .flat_map(|declaration| named_children(*declaration))
            .filter_map(|declarator| declarator.child_by_field_name("name"))
            .flat_map(|name| binding_names(name, &file.content))
            .collect();
        let mut nested = variables.clone();
        for name in &lexical_names {
            nested.insert(name.clone(), Value::default());
        }
        let mut changed = HashSet::new();
        for child in children {
            visit(child, file, scope, &mut nested, &mut changed, depth + 1);
            if matches!(child.kind(), "return_statement" | "throw_statement") {
                return;
            }
        }
        // On a normal exit, lexical declarations leave scope. Writes to
        // outer bindings and function-scoped var declarations survive.
        for name in changed.difference(&lexical_names) {
            if let Some(value) = nested.remove(name) {
                bind(name, value, variables, assigned);
            }
        }
        return;
    }
    if matches!(
        node.kind(),
        "switch_statement"
            | "while_statement"
            | "for_statement"
            | "for_in_statement"
            | "try_statement"
    ) {
        let mut nested = variables.clone();
        let mut changed = HashSet::new();
        for child in named_children(node) {
            visit(child, file, scope, &mut nested, &mut changed, depth + 1);
            if matches!(child.kind(), "return_statement" | "throw_statement") {
                break;
            }
        }
        for name in changed {
            bind(&name, Value::default(), variables, assigned);
        }
        return;
    }

    match node.kind() {
        "call_expression" => {
            if let Some(name) = call_name(node, &file.content) {
                let arguments = call_arguments(node);
                let has_spread = arguments
                    .iter()
                    .any(|argument| argument.kind() == "spread_element");
                scope.record_call(Call {
                    local_name_shadowed: variables.contains_key(&name),
                    name,
                    location: location(&file.path, node),
                    operands: arguments
                        .into_iter()
                        .map(|argument| Operand {
                            keyword: None,
                            value: evaluate_node(argument, file, variables),
                        })
                        .collect(),
                    has_spread,
                });
            }
        }
        "return_statement" => {
            if let Some(expression) = named_children(node)
                .into_iter()
                .find(|child| !child.is_extra())
            {
                let value = evaluate_node(expression, file, variables);
                scope.record_return(location(&file.path, node), value);
            }
        }
        _ => {}
    }

    for child in named_children(node) {
        visit(child, file, scope, variables, assigned, depth + 1);
    }

    match node.kind() {
        "variable_declarator" => {
            if let Some(name) = node.child_by_field_name("name") {
                let initializer = node.child_by_field_name("value");
                if initializer.is_none()
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "variable_declaration")
                    && variables.contains_key(text(name, &file.content))
                {
                    // A var redeclaration without an initializer performs no write.
                    return;
                }
                let value = initializer
                    .map(|value| evaluate_node(value, file, variables))
                    .unwrap_or_default();
                scope.observe(&value, &location(&file.path, node));
                assign_pattern(name, value, file, variables, assigned);
            }
        }
        "assignment_expression" | "augmented_assignment_expression" | "update_expression" => {
            if let Some(left) = node
                .child_by_field_name("left")
                .or_else(|| node.child_by_field_name("argument"))
            {
                let value = if node.kind() == "assignment_expression" {
                    node.child_by_field_name("right")
                        .map(|value| evaluate_node(value, file, variables))
                        .unwrap_or_default()
                } else {
                    Value::default()
                };
                scope.observe(&value, &location(&file.path, node));
                assign_pattern(left, value, file, variables, assigned);
            }
        }
        _ => {}
    }
}

fn assign_pattern(
    pattern: Node<'_>,
    value: Value,
    file: &SourceFile,
    variables: &mut Variables,
    assigned: &mut HashSet<String>,
) {
    match pattern.kind() {
        "identifier" => bind(text(pattern, &file.content), value, variables, assigned),
        "object_pattern" => {
            for child in named_children(pattern) {
                if child.kind() == "shorthand_property_identifier_pattern" {
                    let name = text(child, &file.content);
                    bind(name, value.field(name), variables, assigned);
                } else if child.kind() == "pair_pattern" {
                    if let (Some(key), Some(alias)) = (
                        child.child_by_field_name("key"),
                        child.child_by_field_name("value"),
                    ) {
                        if alias.kind() == "identifier" {
                            bind(
                                text(alias, &file.content),
                                value.field(text(key, &file.content)),
                                variables,
                                assigned,
                            );
                        }
                    }
                }
            }
        }
        "member_expression" | "subscript_expression" => {
            if let Some(object) = pattern
                .child_by_field_name("object")
                .filter(|object| object.kind() == "identifier")
            {
                bind(
                    text(object, &file.content),
                    Value::default(),
                    variables,
                    assigned,
                );
            }
        }
        _ => {}
    }
}

fn bind(name: &str, value: Value, variables: &mut Variables, assigned: &mut HashSet<String>) {
    variables.insert(name.to_owned(), value);
    assigned.insert(name.to_owned());
}

fn primitive_literal(node: Node<'_>) -> bool {
    matches!(node.kind(), "string" | "number" | "true" | "false" | "null")
}

fn evaluate_node(node: Node<'_>, file: &SourceFile, variables: &Variables) -> Value {
    if node.has_error()
        || primitive_literal(node)
        || (node.kind() == "array" && node.named_children(&mut node.walk()).all(primitive_literal))
    {
        return Value::default();
    }
    let start = node.start_position();
    evaluate(
        text(node, &file.content),
        variables,
        Syntax::JavaScript,
        start.row + 1,
        start.column,
    )
}
