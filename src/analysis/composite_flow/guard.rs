use std::collections::BTreeSet;

use tree_sitter::Node;
#[cfg(all(test, feature = "typescript"))]
use tree_sitter::Parser;

use super::ast::{
    binding_names, call_arguments, collect_bindings, function_body, function_name, is_function,
    named_children, text, unwrap_expression, walk,
};
use super::builder::ParsedUnit;

/// Inspect Tree-sitter AST statements within `scope_node` (skipping nested
/// function/arrow definitions) for a terminating containment guard of the form
/// `if (!<path>.startsWith("<literal>")) { throw ... | return ... }` occurring
/// before `before_byte`.
///
/// Using the parsed AST immune to comments, string literals, regex literals
/// (`/["']/`), and uncalled nested closures prevents textual spoofing of
/// `SHIELD-020`.
pub(crate) fn has_ast_containment_guard(
    scope_node: Node<'_>,
    before_byte: usize,
    source: &str,
    path_expression: &str,
) -> bool {
    let target = path_expression.trim();
    if target.is_empty() {
        return false;
    }
    search_guard_in_scope(scope_node, scope_node, before_byte, source, target)
}

fn search_guard_in_scope(
    root: Node<'_>,
    node: Node<'_>,
    before_byte: usize,
    source: &str,
    target: &str,
) -> bool {
    if node.start_byte() >= before_byte {
        return false;
    }
    if node.id() != root.id() && is_function(node) {
        return false;
    }
    if node.kind() == "if_statement" && node.end_byte() <= before_byte {
        if is_terminating_startswith_guard(node, source, target) {
            return true;
        }
    }
    for child in named_children(node) {
        if search_guard_in_scope(root, child, before_byte, source, target) {
            return true;
        }
    }
    false
}

fn is_terminating_startswith_guard(if_node: Node<'_>, source: &str, target: &str) -> bool {
    let Some(condition) = if_node.child_by_field_name("condition") else {
        return false;
    };
    let Some(consequence) = if_node.child_by_field_name("consequence") else {
        return false;
    };
    condition_is_negated_startswith(condition, source, target)
        && branch_terminates_without_nested_fn(consequence)
}

fn condition_is_negated_startswith(node: Node<'_>, source: &str, target: &str) -> bool {
    let node = unwrap_expression(node);
    if node.kind() == "unary_expression" {
        let is_not = node
            .child(0)
            .is_some_and(|op| text(op, source).trim() == "!");
        let Some(arg) = node.child_by_field_name("argument") else {
            return false;
        };
        if is_not && call_is_literal_startswith(arg, source, target) {
            return true;
        }
    }
    false
}

fn call_is_literal_startswith(node: Node<'_>, source: &str, target: &str) -> bool {
    let call = unwrap_expression(node);
    if call.kind() != "call_expression" {
        return false;
    }
    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    if func.kind() != "member_expression" {
        return false;
    }
    let Some(object) = func.child_by_field_name("object") else {
        return false;
    };
    let Some(property) = func.child_by_field_name("property") else {
        return false;
    };
    if text(object, source).trim() != target || text(property, source).trim() != "startsWith" {
        return false;
    }
    let Some(first_arg) = call_arguments(call).into_iter().next() else {
        return false;
    };
    matches!(unwrap_expression(first_arg).kind(), "string")
}

fn branch_terminates_without_nested_fn(node: Node<'_>) -> bool {
    if is_function(node) {
        return false;
    }
    if matches!(node.kind(), "throw_statement" | "return_statement") {
        return true;
    }
    named_children(node)
        .into_iter()
        .any(branch_terminates_without_nested_fn)
}

#[cfg(all(test, feature = "typescript"))]
pub(crate) fn has_containment_guard(source: &str, before: usize, path_expression: &str) -> bool {
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
        .is_err()
    {
        return false;
    }
    let Some(tree) = parser.parse(source, None) else {
        return false;
    };
    let before = before.min(source.len());
    let root = tree.root_node();
    // Scope to the innermost enclosing function body containing `before` when present.
    let scope = root
        .descendant_for_byte_range(before, before)
        .and_then(|mut cur| {
            loop {
                if is_function(cur) {
                    return function_body(cur).or(Some(cur));
                }
                cur = cur.parent()?;
            }
        })
        .unwrap_or(root);
    has_ast_containment_guard(scope, before, source, path_expression)
}

pub(crate) fn contains_opaque_control_flow(node: Node<'_>, reject_return: bool) -> bool {
    if matches!(
        node.kind(),
        "if_statement"
            | "switch_statement"
            | "for_statement"
            | "for_in_statement"
            | "for_of_statement"
            | "while_statement"
            | "do_statement"
            | "try_statement"
            | "with_statement"
            | "labeled_statement"
            | "ternary_expression"
            | "binary_expression"
    ) || (reject_return && node.kind() == "return_statement")
    {
        return true;
    }
    named_children(node)
        .into_iter()
        .filter(|child| !is_function(*child))
        .any(|child| contains_opaque_control_flow(child, reject_return))
}

pub(crate) fn top_level_return_count(body: Node<'_>) -> usize {
    named_children(body)
        .into_iter()
        .filter(|child| child.kind() == "return_statement")
        .count()
}

pub(crate) fn has_ambiguous_shadowing(function: Node<'_>, source: &str) -> bool {
    let mut names = BTreeSet::new();
    if let Some(parameters) = function.child_by_field_name("parameters") {
        for name in binding_names(parameters, source) {
            if !names.insert(name) {
                return true;
            }
        }
    }
    let Some(body) = function_body(function) else {
        return false;
    };
    let mut declarations = Vec::new();
    collect_bindings(body, body, source, &mut declarations);
    declarations.into_iter().any(|name| !names.insert(name))
}

pub(crate) fn global_name_shadowed(unit: &ParsedUnit<'_>, name: &str) -> bool {
    let mut shadowed = false;
    walk(unit.tree.root_node(), &mut |node| {
        if shadowed {
            return;
        }
        if node.kind() == "variable_declarator"
            && node.child_by_field_name("name").is_some_and(|candidate| {
                binding_names(candidate, unit.content)
                    .iter()
                    .any(|b| b == name)
            })
        {
            shadowed = true;
        }
        if is_function(node) && function_name(node, unit.content).as_deref() == Some(name) {
            shadowed = true;
        }
        if node.kind() == "formal_parameters"
            && binding_names(node, unit.content)
                .iter()
                .any(|parameter| parameter == name)
        {
            shadowed = true;
        }
    });
    shadowed
}
