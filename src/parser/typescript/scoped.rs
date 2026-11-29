//! Function-scoped sanitizer, assertion guard, and parameter-type tracking
//! for the tree-sitter TypeScript parser.

use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::analysis::cross_file::{assignment_sanitizer_label, guard_sanitizer_label};
use crate::parser::common::{ScopedSanitizers, scope_matches};

use super::ast::node_text;

const FUNCTION_KINDS: &[&str] = &[
    "function_declaration",
    "function",
    "arrow_function",
    "method_definition",
    "function_expression",
    "generator_function_declaration",
    "generator_function",
];

/// Parameters annotated with `: number`, keyed by function body scope path.
#[derive(Debug, Default, Clone)]
pub(super) struct ScopedNumericParams {
    by_scope: HashMap<String, HashSet<String>>,
}

impl ScopedNumericParams {
    pub(super) fn is_numeric_param(&self, scope: &str, ident: &str) -> bool {
        self.by_scope
            .iter()
            .any(|(key, names)| scope_matches(key.as_str(), scope) && names.contains(ident))
    }
}

/// `/`-joined start offsets of the functions enclosing `node`, outermost
/// first; empty at module level.
pub(super) fn scope_path(node: Node) -> String {
    let mut starts = Vec::new();
    let mut current = node;
    while let Some(parent) = current.parent() {
        if FUNCTION_KINDS.contains(&parent.kind()) {
            starts.push(parent.start_byte().to_string());
        }
        current = parent;
    }
    starts.reverse();
    starts.join("/")
}

fn body_scope(func_node: Node) -> String {
    let outer = scope_path(func_node);
    let own = func_node.start_byte().to_string();
    if outer.is_empty() {
        own
    } else {
        format!("{outer}/{own}")
    }
}

/// Collect `: number`-annotated parameters per enclosing function scope.
pub(super) fn collect_numeric_params(root: Node, source: &[u8]) -> ScopedNumericParams {
    let mut scoped = ScopedNumericParams::default();
    collect_numeric_rec(root, source, &mut scoped);
    scoped
}

fn collect_numeric_rec(node: Node, source: &[u8], scoped: &mut ScopedNumericParams) {
    if FUNCTION_KINDS.contains(&node.kind()) {
        if let Some(params_node) = node.child_by_field_name("parameters") {
            let scope = body_scope(node);
            let mut cursor = params_node.walk();
            for param in params_node.named_children(&mut cursor) {
                if !matches!(param.kind(), "required_parameter" | "optional_parameter") {
                    continue;
                }
                let Some(pattern) = param.child_by_field_name("pattern") else {
                    continue;
                };
                if pattern.kind() != "identifier" {
                    continue;
                }
                let Some(type_node) = param.child_by_field_name("type") else {
                    continue;
                };
                let type_text = node_text(type_node, source)
                    .trim()
                    .trim_start_matches(':')
                    .trim();
                if type_text == "number" {
                    scoped
                        .by_scope
                        .entry(scope.clone())
                        .or_default()
                        .insert(node_text(pattern, source).to_string());
                }
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_numeric_rec(child, source, scoped);
    }
}

/// Record every `const x = sanitizer(...)` and statement-level assertion guard
/// under the function that contains it.
pub(super) fn collect_scoped_sanitizers(root: Node, source: &[u8]) -> ScopedSanitizers {
    let mut scoped = ScopedSanitizers::default();
    collect(root, source, root, &mut scoped);
    scoped
}

fn collect(node: Node, source: &[u8], enclosing: Node, scoped: &mut ScopedSanitizers) {
    if node.kind() == "variable_declarator" {
        record_declarator(node, source, enclosing, scoped);
    } else if node.kind() == "expression_statement" {
        record_guard_statement(node, source, scoped);
    }
    let enclosing = if FUNCTION_KINDS.contains(&node.kind()) {
        node
    } else {
        enclosing
    };
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect(child, source, enclosing, scoped);
    }
}

fn record_declarator(node: Node, source: &[u8], enclosing: Node, scoped: &mut ScopedSanitizers) {
    let (Some(name), Some(value)) = (
        node.child_by_field_name("name"),
        node.child_by_field_name("value"),
    ) else {
        return;
    };
    if name.kind() != "identifier" {
        return;
    }
    let Some(call) = called_expression(value) else {
        return;
    };
    let Some(callee) = call.child_by_field_name("function") else {
        return;
    };
    let callee: String = node_text(callee, source)
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    let var = node_text(name, source);
    let scope_text = node_text(enclosing, source);
    if let Some(label) = assignment_sanitizer_label(&callee, var, scope_text) {
        scoped.insert(&scope_path(node), var, &label);
    }
}

fn record_guard_statement(node: Node, source: &[u8], scoped: &mut ScopedSanitizers) {
    let Some(parent) = node.parent() else {
        return;
    };
    if !matches!(parent.kind(), "statement_block" | "program") {
        return;
    }
    let Some(expr) = node.named_child(0) else {
        return;
    };
    let Some(call) = called_expression(expr) else {
        return;
    };
    let Some(callee_node) = call.child_by_field_name("function") else {
        return;
    };
    let callee: String = node_text(callee_node, source)
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    let Some(label) = guard_sanitizer_label(&callee) else {
        return;
    };
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };
    let Some(arg0) = args.named_child(0) else {
        return;
    };
    if arg0.kind() != "identifier" {
        return;
    }
    let var = node_text(arg0, source);
    let min_byte = node.end_byte();
    let max_byte = find_reassignment_bound(parent, min_byte, var, source);
    scoped.insert_guarded(&scope_path(node), var, &label, min_byte, max_byte);
}

fn find_reassignment_bound(block: Node, after_byte: usize, var: &str, source: &[u8]) -> usize {
    let mut max_byte = block.end_byte();
    let mut cursor = block.walk();
    for sibling in block.named_children(&mut cursor) {
        if sibling.end_byte() <= after_byte {
            continue;
        }
        if let Some(pos) = earliest_var_reassignment(sibling, after_byte, var, source) {
            max_byte = max_byte.min(pos);
        }
    }
    max_byte
}

fn earliest_var_reassignment(
    node: Node,
    after_byte: usize,
    var: &str,
    source: &[u8],
) -> Option<usize> {
    if node.start_byte() >= after_byte
        && matches!(
            node.kind(),
            "assignment_expression" | "augmented_assignment_expression"
        )
    {
        if let Some(left) = node.child_by_field_name("left") {
            if left.kind() == "identifier" && node_text(left, source) == var {
                return Some(node.start_byte());
            }
        }
    }
    let mut earliest: Option<usize> = None;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(pos) = earliest_var_reassignment(child, after_byte, var, source) {
            earliest = Some(earliest.map_or(pos, |cur| cur.min(pos)));
        }
    }
    earliest
}

/// The call expression a declarator or expression statement runs, looking through
/// `await`.
fn called_expression(value: Node) -> Option<Node> {
    match value.kind() {
        "call_expression" => Some(value),
        "await_expression" => {
            let mut cursor = value.walk();
            value
                .named_children(&mut cursor)
                .find(|child| child.kind() == "call_expression")
        }
        _ => None,
    }
}
