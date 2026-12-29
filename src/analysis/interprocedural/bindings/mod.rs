//! Scoped value dependencies used by credential flow and tool return analysis.

mod expression;
mod python;
#[cfg(feature = "typescript")]
mod typescript;
#[cfg(not(feature = "typescript"))]
mod typescript_fallback;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;

use crate::adapter::mcp::tools::scan::skip_js_string_or_comment;

use crate::ir::{Language, ScanTarget, SourceFile, SourceLocation};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Origin {
    Parameter {
        name: String,
        fields: Vec<String>,
    },
    Environment {
        name: String,
        line: usize,
        column: usize,
    },
}

impl Origin {
    pub(super) fn parameter(name: &str) -> Self {
        Self::Parameter {
            name: name.to_owned(),
            fields: Vec::new(),
        }
    }

    /// Which portion of the evaluated value still contains an incoming operand.
    fn carried_projection(
        &self,
        incoming: &Self,
        unknown_input_shape: bool,
    ) -> Option<Vec<String>> {
        match (self, incoming) {
            (
                Self::Parameter { name, fields },
                Self::Parameter {
                    name: binding,
                    fields: passed,
                },
            ) if name == binding => {
                if let Some(rest) = passed.strip_prefix(fields.as_slice()) {
                    Some(rest.to_vec())
                } else {
                    (unknown_input_shape && fields.starts_with(passed)).then(Vec::new)
                }
            }
            _ => (self == incoming).then(Vec::new),
        }
    }
}

/// Keep provenance storage linear in the number of bindings in a source file.
const MAX_VALUE_ORIGINS: usize = 64;
const MAX_FIELD_DEPTH: usize = 8;
const MAX_ARGUMENT_PROJECTIONS: usize = 32;

#[derive(Clone, Debug, Default)]
struct Dependencies {
    origins: BTreeSet<Origin>,
    /// Origins already used in unsanitized response formatting.
    reflected: BTreeSet<Origin>,
    /// Origins still available to unescaped formatting in a later expression.
    unescaped: BTreeSet<Origin>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Value {
    /// Immutable snapshots let alias assignments share origins.
    dependencies: Option<Arc<Dependencies>>,
    fields: Option<Arc<BTreeMap<String, Value>>>,
    field_depth: usize,
    pub(super) limited: bool,
}

impl Value {
    fn parameter(name: &str) -> Self {
        Self::from_origin(Origin::parameter(name))
    }

    fn environment(name: &str, line: usize, column: usize) -> Self {
        Self::from_origin(Origin::Environment {
            name: name.to_owned(),
            line,
            column,
        })
    }

    fn from_origin(origin: Origin) -> Self {
        Self::with_dependencies(Dependencies {
            origins: BTreeSet::from([origin.clone()]),
            unescaped: BTreeSet::from([origin]),
            reflected: BTreeSet::new(),
        })
    }

    fn with_dependencies(dependencies: Dependencies) -> Self {
        Self {
            dependencies: (!dependencies.origins.is_empty()).then(|| Arc::new(dependencies)),
            ..Self::default()
        }
    }

    fn limited() -> Self {
        Self {
            limited: true,
            ..Self::default()
        }
    }

    pub(super) fn origins(&self) -> impl Iterator<Item = &Origin> {
        self.dependencies
            .iter()
            .flat_map(|dependencies| &dependencies.origins)
    }

    fn reflected(&self) -> impl Iterator<Item = &Origin> {
        self.dependencies
            .iter()
            .flat_map(|dependencies| &dependencies.reflected)
    }

    pub(super) fn combine(values: impl IntoIterator<Item = Self>) -> Self {
        let mut combined = Dependencies::default();
        for value in values {
            if value.limited {
                return Self::limited();
            }
            let Some(dependencies) = value.dependencies else {
                continue;
            };
            combined
                .origins
                .extend(dependencies.origins.iter().cloned());
            if combined.origins.len() > MAX_VALUE_ORIGINS {
                return Self::limited();
            }
            combined
                .reflected
                .extend(dependencies.reflected.iter().cloned());
            combined
                .unescaped
                .extend(dependencies.unescaped.iter().cloned());
        }
        Self::with_dependencies(combined)
    }

    fn object(fields: BTreeMap<String, Self>) -> Self {
        let field_depth = 1 + fields
            .values()
            .map(|value| value.field_depth)
            .max()
            .unwrap_or(0);
        if field_depth > MAX_FIELD_DEPTH {
            return Self::limited();
        }
        let mut value = Self::combine(fields.values().cloned());
        if !value.limited {
            value.fields = Some(Arc::new(fields));
            value.field_depth = field_depth;
        }
        value
    }

    fn format(mut self) -> Self {
        if let Some(dependencies) = &mut self.dependencies {
            let dependencies = Arc::make_mut(dependencies);
            dependencies
                .reflected
                .extend(dependencies.unescaped.iter().cloned());
        }
        self.fields = None;
        self.field_depth = 0;
        self
    }

    fn serialized(mut self) -> Self {
        if let Some(dependencies) = &mut self.dependencies {
            let dependencies = Arc::make_mut(dependencies);
            dependencies.unescaped.clear();
            dependencies.reflected.clear();
        }
        self.fields = None;
        self.field_depth = 0;
        self
    }

    fn field(&self, name: &str) -> Self {
        if self.limited {
            return Self::limited();
        }
        if let Some(fields) = self.fields.as_ref() {
            return fields.get(name).cloned().unwrap_or_default();
        }
        let Some(dependencies) = self.dependencies.as_ref() else {
            return Self::default();
        };
        if dependencies.origins.iter().any(|origin| {
            matches!(origin, Origin::Parameter { fields, .. } if fields.len() >= MAX_FIELD_DEPTH)
        }) {
            return Self::limited();
        }
        let project = |origin: &Origin| match origin {
            Origin::Parameter {
                name: binding,
                fields,
            } => {
                let mut fields = fields.clone();
                fields.push(name.to_owned());
                Some(Origin::Parameter {
                    name: binding.clone(),
                    fields,
                })
            }
            _ => None,
        };
        Self::with_dependencies(Dependencies {
            origins: dependencies.origins.iter().filter_map(project).collect(),
            reflected: dependencies.reflected.iter().filter_map(project).collect(),
            unescaped: dependencies.unescaped.iter().filter_map(project).collect(),
        })
    }

    pub(super) fn carries(&self, incoming: &Origin, unknown_input_shape: bool) -> bool {
        self.origins().any(|origin| {
            origin
                .carried_projection(incoming, unknown_input_shape)
                .is_some()
        })
    }

    pub(super) fn carries_scalar(&self, incoming: &Origin, unknown_input_shape: bool) -> bool {
        !self.is_object()
            && self.origins().any(|origin| {
                origin
                    .carried_projection(incoming, unknown_input_shape)
                    .is_some_and(|fields| fields.is_empty())
            })
    }

    /// Preserve individual object fields when passing a value to another scope.
    pub(super) fn projections(
        &self,
        incoming: &Origin,
        unknown_input_shape: bool,
    ) -> Option<BTreeSet<Vec<String>>> {
        let mut projected = BTreeSet::new();
        if let Some(fields) = &self.fields {
            for (key, value) in fields.iter() {
                if !value.carries(incoming, unknown_input_shape) {
                    continue;
                }
                for tail in value.projections(incoming, unknown_input_shape)? {
                    if tail.len() == MAX_FIELD_DEPTH {
                        return None;
                    }
                    projected.insert(std::iter::once(key.clone()).chain(tail).collect());
                    if projected.len() > MAX_ARGUMENT_PROJECTIONS {
                        return None;
                    }
                }
            }
        } else {
            projected.extend(
                self.origins()
                    .filter_map(|origin| origin.carried_projection(incoming, unknown_input_shape)),
            );
            if projected.len() > MAX_ARGUMENT_PROJECTIONS {
                return None;
            }
        }
        Some(projected)
    }

    pub(super) fn selected_fields(&self, names: &[&str]) -> Self {
        Self::combine(names.iter().map(|name| self.field(name)))
    }

    pub(super) fn is_object(&self) -> bool {
        self.fields.is_some()
    }
}

type Variables = HashMap<String, Value>;

#[derive(Debug)]
pub(super) struct Parameter {
    pub(super) names: Vec<String>,
    pub(super) positional: bool,
    pub(super) keyword: bool,
}

impl Parameter {
    fn positional(names: Vec<String>) -> Self {
        Self {
            names,
            positional: true,
            keyword: false,
        }
    }
}

#[derive(Debug)]
pub(super) struct Operand {
    pub(super) keyword: Option<String>,
    pub(super) value: Value,
}

#[derive(Debug)]
pub(super) struct Call {
    pub(super) name: String,
    pub(super) location: SourceLocation,
    pub(super) operands: Vec<Operand>,
    /// Spread arguments prevent proving subsequent positional bindings.
    pub(super) has_spread: bool,
    pub(super) local_name_shadowed: bool,
}

#[derive(Debug)]
pub(super) struct Scope {
    pub(super) name: Option<String>,
    pub(super) location: SourceLocation,
    pub(super) parameters: Vec<Parameter>,
    /// Bindings supplied as user/agent arguments, excluding handler context.
    tool_inputs: BTreeSet<String>,
    pub(super) calls: Vec<Call>,
    returns: Vec<(SourceLocation, Value)>,
    /// Top-level named functions can resolve as direct local calls.
    pub(super) directly_callable: bool,
    pub(super) limited_at: Option<SourceLocation>,
}

impl Scope {
    fn new(
        name: Option<String>,
        location: SourceLocation,
        parameters: Vec<Parameter>,
        directly_callable: bool,
    ) -> Self {
        Self {
            name,
            location,
            parameters,
            tool_inputs: BTreeSet::new(),
            calls: Vec::new(),
            returns: Vec::new(),
            directly_callable,
            limited_at: None,
        }
    }

    fn tool_inputs(&mut self, first_only: bool) {
        self.tool_inputs.extend(
            self.parameters
                .iter()
                .take(if first_only { 1 } else { self.parameters.len() })
                .flat_map(|parameter| parameter.names.iter().cloned()),
        );
    }

    fn observe(&mut self, value: &Value, location: &SourceLocation) {
        if value.limited && self.limited_at.is_none() {
            self.limited_at = Some(location.clone());
        }
    }

    fn record_call(&mut self, call: Call) {
        if call.operands.iter().any(|operand| operand.value.limited) && self.limited_at.is_none() {
            self.limited_at = Some(call.location.clone());
        }
        self.calls.push(call);
    }

    fn record_return(&mut self, location: SourceLocation, value: Value) {
        self.observe(&value, &location);
        self.returns.push((location, value));
    }

    fn variables(&self) -> Variables {
        self.parameters
            .iter()
            .flat_map(|param| &param.names)
            .map(|name| (name.clone(), Value::parameter(name)))
            .collect()
    }
}

pub(super) fn scopes_for_file(
    file: &SourceFile,
    syntax_cache: Option<&mut crate::parser::syntax_cache::SyntaxTreeCache>,
) -> Vec<Scope> {
    match file.language {
        Language::Python => python::scopes(file),
        Language::TypeScript | Language::JavaScript => {
            #[cfg(feature = "typescript")]
            {
                typescript::scopes(file, syntax_cache)
            }
            #[cfg(not(feature = "typescript"))]
            {
                let _ = syntax_cache;
                typescript_fallback::scopes(file)
            }
        }
        _ => Vec::new(),
    }
}

pub(super) fn may_declare_tool(file: &SourceFile) -> bool {
    match file.language {
        Language::Python => file.content.contains('@'),
        Language::TypeScript | Language::JavaScript => {
            file.content.contains("tool") || file.content.contains("Tool")
        }
        _ => false,
    }
}

/// Locations where a registered tool renders one of its untrusted input bindings.
pub(crate) fn reflected_tool_returns(target: &ScanTarget) -> Vec<SourceLocation> {
    let mut cache = crate::parser::syntax_cache::SyntaxTreeCache::new();
    target
        .source_files
        .iter()
        .filter(|file| may_declare_tool(file))
        .flat_map(|file| scopes_for_file(file, Some(&mut cache)))
        .flat_map(|scope| {
            scope.returns.into_iter().filter_map(move |(location, value)| {
                value
                    .reflected()
                    .any(|origin| {
                        matches!(origin, Origin::Parameter { name, .. } if scope.tool_inputs.contains(name))
                    })
                    .then_some(location)
            })
        })
        .collect()
}

pub(super) fn identifier(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
}

fn return_value(statement: &str) -> Option<&str> {
    statement
        .strip_prefix("return")
        .filter(|after| after.starts_with(char::is_whitespace) || after.starts_with('('))
        .map(str::trim)
}

fn line_location(file: &SourceFile, line: usize, column: usize) -> SourceLocation {
    SourceLocation {
        file: file.path.clone(),
        line,
        column,
        end_line: None,
        end_column: None,
    }
}

pub(super) fn mask_js_non_code(source: &str, include_strings: bool) -> String {
    let mut ranges = Vec::new();
    let mut cursor = 0;
    while cursor < source.len() {
        if let Some(end) = skip_js_string_or_comment(source, cursor, source.len()) {
            if include_strings || source.as_bytes()[cursor] == b'/' {
                ranges.push(cursor..end);
            }
            cursor = end;
        } else {
            cursor += source[cursor..]
                .chars()
                .next()
                .expect("source boundary")
                .len_utf8();
        }
    }
    blank_ranges(source, ranges)
}

fn blank_ranges(source: &str, ranges: Vec<Range<usize>>) -> String {
    let mut bytes = source.as_bytes().to_vec();
    for range in ranges {
        for byte in &mut bytes[range] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    String::from_utf8(bytes).expect("mask preserves UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_fields_keep_only_the_matching_symbolic_projection() {
        let options = Value::parameter("options");
        let transmitted = options.selected_fields(&["body", "headers"]);
        let projection = |name: &str| Origin::Parameter {
            name: "options".into(),
            fields: vec![name.into()],
        };
        assert!(transmitted.carries(&projection("body"), false));
        assert!(!transmitted.carries(&projection("timeout"), false));
        assert!(options.carries_scalar(&Origin::parameter("options"), false));
        assert!(!options.carries_scalar(&projection("timeout"), false));
    }

    #[test]
    fn cumulative_values_are_uncertain_when_the_origin_budget_is_exhausted() {
        let mut aggregate = Value::default();
        for line in 1..=MAX_VALUE_ORIGINS {
            aggregate = Value::combine([aggregate, Value::environment("CONFIG", line, 0)]);
        }
        assert_eq!(aggregate.origins().count(), MAX_VALUE_ORIGINS);
        let overflow = Value::combine([
            aggregate,
            Value::environment("CONFIG", MAX_VALUE_ORIGINS + 1, 0),
        ]);
        assert!(overflow.limited);
        assert_eq!(overflow.origins().count(), 0);
        let formatted = overflow.format();
        assert!(formatted.limited);
        assert_eq!(formatted.reflected().count(), 0);
    }

    #[test]
    fn nested_object_storage_stops_at_the_supported_field_depth() {
        let mut object = Value::parameter("value");
        for _ in 0..MAX_FIELD_DEPTH {
            object = Value::object(BTreeMap::from([("payload".to_owned(), object)]));
            assert!(!object.limited);
        }
        let overflow = Value::object(BTreeMap::from([("payload".to_owned(), object)]));
        assert!(overflow.limited);
        assert!(overflow.fields.is_none());
    }
}
