use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::analysis::AnalysisBundle;
use crate::analysis::composite_flow::ast::relative_import_targets;
use crate::analysis::index::SymbolResolution;
use crate::analysis::sensitivity::looks_sensitive_name;
use crate::coverage::{CoverageRecorder, DetailedCoverageReason};
use crate::ir::data_surface::{TaintPath, TaintSink, TaintSinkType, TaintSource, TaintSourceType};
use crate::ir::{Language, ScanTarget, SourceFile, SourceLocation};

mod imports;
use imports::{imports_from_source, python_import_targets};

use super::bindings::{Call, Origin, Parameter, Scope, Value, may_declare_tool, scopes_for_file};
use super::types::CallGraph;

pub const MAX_PROPAGATION_DEPTH: usize = 16;
const MAX_VISITED_BINDINGS: usize = 4096;

type PathKey = (
    TaintSourceType,
    PathBuf,
    usize,
    usize,
    String,
    PathBuf,
    usize,
    usize,
    TaintSinkType,
);

struct Import {
    local: String,
    exported: String,
    module: String,
}

#[derive(Default)]
struct SinkValues {
    transmitted: Value,
    scalar_url: Value,
}

impl SinkValues {
    fn content(value: Value) -> Self {
        Self {
            transmitted: value,
            ..Self::default()
        }
    }

    fn limited(&self) -> bool {
        self.transmitted.limited || self.scalar_url.limited
    }

    fn has_origins(&self) -> bool {
        self.transmitted.origins().next().is_some() || self.scalar_url.origins().next().is_some()
    }

    fn carries(&self, origin: &Origin, unknown_input_shape: bool) -> bool {
        self.transmitted.carries(origin, unknown_input_shape)
            || self.scalar_url.carries_scalar(origin, unknown_input_shape)
    }
}

type ScopeKey<'a> = (&'a Path, Language, &'a str);

#[derive(Default)]
struct RepeatedScopes {
    uses_left: usize,
    scopes: Option<Vec<Arc<Scope>>>,
}

/// Reuse file-local bindings between targets that retained the same source.
/// Both the path and bytes must match. Each target still resolves calls and
/// sinks against its own facts.
struct ScopeCache<'a> {
    repeated: HashMap<ScopeKey<'a>, RepeatedScopes>,
}

impl<'a> ScopeCache<'a> {
    fn new(files: impl IntoIterator<Item = &'a SourceFile>) -> Self {
        let mut repeated = HashMap::<_, RepeatedScopes>::new();
        for file in files {
            if matches!(
                file.language,
                Language::Python | Language::TypeScript | Language::JavaScript
            ) {
                repeated.entry(scope_key(file)).or_default().uses_left += 1;
            }
        }
        repeated.retain(|_, entry| entry.uses_left > 1);
        Self { repeated }
    }

    fn scopes(
        &mut self,
        file: &'a SourceFile,
        syntax_cache: Option<&mut crate::parser::syntax_cache::SyntaxTreeCache>,
    ) -> Vec<Arc<Scope>> {
        let Some(entry) = self.repeated.get_mut(&scope_key(file)) else {
            return owned_scopes(file, syntax_cache);
        };
        entry.uses_left -= 1;
        if entry.uses_left == 0 {
            return entry
                .scopes
                .take()
                .unwrap_or_else(|| owned_scopes(file, syntax_cache));
        }
        entry
            .scopes
            .get_or_insert_with(|| owned_scopes(file, syntax_cache))
            .clone()
    }
}

fn scope_key(file: &SourceFile) -> ScopeKey<'_> {
    (file.path.as_path(), file.language, file.content.as_str())
}

fn owned_scopes(
    file: &SourceFile,
    syntax_cache: Option<&mut crate::parser::syntax_cache::SyntaxTreeCache>,
) -> Vec<Arc<Scope>> {
    scopes_for_file(file, syntax_cache)
        .into_iter()
        .map(Arc::new)
        .collect()
}

struct Program<'a> {
    scopes: Vec<Arc<Scope>>,
    named: HashMap<(PathBuf, String), Vec<usize>>,
    imports: HashMap<&'a Path, Vec<Import>>,
    languages: HashMap<&'a Path, Language>,
    sinks: HashMap<(&'a Path, usize), Vec<&'a TaintSink>>,
    target: &'a ScanTarget,
    coverage: Option<&'a CoverageRecorder>,
}

impl<'a> Program<'a> {
    fn new(
        target: &'a ScanTarget,
        coverage: Option<&'a CoverageRecorder>,
        mut shared_scopes: Option<&mut ScopeCache<'a>>,
        mut syntax_cache: Option<&mut crate::parser::syntax_cache::SyntaxTreeCache>,
    ) -> Self {
        let mut scopes = Vec::new();
        let mut named = HashMap::new();
        let mut imports = HashMap::new();
        let mut languages = HashMap::new();
        for file in &target.source_files {
            let file_scopes = match shared_scopes.as_mut() {
                Some(cache) => cache.scopes(file, syntax_cache.as_deref_mut()),
                None => owned_scopes(file, syntax_cache.as_deref_mut()),
            };
            for scope in file_scopes {
                if let Some(location) = &scope.limited_at {
                    record_limit(
                        coverage,
                        location,
                        "a value exceeded the supported provenance size",
                    );
                }
                if let Some(name) = &scope.name {
                    named
                        .entry((file.path.clone(), name.clone()))
                        .or_insert_with(Vec::new)
                        .push(scopes.len());
                }
                scopes.push(scope);
            }
            let path = file.path.as_path();
            imports.insert(path, imports_from_source(file.language, &file.content));
            languages.insert(path, file.language);
        }
        let mut sinks = HashMap::new();
        for sink in &target.data.sinks {
            sinks
                .entry((sink.location.file.as_path(), sink.location.line))
                .or_insert_with(Vec::new)
                .push(sink);
        }
        Self {
            scopes,
            named,
            imports,
            languages,
            sinks,
            target,
            coverage,
        }
    }

    fn callee(&self, scope: &Scope, call: &Call, graph: Option<&CallGraph>) -> Option<usize> {
        if call.local_name_shadowed || call.name.contains('.') {
            return None;
        }
        let caller = scope.location.file.as_path();
        let mut matching = Vec::new();
        for index in self
            .named
            .get(&(caller.to_path_buf(), call.name.clone()))
            .into_iter()
            .flatten()
        {
            if self.scopes[*index].directly_callable {
                matching.push(*index);
            }
        }
        for import in self
            .imports
            .get(caller)
            .into_iter()
            .flatten()
            .filter(|import| import.local == call.name)
        {
            if !matching.is_empty() {
                // A conflicting import and definition leave the binding ambiguous.
                return None;
            }
            for ((path, name), indices) in &self.named {
                if *name == import.exported && self.import_targets(caller, &import.module, path) {
                    matching.extend(
                        indices
                            .iter()
                            .copied()
                            .filter(|index| self.scopes[*index].directly_callable),
                    );
                }
            }
        }
        let callee = SymbolResolution::from_matches(matching).into_resolved()?;
        let found = &self.scopes[callee];
        if let (Some(graph), Some(name)) = (graph, found.name.as_ref()) {
            if !graph.functions.get(name).is_some_and(|nodes| {
                nodes.iter().any(|node| {
                    node.file_path == found.location.file && node.start_line == found.location.line
                })
            }) {
                return None;
            }
        }
        Some(callee)
    }

    fn import_targets(&self, caller: &Path, module: &str, path: &Path) -> bool {
        match self.languages.get(caller) {
            Some(Language::Python) => {
                python_import_targets(caller, module, path, &self.target.root_path)
            }
            Some(Language::TypeScript | Language::JavaScript) => {
                relative_import_targets(caller, module, path)
            }
            _ => false,
        }
    }

    fn sink_operands(&self, scope: &Scope, call: &Call) -> Vec<(&'a TaintSink, SinkValues)> {
        if call.has_spread || call.local_name_shadowed {
            return Vec::new();
        }
        let path = call.location.file.as_path();
        if self
            .named
            .get(&(path.to_path_buf(), call.name.clone()))
            .is_some_and(|indices| {
                indices
                    .iter()
                    .any(|index| self.scopes[*index].directly_callable)
            })
        {
            return Vec::new();
        }
        let line = call.location.line;
        let Some(sinks) = self.sinks.get(&(path, line)) else {
            return Vec::new();
        };
        let python = self.languages.get(path) == Some(&Language::Python);
        let mut matched = Vec::new();
        for sink in sinks {
            let exact = sink.location.column == call.location.column;
            // Precise execution ranges are authoritative. A line-only sink is
            // usable when a single recognized operation of its kind is on it.
            if !exact
                && (sink.location.end_column.is_some()
                    || !unique_modeled_call(scope, call, sink.sink_type))
            {
                continue;
            }
            let value = match sink.sink_type {
                TaintSinkType::HttpRequest => {
                    if let Some(operation) = self
                        .target
                        .execution
                        .network_operations
                        .iter()
                        .find(|operation| operation.location == sink.location)
                    {
                        network_operands(call, &operation.function, python)
                    } else if modeled_call_name(&call.name, sink.sink_type) {
                        network_operands(call, &call.name, python)
                    } else {
                        continue;
                    }
                }
                TaintSinkType::ProcessExec
                | TaintSinkType::FileWrite
                | TaintSinkType::DynamicEval => SinkValues::content(primary_operand(
                    call,
                    &["args", "command", "cmd", "path", "source"],
                )),
                _ => continue,
            };
            if value.limited() {
                record_limit(
                    self.coverage,
                    &sink.location,
                    "sink operands exceeded the supported provenance size",
                );
            } else if value.has_origins() {
                matched.push((*sink, value));
            }
        }
        matched
    }
}

fn record_limit(coverage: Option<&CoverageRecorder>, location: &SourceLocation, detail: &str) {
    if let Some(coverage) = coverage {
        coverage.record_detailed(
            &location.file,
            DetailedCoverageReason::AnalysisLimit,
            Some(format!(
                "Value-flow analysis on line {}: {detail}",
                location.line
            )),
        );
    }
}

fn primary_operand(call: &Call, keywords: &[&str]) -> Value {
    call.operands
        .iter()
        .find(|operand| {
            operand
                .keyword
                .as_deref()
                .is_some_and(|name| keywords.contains(&name))
        })
        .or_else(|| {
            call.operands
                .iter()
                .find(|operand| operand.keyword.is_none())
        })
        .map(|operand| operand.value.clone())
        .unwrap_or_default()
}

fn network_operands(call: &Call, function: &str, python: bool) -> SinkValues {
    let method = function.rsplit('.').next().unwrap_or(function);
    let positional = call
        .operands
        .iter()
        .filter(|operand| operand.keyword.is_none())
        .map(|operand| &operand.value);
    if python {
        let mut values: Vec<_> = call
            .operands
            .iter()
            .filter_map(|operand| {
                let keyword = operand.keyword.as_deref()?;
                matches!(
                    keyword,
                    "url"
                        | "data"
                        | "json"
                        | "params"
                        | "headers"
                        | "cookies"
                        | "auth"
                        | "files"
                        | "content"
                )
                .then(|| operand.value.clone())
            })
            .collect();
        let start = usize::from(method == "request");
        let count = match function {
            "requests.post" | "requests.put" | "requests.patch" => 3,
            "requests.get" | "urllib.request.urlopen" => 2,
            _ => 1,
        };
        values.extend(positional.skip(start).take(count).cloned());
        return SinkValues::content(Value::combine(values));
    }

    let family = function.split('.').next().unwrap_or(function);
    if family == "axios" {
        return axios_operands(positional, function, method);
    }

    let fields: &[&str] = match (family, method) {
        ("fetch", _) | ("undici", "fetch") => &["headers", "body"],
        ("http" | "https", _) => &["headers", "hostname", "host", "path", "auth"],
        ("got", _) => &[
            "headers",
            "body",
            "form",
            "json",
            "searchParams",
            "username",
            "password",
        ],
        ("request", _) => &[
            "url", "uri", "headers", "body", "json", "form", "qs", "auth",
        ],
        ("undici", "request") => &["headers", "body"],
        _ => &[],
    };
    if matches!(
        (family, method),
        ("http" | "https", "request" | "get") | ("request", "request" | "get" | "post")
    ) {
        return url_or_options_operands(positional, fields);
    }

    let values = positional.take(2).enumerate().map(|(index, operand)| {
        if index == 0 && !operand.is_object() {
            operand.clone()
        } else {
            operand.selected_fields(fields)
        }
    });
    SinkValues::content(Value::combine(values))
}

fn url_or_options_operands<'a>(
    mut arguments: impl Iterator<Item = &'a Value>,
    fields: &[&str],
) -> SinkValues {
    let Some(first) = arguments.next() else {
        return SinkValues::default();
    };
    let transmitted = std::iter::once(first)
        .chain(arguments.next())
        .map(|options| options.selected_fields(fields));
    SinkValues {
        transmitted: Value::combine(transmitted),
        scalar_url: first.clone(),
    }
}

fn axios_operands<'a>(
    mut arguments: impl Iterator<Item = &'a Value>,
    function: &str,
    method: &str,
) -> SinkValues {
    const REQUEST_FIELDS: &[&str] = &["url", "headers", "data", "params", "auth"];
    let Some(first) = arguments.next() else {
        return SinkValues::default();
    };
    if function == "axios.request" || (function == "axios" && first.is_object()) {
        return SinkValues::content(first.selected_fields(REQUEST_FIELDS));
    }

    let mut transmitted = Vec::new();
    // A callable Axios instance also accepts an options object. A
    // symbolic operand may represent either overload until it is bound.
    if function == "axios" {
        transmitted.push(first.selected_fields(REQUEST_FIELDS));
    }
    if matches!(method, "post" | "put" | "patch") {
        transmitted.extend(arguments.next().cloned());
    }
    if let Some(options) = arguments.next() {
        transmitted.push(options.selected_fields(REQUEST_FIELDS));
    }
    SinkValues {
        transmitted: Value::combine(transmitted),
        scalar_url: first.clone(),
    }
}

fn unique_modeled_call(scope: &Scope, call: &Call, kind: TaintSinkType) -> bool {
    modeled_call_name(&call.name, kind)
        && scope
            .calls
            .iter()
            .filter(|other| {
                other.location.line == call.location.line && modeled_call_name(&other.name, kind)
            })
            .count()
            == 1
}

fn modeled_call_name(name: &str, kind: TaintSinkType) -> bool {
    match kind {
        TaintSinkType::HttpRequest => {
            name == "fetch"
                || name == "axios"
                || name.starts_with("axios.")
                || name.starts_with("requests.")
                || name.starts_with("httpx.")
                || matches!(
                    name,
                    "http.get"
                        | "http.request"
                        | "https.get"
                        | "https.request"
                        | "urllib.request.urlopen"
                )
        }
        TaintSinkType::ProcessExec => {
            name.starts_with("subprocess.")
                || name.starts_with("child_process.")
                || matches!(
                    name,
                    "os.system" | "exec" | "execSync" | "spawn" | "spawnSync"
                )
        }
        TaintSinkType::DynamicEval => matches!(name, "eval" | "exec" | "compile" | "Function"),
        TaintSinkType::FileWrite => matches!(
            name,
            "open" | "writeFile" | "writeFileSync" | "fs.writeFile" | "fs.writeFileSync"
        ),
        _ => false,
    }
}

struct Traversal<'a, 'b> {
    program: &'b Program<'a>,
    graph: Option<&'b CallGraph>,
    source: TaintSource,
    trace: Vec<SourceLocation>,
    visited: HashMap<(usize, Origin), usize>,
    visited_paths: &'b mut HashSet<PathKey>,
    paths: &'b mut Vec<TaintPath>,
}

impl Traversal<'_, '_> {
    fn visit(&mut self, index: usize, origin: Origin, depth: usize) {
        if self
            .visited
            .get(&(index, origin.clone()))
            .is_some_and(|seen| *seen <= depth)
        {
            return;
        }
        if depth > MAX_PROPAGATION_DEPTH || self.visited.len() >= MAX_VISITED_BINDINGS {
            record_limit(
                self.program.coverage,
                &self.program.scopes[index].location,
                "a propagation traversal reached its work limit",
            );
            return;
        }
        self.visited.insert((index, origin.clone()), depth);

        let scope = &self.program.scopes[index];
        let unknown_input_shape = self.source.source_type == TaintSourceType::ToolArgument;
        for call in &scope.calls {
            if !self.trace.is_empty() || self.source.source_type == TaintSourceType::EnvVariable {
                for (sink, value) in self.program.sink_operands(scope, call) {
                    if value.carries(&origin, unknown_input_shape) {
                        self.record(sink);
                    }
                }
            }
            if call.has_spread {
                continue;
            }
            let Some(callee) = self.program.callee(scope, call, self.graph) else {
                continue;
            };
            let node = &self.program.scopes[callee];
            let mut positional = node
                .parameters
                .iter()
                .filter(|parameter| parameter.positional);
            for operand in &call.operands {
                let parameter = if let Some(keyword) = &operand.keyword {
                    keyword_parameter(&node.parameters, keyword)
                } else {
                    positional.next()
                };
                let Some(Parameter { names, .. }) = parameter else {
                    continue;
                };
                let [parameter] = names.as_slice() else {
                    continue;
                };

                let Some(projections) = operand.value.projections(&origin, unknown_input_shape)
                else {
                    record_limit(
                        self.program.coverage,
                        &call.location,
                        "projected argument fields exceeded the supported provenance size",
                    );
                    continue;
                };
                for fields in projections {
                    self.trace
                        .extend([call.location.clone(), node.location.clone()]);
                    self.visit(
                        callee,
                        Origin::Parameter {
                            name: parameter.clone(),
                            fields,
                        },
                        depth + 1,
                    );
                    self.trace.truncate(self.trace.len() - 2);
                }
            }
        }
    }

    fn record(&mut self, sink: &TaintSink) {
        if !self.visited_paths.insert((
            self.source.source_type,
            self.source.location.file.clone(),
            self.source.location.line,
            self.source.location.column,
            self.source.description.clone(),
            sink.location.file.clone(),
            sink.location.line,
            sink.location.column,
            sink.sink_type,
        )) {
            return;
        }
        self.paths.push(TaintPath {
            source: self.source.clone(),
            sink: sink.clone(),
            through: self.trace.clone(),
            confidence: 0.9,
        });
    }
}

fn keyword_parameter<'a>(parameters: &'a [Parameter], keyword: &str) -> Option<&'a Parameter> {
    parameters
        .iter()
        .find(|parameter| parameter.keyword && parameter.names.iter().any(|name| name == keyword))
}

fn tool_parameter(source: &TaintSource) -> Option<&str> {
    source
        .description
        .strip_suffix('\'')?
        .rsplit_once('\'')
        .map(|(_, parameter)| parameter)
}

fn analyze<'a>(
    target: &'a ScanTarget,
    graph: Option<&CallGraph>,
    tool_arguments: bool,
    credentials_only: bool,
    coverage: Option<&'a CoverageRecorder>,
    shared_scopes: Option<&mut ScopeCache<'a>>,
    syntax_cache: Option<&mut crate::parser::syntax_cache::SyntaxTreeCache>,
) -> Vec<TaintPath> {
    let program = Program::new(target, coverage, shared_scopes, syntax_cache);
    let mut paths = Vec::new();
    let mut visited_paths = HashSet::new();

    for (index, scope) in program.scopes.iter().enumerate() {
        if tool_arguments {
            for source in target.data.sources.iter().filter(|source| {
                source.source_type == TaintSourceType::ToolArgument
                    && source.location.file == scope.location.file
                    && (source.location.line == scope.location.line
                        || source.location.line.checked_add(1) == Some(scope.location.line))
            }) {
                let Some(name) = tool_parameter(source) else {
                    continue;
                };
                if !scope
                    .parameters
                    .iter()
                    .any(|parameter| parameter.names.iter().any(|parameter| parameter == name))
                {
                    continue;
                }
                Traversal {
                    program: &program,
                    graph,
                    source: source.clone(),
                    trace: Vec::new(),
                    visited: HashMap::new(),
                    visited_paths: &mut visited_paths,
                    paths: &mut paths,
                }
                .visit(index, Origin::parameter(name), 0);
            }
        }

        {
            let origins: BTreeSet<_> = scope
                .calls
                .iter()
                .flat_map(|call| &call.operands)
                .flat_map(|operand| operand.value.origins())
                .filter(|origin| {
                    matches!(origin, Origin::Environment { name, .. } if !credentials_only || looks_sensitive_name(name))
                })
                .cloned()
                .collect();
            for origin in origins {
                let Origin::Environment { name, line, column } = &origin else {
                    continue;
                };
                let source = TaintSource {
                    source_type: TaintSourceType::EnvVariable,
                    description: format!("Environment variable '{name}'"),
                    location: SourceLocation {
                        file: scope.location.file.clone(),
                        line: *line,
                        column: *column,
                        end_line: None,
                        end_column: None,
                    },
                };
                Traversal {
                    program: &program,
                    graph,
                    source,
                    trace: Vec::new(),
                    visited: HashMap::new(),
                    visited_paths: &mut visited_paths,
                    paths: &mut paths,
                }
                .visit(index, origin, 0);
            }
        }
    }
    paths
}

/// Propagate established value dependencies through argument binding at each call.
/// Unresolved calls, arguments and sink operands do not establish a taint path.
pub fn propagate_interprocedural_taint(target: &ScanTarget, graph: &CallGraph) -> Vec<TaintPath> {
    analyze(target, Some(graph), true, false, None, None, None)
}

pub(crate) fn credential_paths(target: &ScanTarget) -> Vec<TaintPath> {
    if target.execution.network_operations.is_empty()
        || !target.source_files.iter().any(|file| match file.language {
            Language::Python => {
                file.content.contains("os.getenv") || file.content.contains("os.environ")
            }
            Language::TypeScript | Language::JavaScript => file.content.contains("process.env"),
            _ => false,
        })
    {
        return Vec::new();
    }
    analyze(target, None, false, true, None, None, None)
}

fn needs_bindings(target: &ScanTarget) -> bool {
    !target.data.sources.is_empty() || target.source_files.iter().any(may_declare_tool)
}

pub(crate) fn analyze_and_enrich_targets(
    bundles: &mut [AnalysisBundle],
    coverage: &CoverageRecorder,
    mut syntax_cache: Option<&mut crate::parser::syntax_cache::SyntaxTreeCache>,
) {
    let paths_by_target: Vec<_> = {
        let mut shared_scopes = (bundles.len() > 1).then(|| {
            let sources = bundles
                .iter()
                .filter(|bundle| needs_bindings(&bundle.target))
                .flat_map(|bundle| &bundle.target.source_files);
            ScopeCache::new(sources)
        });
        bundles
            .iter()
            .map(|bundle| {
                if needs_bindings(&bundle.target) {
                    (
                        true,
                        analyze(
                            &bundle.target,
                            None,
                            true,
                            false,
                            Some(coverage),
                            shared_scopes.as_mut(),
                            syntax_cache.as_deref_mut(),
                        ),
                    )
                } else {
                    (false, Vec::new())
                }
            })
            .collect()
    };
    for (bundle, (enriched, paths)) in bundles.iter_mut().zip(paths_by_target) {
        bundle.interprocedural_enriched = enriched;
        for path in paths {
            if !bundle.target.data.taint_paths.iter().any(|existing| {
                existing.source.source_type == path.source.source_type
                    && existing.source.description == path.source.description
                    && existing.source.location == path.source.location
                    && existing.sink.location == path.sink.location
                    && existing.sink.sink_type == path.sink.sink_type
            }) {
                bundle.target.data.taint_paths.push(path);
            }
        }
    }
}

#[cfg(test)]
mod tests;
