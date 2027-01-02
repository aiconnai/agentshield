# AGENTS.md

This file provides guidance to AI coding agents when working with this repository.

## Project Overview

**AgentShield** (v1.4.0 prepared for release; v1.3.2 published across GitHub Releases, GHCR, PyPI, crates.io, VS Code Marketplace, Homebrew, and installers) is a Rust-based, offline-first security scanner and runtime guard for AI agent extensions
(MCP servers, OpenClaw skills, CrewAI tools, LangChain tools, GPT Actions, Cursor Rules,
Hermes Agent projects, Vercel AI SDK, AutoGen, LlamaIndex, and Semantic Kernel).
Official Website: https://aiconnai.github.io/agentshield/

It produces SARIF output compatible with GitHub Code Scanning, supports DSSE attestation,
and includes baseline diffing, suppressions, egress policy generation, auto-remediation, and MCP runtime proxying.

## Repository Structure

```
agentshield/
├── src/
│   ├── lib.rs                    # Public API: scan(), render_report()
│   ├── error.rs                  # ShieldError (thiserror)
│   ├── bin/cli.rs                # Clap CLI: discover, scan, setup, reporting, runtime
│   ├── ir/                       # Intermediate Representation (ScanTarget)
│   │   ├── mod.rs                # ScanTarget, Framework, SourceFile, ArgumentSource
│   │   ├── tool_surface.rs       # Tool definitions, permissions
│   │   ├── execution_surface.rs  # Commands, file IO, network IO
│   │   ├── data_surface.rs       # Sources, sinks, taint paths
│   │   ├── dependency_surface.rs # Dependencies, lockfiles
│   │   ├── provenance_surface.rs # Author, repo, license
│   │   ├── capability/           # Capability projection & NL inference (modularized)
│   │   │   ├── mod.rs            # Module re-exports, test suite
│   │   │   ├── types.rs          # Token enums, phrase table, macro phrase!
│   │   │   ├── inference.rs      # NL description capability inference & negation
│   │   │   └── projection.rs     # Permission and execution surface capability projection
│   │   └── taint_builder/        # DataSurface & 1-hop taint path builder (modularized)
│   │       ├── mod.rs            # build_data_surface(), test suite
│   │       ├── sources.rs        # Tool parameters & env var source extraction
│   │       ├── sinks.rs          # Process, HTTP, file write & eval sink collection
│   │       └── paths.rs          # 1-hop taint paths and source resolution
│   ├── adapter/                  # Framework → IR (3-phase pipeline)
│   │   ├── mod.rs                # Adapter trait, auto_detect_and_load(root, ignore_tests)
│   │   ├── pipeline.rs           # Shared framework detection, tool & target loading pipeline
│   │   ├── walk.rs               # Shared bounded source tree walker (dots, depth 512, lossy UTF-8)
│   │   ├── entry_points/         # Framework-registered handler detection → ParsedFile::entry_points
│   │   │   ├── mod.rs            # Cross-framework dispatch & file-index marking
│   │   │   ├── python.rs         # Python tool decorator & Agent/class registration extractor
│   │   │   └── typescript.rs     # TypeScript Vercel AI / tool execute() reference extractor
│   │   ├── mcp/                   # MCP server adapter (modularized)
│   │   │   ├── mod.rs             # Adapter trait impl, lifecycle, test helpers
│   │   │   ├── loader.rs          # Target loading, file collection, composite analysis
│   │   │   ├── filter.rs          # Test file heuristics and filtering
│   │   │   ├── tools/             # Tool extraction (modularized)
│   │   │   │   ├── mod.rs         # McpToolDeclaration, extract_mcp_tools_from_source
│   │   │   │   ├── scan.rs        # JS/TS lexical scanner, delimiters & string parsing
│   │   │   │   └── python.rs      # Python @mcp.tool & FastMCP decorator extraction
│   │   │   ├── binding.rs         # Handler resolution and scope binding
│   │   │   ├── dependencies.rs    # npm and Python manifests (including PEP 621) and per-ecosystem locks
│   │   │   ├── provenance.rs      # Author, license, repository metadata
│   │   │   └── tests.rs           # Comprehensive MCP adapter unit tests
│   │   ├── openclaw.rs           # OpenClaw SKILL.md adapter
│   │   ├── crewai.rs             # CrewAI adapter (BaseTool, @tool)
│   │   ├── langchain.rs          # LangChain adapter (@tool, BaseTool, langgraph)
│   │   ├── vercel_ai.rs          # Vercel AI SDK adapter (tool(), @ai-sdk/*)
│   │   ├── autogen.rs            # Microsoft AutoGen adapter (register_function, @register_tool)
│   │   ├── llama_index.rs        # LlamaIndex adapter (FunctionTool, QueryEngineTool)
│   │   ├── semantic_kernel.rs    # Microsoft Semantic Kernel adapter (@kernel_function)
│   │   ├── gpt_actions/          # GPT Actions adapter (OpenAPI specs, modularized)
│   │   │   ├── mod.rs            # GptActionsAdapter struct, Adapter impl, test suite
│   │   │   ├── openapi.rs        # Spec discovery & YAML/JSON deserialization
│   │   │   ├── endpoints.rs      # Endpoint tool extraction & server URL collection
│   │   │   └── auth.rs           # Security scheme & authentication resolution
│   │   ├── cursor_rules.rs       # Cursor Rules adapter (.cursorrules files)
│   │   └── hermes/               # Hermes Agent config, context, and skills adapter
│   │       ├── mod.rs            # Adapter trait impl, lifecycle, test helpers
│   │       ├── config.rs         # YAML config parsing & MCP server extraction
│   │       └── discovery.rs      # Skill tree, catalog & profile discovery
│   ├── parser/                   # Language parsers
│   │   ├── mod.rs                # Parser trait, ParsedFile, FunctionDef, CallSite
│   │   ├── common.rs             # Shared sanitizer variable & marker classification helpers
│   │   ├── python/               # Python parser (modularized)
│   │   │   ├── mod.rs            # PythonParser struct, LanguageParser impl
│   │   │   ├── defs.rs           # Function definition & context manager extractors
│   │   │   ├── scanner.rs        # Token & AST line-by-line / multiline scanner
│   │   │   ├── patterns.rs       # Static patterns and Lazy<Regex> definitions
│   │   │   └── classify.rs       # Argument classification and sanitizer helpers
│   │   ├── typescript/           # TypeScript/TSX parser (modularized)
│   │   │   ├── mod.rs            # TypeScriptParser struct, LanguageParser impl
│   │   │   ├── ast.rs            # Tree-sitter AST traversal (cfg feature)
│   │   │   ├── classify.rs       # Argument and sanitizer resolution
│   │   │   ├── fs_bindings.rs    # Import-aware Node/Deno/Bun fs sink resolution
│   │   │   ├── patterns.rs       # Static sink/source pattern arrays
│   │   │   ├── scoped.rs         # Per-function sanitizer, guard, and fd tracking
│   │   │   ├── fallback.rs       # Regex-based fallback parser (no-feature)
│   │   │   └── tests.rs          # Comprehensive parser unit tests
│   │   ├── shell/                # Shell script parser (modularized)
│   │   │   ├── mod.rs            # ShellParser struct, LanguageParser impl, tests
│   │   │   ├── patterns.rs       # Static Lazy<Regex> invocations & variables
│   │   │   ├── quote.rs          # Quote state machine & tokenization
│   │   │   └── classify.rs       # Argument classification & range derivation
│   │   └── json_schema.rs        # JSON Schema → ToolSurface
│   ├── analysis/                 # Static analysis
│   │   ├── mod.rs                # Module exports
│   │   ├── interprocedural/      # Interprocedural call-graph & multi-hop taint (modularized)
│   │   │   ├── mod.rs            # propagate_interprocedural_taint, unit tests
│   │   │   ├── types.rs          # CallGraph, CallSite, FunctionNode
│   │   │   ├── python.rs         # Python function definition & call site extraction
│   │   │   ├── typescript.rs     # TypeScript/JS function definition & call site extraction
│   │   │   └── propagate.rs      # DFS taint propagation & cycle handling
│   │   ├── composite_flow/       # Deep value-flow & semantic taint engine (modularized)
│   │   │   ├── mod.rs            # build_composite_flow_candidates entry point
│   │   │   ├── ast.rs            # Tree-sitter AST helpers and normalization
│   │   │   ├── guard.rs          # Control-flow & containment guards
│   │   │   ├── types.rs          # ValueId, ScopeId, FlowEdge, SemanticAnchor
│   │   │   ├── tests.rs          # Comprehensive composite flow unit tests
│   │   │   └── builder/          # AST walker & candidate graph builder (modularized)
│   │   │       ├── mod.rs        # build(), exports
│   │   │       ├── types.rs      # ParsedUnit, Imports, Lineage, Analyzer
│   │   │       ├── parse.rs      # Source parser & relative import resolution
│   │   │       ├── anchors.rs    # Semantic anchor generators
│   │   │       ├── trace.rs      # Analyzer::analyze_function, evaluate_expression
│   │   │       ├── helper.rs     # Interprocedural helper return tracing
│   │   │       └── resolve.rs    # Lineage resolution, assign, read/network APIs
│   │   ├── cross_file/           # Cross-file sanitizer-aware validation (modularized)
│   │   │   ├── mod.rs            # Public exports, test suite
│   │   │   ├── engine.rs         # apply_cross_file_sanitization, CrossFileResult
│   │   │   ├── sanitizer.rs      # SanitizerCategory, pattern tables, categorization
│   │   │   └── sink_policy.rs    # Sink safety logic, sanitizer_allows_sink
│   │   └── sensitivity.rs        # Sensitive-name heuristics (pub(crate))
│   ├── discovery/                # CLI-private client discovery & config parsing (modularized)
│   │   ├── mod.rs                # Module re-exports, test suite
│   │   ├── types.rs              # ClientId, DiscoveryEnvelope, DiscoveryEntry, limits
│   │   ├── registry.rs           # Descriptor registry & path prefix validation
│   │   ├── parser.rs             # Config parsing (Cursor, Claude Code, VSCode)
│   │   ├── envelope.rs           # Envelope builder, deterministic sorting, budget caps
│   │   └── filesystem/           # Safe filesystem boundary & traversal
│   ├── egress/                   # Egress network filtering & proxy (modularized)
│   │   ├── mod.rs                # Egress policy and proxy exports
│   │   ├── policy/               # Egress policy schema & merge engine (modularized)
│   │   │   ├── mod.rs            # Re-exports, test suite
│   │   │   ├── types.rs          # EgressPolicy struct, load/save, rate limits
│   │   │   ├── infer.rs          # from_scan_targets domain extraction
│   │   │   ├── domain.rs         # Domain allow/deny rules & glob matching
│   │   │   ├── network.rs        # IP/CIDR blocking (private, loopback, link-local)
│   │   │   └── merge.rs          # Operator override restrict-only merge engine
│   │   └── proxy.rs              # HTTP/HTTPS forward proxy & rate limiter
│   ├── rules/                    # Detection engine
│   │   ├── mod.rs                # RuleEngine, Detector trait
│   │   ├── finding.rs            # Finding, Severity, Evidence structs
│   │   ├── fingerprint.rs        # Scheme-v2 finding fingerprints (scan-root-relative path + snippet)
│   │   ├── custom.rs             # Declarative YAML custom rules
│   │   ├── policy.rs             # Policy evaluation (.agentshield.toml)
│   │   └── builtin/              # 37 built-in detectors (SHIELD-001..037)
│   │       ├── test_helpers.rs   # Shared detector unit test target builders
│   │       └── capability_mismatch/ # SHIELD-019 detector & eval engine (modularized)
│   ├── risk/                     # Deterministic risk assessment model (modularized)
│   │   ├── mod.rs                # assess(), render_experimental(), property tests
│   │   ├── types.rs              # RiskAssessment, RiskContribution, CoverageDescriptor
│   │   ├── scoring.rs            # Mathematical saturation, point calculation, fingerprinting
│   │   └── render.rs             # Console and JSON report renderers
│   ├── output/                   # Report formatters
│   │   ├── mod.rs                # OutputFormat enum, render()
│   │   ├── console.rs            # Plain text
│   │   ├── json.rs               # JSON
│   │   ├── sarif.rs              # SARIF 2.1.0
│   │   └── html.rs               # Self-contained HTML
│   ├── runtime/                  # Runtime guard & MCP proxy (modularized)
│   │   ├── mod.rs                # Runtime action, event, guard and redaction exports
│   │   ├── event.rs              # RuntimeEvent, RuntimeGuardFinding, RuntimeVerdict
│   │   ├── guard.rs              # Policy evaluation engine (evaluate_runtime_event)
│   │   ├── mcp_proxy.rs          # Decision engine (ProxyDecision, decide)
│   │   ├── mcp_proxy_stdio.rs    # Stdio-based MCP proxy loop & JSON-RPC interceptor
│   │   ├── mcp_proxy_http/       # HTTP/SSE MCP proxy server (modularized)
│   │   │   ├── mod.rs            # run_http_sse_proxy(), tests
│   │   │   ├── types.rs          # ProxyMetrics, AtomicMetrics, HttpAuditEvent
│   │   │   ├── response_redaction.rs # Opt-in text redaction for non-SSE tool results
│   │   │   ├── sse.rs            # SSE stream tunnel & live data redaction
│   │   │   ├── forward.rs        # HTTP request forwarding & audit logging
│   │   │   └── server.rs         # TCP listener & request dispatcher
│   │   ├── redaction/            # Secret redaction engine (modularized)
│   │   │   ├── mod.rs            # redact_text(), redact_runtime_event()
│   │   │   ├── types.rs          # RedactionKind, Redaction, RedactionReport
│   │   │   ├── patterns.rs       # Static regexes (OpenAI, AWS, GitHub, JWT, Stripe)
│   │   │   ├── engine.rs         # Text scanning, key-value collectors, overlap resolution
│   │   │   └── json.rs           # JSON tree walking, depth cap, key normalizer
│   │   └── schema.rs             # JSON Schema definitions for events and results
│   └── config/                   # .agentshield.toml parsing & target trust boundary
│       ├── mod.rs                # PolicyConfig, ScanConfig, suppressions loader
│       └── trust.rs              # Target .agentshield.toml / rules trust boundary (--trust-target-config)
├── tests/                        # Integration suites & fixtures (safe + vulnerable)
│   ├── certify_dsse_interop.rs   # Spec-only DSSE v1.0 PAE + Ed25519 + source-manifest v2 interop tests
│   ├── fingerprint_contract.rs   # Scheme-v2 fingerprint stability across path forms
│   ├── framework_entry_points.rs # Framework tool registration entry-point coverage
│   ├── parser_accuracy.rs        # Multiline, alias, containment & sanitizer-scope regression suite
│   ├── target_config_trust.rs    # Target .agentshield.toml opt-in trust boundary tests
│   ├── walker_hiding_places.rs   # Dot-dir, depth-limit & non-UTF-8 walker coverage
│   ├── wrap_egress.rs            # End-to-end egress proxy & agentshield wrap tests
│   ├── runtime_mcp_proxy.rs      # Stdio MCP proxy loop, batch & exit-code propagation tests
│   ├── runtime_guard_config.rs   # Runtime guard fail-closed config loading tests
│   └── fixtures/                 # Fixture projects (MCP, CrewAI, LangChain, Hermes, safe baselines)
│       ├── mcp_servers/
│       │   ├── safe_calculator/  # Zero-finding baseline
│       │   ├── safe_filesystem/  # Cross-file validation test (v0.2.2)
│       │   ├── vuln_cmd_inject/  # SHIELD-001 true positive
│       │   ├── vuln_ssrf/        # SHIELD-003 true positive
│       │   └── vuln_cred_exfil/  # SHIELD-002 true positive
│       ├── crewai_project/       # CrewAI adapter test (v0.2.4)
│       ├── langchain_project/    # LangChain adapter test (v0.2.4)
│       └── hermes_agent/         # Hermes Agent adapter fixtures
├── benches/                      # Criterion benchmarks
│   └── scan.rs                   # Parser, rules, composite flow, and taint benchmarks
├── fuzz/                         # Continuous fuzzing targets (libfuzzer-sys / cargo-fuzz)
│   ├── Cargo.toml                # Fuzz workspace config
│   └── fuzz_targets/
│       ├── fuzz_ts_parser.rs     # TypeScript AST & fallback fuzzing
│       ├── fuzz_py_parser.rs     # Python parser fuzzing
│       ├── fuzz_mcp_tools.rs     # MCP tools extractor fuzzing
│       └── fuzz_composite_flow.rs # Composite flow engine fuzzing
├── vscode/                       # VS Code extension (v1.4.0)
│   ├── package.json              # Extension manifest
│   ├── tsconfig.json             # TypeScript config
│   └── src/                      # Extension source (TypeScript)
│       ├── extension.ts          # Activate, commands, auto-scan
│       ├── scanner.ts            # Spawn binary, parse JSON
│       ├── diagnostics.ts        # Finding → vscode.Diagnostic
│       └── types.ts              # JSON interfaces (mirrors Rust)
├── .github/workflows/
│   ├── ci.yml                    # Test + clippy + fmt + smoke
│   ├── feature-matrix.yml        # Supported Cargo feature configurations
│   ├── vscode.yml                # VSIX validation, Open VSX and Marketplace (OIDC)
│   ├── python.yml                # Wheels, sdist and PyPI Trusted Publishing
│   ├── release.yml               # 5-platform binary builds
│   └── docker.yml                # Canonical multi-architecture GHCR publisher
└── action.yml                    # GitHub Action (composite)
```

## Common Commands

Use Rust 1.96 or newer. Run `bash scripts/check.sh` for the same Rust checks
as CI. New integrations should use [ScanRequest](docs/RUST_API.md).
Run `python3 scripts/benchmark.py` to refresh the CLI benchmark tables.

```bash
# Build
cargo build --release

# Test all Cargo features, including doctests
cargo test --all-features --locked

# Benchmarks
cargo bench --no-run
cargo bench --bench scan

# Lint
cargo clippy --all-features --all-targets --locked -- -D warnings
cargo fmt --check

# Run CLI
cargo run -- scan tests/fixtures/mcp_servers/vuln_cmd_inject
cargo run -- scan . --ignore-tests --format html --output report.html
cargo run -- scan . --experimental-risk
cargo run -- scan . --format json --experimental-risk
cargo run -- scan . --require-complete-coverage
cargo run -- scan . --status-file scan-status.json
cargo run -- scan . --coverage-report coverage.json  # new file, all parser paths and gaps
cargo run -- scan . --write-baseline baseline.json
cargo run -- scan . --baseline baseline.json
cargo run -- discover --no-default-paths --root .
cargo run -- quickstart --force
cargo run -- ci install --output .github/workflows/agentshield.yml
cargo run --features full -- guard --stdin
cargo run --features full -- wrap --policy agentshield.egress.toml -- command
cargo run -- list-rules
cargo run -- suppress "$FINGERPRINT" --reason "reviewed finding"
cargo run -- list-suppressions
cargo run -- certify . --output attestation.json
cargo run -- certify . --sign-key key.bin --output attestation.json
echo -n "$KEY" | cargo run -- certify . --sign-key - --output attestation.json
cargo run -- verify attestation.json --trusted-key <HEX|PATH> --source .

# VS Code extension
cd vscode
npm ci
npm test
npm audit --audit-level=moderate
npm run package
```

The Rust test count is the number of tests `cargo test --all-features --locked`
reports as passed, doctests included. The dedicated VS Code
workflow runs clean installation, compilation, unit tests, dependency auditing,
and VSIX packaging. The Python distribution is `aiconnai-agentshield`. The import and executable remain
`agentshield`, and the Rust crate remains `agent-shield`. The Python workflow installs and smoke-tests each wheel
on its target platform before uploading the artifact used by Trusted Publishing.
Docker images for version tags are published only by
`.github/workflows/docker.yml`; `release.yml` owns the platform binary release.

## Supported Cargo Feature Configurations

The default feature set enables both language parsers (`python` and `typescript`).
CI also verifies these supported configurations independently:

```bash
cargo test --no-default-features --locked
cargo check --no-default-features --features python --locked
cargo check --no-default-features --features typescript --locked
cargo check --no-default-features --features runtime --locked
cargo check --no-default-features --features runtime,runtime-guard --locked
```

Use `runtime-guard` together with `runtime` for the supported runtime-guard
configuration. The existing primary Rust CI continues to exercise the complete
all-features build.

## Architecture Principles

1. **Adapters produce IR, detectors consume IR.** Adding a new framework never changes any detector.
2. **All adapters run.** `auto_detect_and_load()` runs every matching adapter, not just the first.
3. **ArgumentSource is the taint abstraction.** Detectors check `is_tainted()` — no full dataflow needed.
4. **Policy is separate from detection.** Detectors always run; policy decides what to report and whether to fail.
5. **Cross-file analysis runs between parsing and detection.** Downgrades taint for functions that only receive sanitized input.

## Key Types

- `ScanTarget` — unified IR with 5 surfaces (tool, execution, data, dependency, provenance)
- `Finding` — detector output with severity, confidence, location, evidence, remediation
- `ArgumentSource` — `Literal` (safe), `Parameter` (tainted), `EnvVar`, `Interpolated`, `Unknown`, `Sanitized` (safe, v0.2.2)
- `Detector` trait — `metadata() -> RuleMetadata`, `run(&ScanTarget) -> Vec<Finding>`
- `PolicyVerdict` — pass/fail with threshold and highest severity
- `ScanConfig` — `[scan]` config section with `ignore_tests` bool
- `ParsedFile` — parser output with `commands`, `file_operations`, `network_operations`, `function_defs`, `call_sites`, `sanitized_vars`
- `FunctionDef` — extracted function definition with name, params, `is_exported`
- `CallSite` — function call with callee name, classified arguments, caller context

## Adapter Pipeline (3-phase, v0.2.2)

Adapters use a 3-phase pipeline:

```
Phase 1: Parse     — each source file → ParsedFile (with FunctionDef, CallSite, sanitized_vars)
Phase 2: Analyze   — apply_cross_file_sanitization() downgrades tainted params to Sanitized
Phase 3: Merge     — combine all ParsedFiles into ScanTarget surfaces
```

This eliminates false positives from internal helpers that receive already-validated input:

```typescript
// index.ts — handler validates input
const validPath = await validatePath(args.path);  // sanitizer detected
const content = await readFileContent(validPath);  // CallSite with Sanitized arg

// operations.ts — helper uses validated input
export async function readFileContent(filePath: string) {
    return fs.readFile(filePath, 'utf-8');  // Parameter downgraded → no SHIELD-004
}
```

## Cross-File Analysis (`src/analysis/cross_file/`)

The `apply_cross_file_sanitization()` function:

1. **Phase 1:** Builds function def map (`name → file_index, params, is_exported`)
2. **Phase 2:** Builds call-site map (`callee → Vec<argument_sources>`)
3. **Phase 3:** For each function, checks if ALL call sites pass safe args (Literal or Sanitized) per parameter
4. **Phase 4:** If all-safe, downgrades matching `ArgumentSource::Parameter` to `Sanitized` in the callee's operations

**Conservative rules:**
- Exported functions with zero discovered call sites stay tainted
- Tool handlers are entry points recorded in `ParsedFile::entry_points`; internal call sites never downgrade them:
  - Python: functions under a tool decorator (`@mcp.tool`, `@tool`, `@tool_plain`, `@call_tool`, `@resource`, `@prompt`, `@kernel_function`, AutoGen `register_for_*`), read with strings and comments masked
  - Framework registrations (`src/adapter/entry_points/`): CrewAI/LangChain/AutoGen/Semantic Kernel/Vercel AI SDK/LlamaIndex/OpenAI Agents handler references and class-based tool entry methods
  - MCP TypeScript: every identifier in a non-inline handler argument of `server.tool(...)`/`registerTool(...)`, collected before tool dedupe, with `import { a as b }` aliases resolved (`src/adapter/mcp/tools/handlers.rs`)
- Sanitizer state is scoped per function (a sanitizer recorded in one function never downgrades sinks in other functions), and `path.resolve` / `os.path.abspath` only count as sanitized under verified containment checks (`startsWith`/`startswith`)
- If ANY call site passes a tainted argument, the parameter stays tainted
- Only one level deep (caller → callee, not recursive)

**Sanitizer registry** (`is_sanitizer()`): recognizes `validatePath`, `path.resolve`, `os.path.realpath`, `parseInt`, `URL.parse`, and pattern-based matches like `validate*Path`, `sanitize*`.

## Test File Exclusion (`--ignore-tests`)

The `--ignore-tests` flag skips test files at the file-walking stage (before parsing). Available via:
- **CLI:** `agentshield scan . --ignore-tests`
- **Config:** `[scan] ignore_tests = true` in `.agentshield.toml`
- **GitHub Action:** `ignore-tests: true` and `strict: true` (default), where `strict: false` makes only
  no-adapter discovery errors non-blocking; other scan errors still fail the check
- **Library:** `ScanOptions { ignore_tests: true, .. }`

CLI flag overrides config (`options.ignore_tests || config.scan.ignore_tests`).

`is_test_file_in(root, path)` (and `is_test_file(path)`) in `src/adapter/mcp/filter.rs` strips the scan root prefix before matching:
- Directories: `test/`, `tests/`, `__tests__/`, `__pycache__/`
- Suffixes: `.test.{ts,js,tsx,jsx,py}`, `.spec.{ts,js,tsx,jsx}`
- Prefixes: `test_*.py` (pytest)
- Config: `conftest.py`, `jest.config.*`, `vitest.config.*`, `pytest.ini`, `setup.cfg`

## Adding a New Detector

1. Create `src/rules/builtin/your_detector.rs`
2. Implement `Detector` trait (`metadata()` + `run()`)
3. Register in `src/rules/builtin/mod.rs` → `all_detectors()`
4. Add tests in the same file
5. Add fixture in `tests/fixtures/` if applicable
6. Run `bash scripts/check.sh`

## Adding a New Adapter

1. Create `src/adapter/your_framework.rs`
2. Implement `Adapter` trait (`framework()`, `detect()`, `load()`)
3. Register in `src/adapter/mod.rs` → `all_adapters()`
4. `detect()` checks for framework-specific files
5. `load_with_filter()` uses the shared 3-phase pipeline via `pipeline::load_framework_target()` (parse → cross-file analysis → merge)
6. Reuse shared helpers from `pipeline.rs` (`detect_python_framework`, `build_extracted_tool`, `load_framework_target`) and the `mcp` submodules (`collect_source_files_with_filter`, `parse_dependencies`, `parse_provenance`)

**Existing adapters (11):** MCP (`mcp/`), OpenClaw (`openclaw.rs`), CrewAI (`crewai.rs`), LangChain (`langchain.rs`), Vercel AI SDK (`vercel_ai.rs`), AutoGen (`autogen.rs`), LlamaIndex (`llama_index.rs`), Semantic Kernel (`semantic_kernel.rs`), GPT Actions (`gpt_actions/`), Cursor Rules (`cursor_rules.rs`), Hermes Agent (`hermes/`)

## Conventions

- `thiserror` for error types, `?` operator everywhere
- No `unwrap()` in production paths
- tree-sitter for AST parsing, regex for pattern matching and fallback
- Tests use real fixture files under `tests/fixtures/`
- The stdio bridge and SSE `data:` fields share `runtime/redaction/transport.rs`. Inspect decoded JSON strings and preserve untouched wire bytes. Non-SSE HTTP result masking has a separate, opt-in policy.
- Conventional Commits for git messages
- Parsers extract `FunctionDef`, `CallSite`, and `sanitized_vars` for cross-file analysis
- `ArgumentSource::Sanitized` is the safe variant for cross-file validated params — `is_tainted()` returns `false`
- Findings include scheme-v2 stable fingerprints (`src/rules/fingerprint.rs`, scan-root-relative canonical path + normalized snippet SHA-256) for baseline diffing and suppression
- Target-directory `.agentshield.toml` and custom `.agentshield/rules` require explicit `--trust-target-config` when scanning untrusted paths (`src/config/trust.rs`)
- `--baseline` / `--write-baseline` for CI noise reduction — only report new findings
- `suppress` / `list-suppressions` CLI commands manage `.agentshield.toml` suppressions. Use `suppress --scan-root DIR --config FILE` when the policy lives outside the scan root.
- Match scan settings with `--rules-dir` and `--ignore-tests` on suppress and fix. Both workspace and selected fixes honor `--config` and `--baseline`. Preview with `fix --dry-run --format json` before applying. A selected fix accepts `--fingerprint`, `--line` and `--scan-root`.
- In list-rules JSON, `autofixable` indicates rule support. Scan JSON also checks location and evidence. A fix can still decline ambiguous or changed source.
- Workspace loading shares source walks among compatible adapters. OpenClaw walks each skill independently. Detection and adapter-specific probes may read separately. Source and metadata caching admits 4 MiB of inputs or 1,024 entries, whichever comes first. TypeScript trees have a separate 4 MiB input budget and 256-entry limit. Larger scans may reread and reparse files. These limits exclude expanded IR and returned targets.
- `certify` / `verify` commands generate and verify DSSE attestation envelopes with Ed25519 keys (`certify` supports `--sign-key -` for stdin streaming and prints the public key hex to `stderr`; `verify` supports repeated `--trusted-key` and optional `--source` content verification)
- `--emit-egress-policy` analyzes scan results and generates a starter egress policy
- PR inline annotations verified via [agentshield-test PR #1](https://github.com/aiconnai/agentshield-test/pull/1) (IBVI-488)

## Version History

| Version | Tests | Key Feature |
|---------|-------|-------------|
| 0.1.0 | 46 | 12 detectors, Python parser, MCP/OpenClaw adapters |
| 0.2.0 | 69 | TypeScript tree-sitter parser, Homebrew, GitHub Action |
| 0.2.1 | 69 | Async HTTP detection, GitPython, typosquat allowlist, Marketplace |
| 0.2.2 | 83 | Cross-file validation tracking (IBVI-482) |
| 0.2.3 | 83 | `--ignore-tests` flag, `[scan]` config section, 5-platform release, PR annotations verified |
| 0.2.4 | 95 | CrewAI + LangChain adapters (IBVI-486, -487) — 4 adapters total, shared helpers |
| 0.3.0 | ~120 | Stable finding fingerprints (SHA-256), versioned baseline file schema |
| 0.4.0 | ~140 | `suppress` + `list-suppressions` CLI, `.agentshield.toml` suppression entries |
| 0.5.0 | ~160 | Taint path upgrades (credential_exfil, prompt_injection), egress policy schema, `--emit-egress-policy`, `--baseline`/`--write-baseline` |
| 0.6.0 | ~180 | GPT Actions + Cursor Rules adapters — 6 adapters total |
| 0.7.0 | ~195 | Egress policy operator override layering for `wrap` command |
| 0.8.0 | 212 | `certify` command (DSSE attestation + Ed25519), 6 new detectors (SHIELD-013..018) |
| 1.0.0 | 594 | 36 detectors (SHIELD-001..036), 11 adapters, criterion benchmarks, cargo-fuzz + proptest harnesses, Windows cross-compilation, SHIELD-034 (agent checkpoint CWE-502), SHIELD-035 (unauthenticated MCP SSE CWE-346), SHIELD-036 (tool response prompt injection CWE-1336), v1.0.0 launch kit |
| 1.0.1 | 668 | SARIF 2.1.0 taxonomy placement fix (run.taxonomies), GitHub Action SHA pinning + shell injection hardening, gitleaks config, mcp/tests.rs cfg-feature guard, SHIELD-037 (agent memory poisoning CWE-20) |
| 1.0.2 | 704 | Composite flow wiring in `RuleEngine::run()` & non-MCP adapters (`SHIELD-020`), scan-root-relative `--ignore-tests` (`is_test_file_in`), safe-Rust `serde-saphyr` YAML migration (0 `cargo deny` exceptions), adapter/parser/test-helper deduplication (`pipeline.rs`, `common.rs`, `test_helpers.rs`), full `SHIELD-001..037` TP/FP invariant matrix, VS Code extension audit fix (`0` vulns, `-57.5%` deps), git packfile optimization (`73.17 MiB -> 1.54 MiB`) |
| 1.0.3 | 732 | GitHub Action fails on unexpected scanner exit codes, quote-bounded concatenation treated as interpolated, test-file call sites ignored in cross-file sanitization, depth-aware expansion in interprocedural propagation, shared `source_walker` for collection and detection (dot-directories, depth 64, lossy UTF-8), egress override merge no longer widens allow lists, range-based IP and case-insensitive domain and rate-limit key matching |
| 1.1.0 | 1032 | Framework-registered entry-point detection (`src/adapter/entry_points/`), per-function confined path sanitizers, hardened shared walker (`walk.rs`: ignores `.gitignore`/`.ignore`, marker-gated & linked-worktree pruning, depth 512, 8 MiB cap, additive scan `coverage`), `--trust-target-config` policy trust boundary (`src/config/trust.rs`), scheme-v2 path-stable fingerprints & baseline schema v2 (`src/rules/fingerprint.rs`), content-bound DSSE v2 attestations with standard PAE (`src/certify/`), fail-closed runtime guard config & RFC 9112 HTTP/1.1 framing + JSON-RPC batch proxy enforcement, IDNA UTS #46 + IPv6-embedded IPv4 egress hardening & proxy env routing (`ALL_PROXY`, `NO_PROXY` stripped), multi-line Python / TS `child_process` / combined shell `-c` parser accuracy, CWE/control-char output escaping |
| 1.1.1 | 1038 | Zero-waiver RustSec supply-chain updates (`url 2.5.9`, `chrono` -> `jiff 0.2.46`, `ed25519-dalek 3.0.0` / `curve25519-dalek 5.1.0`, `sha2 0.11.2`), GitPython non-exec helper exclusion (`SHIELD-001`), import-aware TypeScript `FsBindings` & scoped `: number` descriptor suppression (`SHIELD-004`), ordered block-scoped SSRF assertion guards (`assertPermittedTarget`, `guard_sanitizer_label`) |
| 1.2.0 | 1074 | MCP Streamable HTTP (`/mcp`) reverse proxy + `GuardMode` CLI validation & client compatibility matrix (`tests/mcp_client_compat.rs`), Python docstring/`Popen`/bare `Path` FP fixes, GitHub Action `scan-outcome` & `effective-findings` + dynamic footer, hardened egress HTTP head framing & `403`/`502` `AuditEntry`, single `ResolvedPolicy` + `doctor` trust notice, `0` production module SCCs (`src/semantics.rs`, `src/ir/sanitizer_policy.rs`), unified `8 MiB` coverage across all 11 adapters + MCP `FileInventory` pilot, fail-closed explicit `--rules-dir`, Node 24 / CodeQL v4 / isolated `runtime-guard` CI matrix, and AS-IS/TO-BE BPMN 2.0 architecture docs (`docs/architecture/`) |
| 1.2.1 | 1152 | Strict policy loading, scan status and coverage enforcement, v2 certification checks, MCP HTTP resource limits, optional strict event validation and async Python tool support. See [release notes](docs/releases/1.2.1.md) for distribution details. |
| 1.2.2 | 1175 | MCP stdio and SSE masking for decoded JSON, CR and BOM handling, opt-in HTTP tool result masking and scan status checks. See [release notes](docs/releases/1.2.2.md). |
| 1.2.3 | 1183 | Guard HTTP result counters, reuse of original CLI filter patterns and 63 tests linked to 21 BPMN controls. See [release notes](docs/releases/1.2.3.md). |
| 1.2.4 | 1273 | Trusted-key DSSE verification (`verify_with_keys`, fail-closed), Python parser and multi-line tool decorator fixes, adapter coverage gaps (`parser_unsupported`/`parser_failed`), HTTP Guard audit log facts and SARIF default rule severities. See [release notes](docs/releases/1.2.4.md). |
| 1.3.0 | 1335 | CLI DSSE `verify`, `guard eval\|stdio\|http`, uniform `--format json` (`verify`/`list-suppressions`/`fix`/`doctor`), `init --egress`, `suppress --scan-root`, `autofixable` metadata, `ScanRequest`/`ScanOutcome` facade with single-pass baseline and `--coverage-report`, bounded `WorkspaceSnapshot`/`SyntaxTreeCache`, single-pass `RegexSet`/`Cow` redaction, rotation-safe `AuditSink`, unified `net_policy` SSRF + RFC 9110 egress hardening, VS Code/Python SDK parity, and 36-control BPMN CI traceability. See [release notes](docs/releases/1.3.0.md). |
| 1.3.1 | 1350 | Security and parity patch release: `--trusted-key` inline 64-hex precedence, MCP audit log redaction (`tool_name`/`method`/`path` segments with two-pass percent-decoding & `%2F` subsegments/`session_id` + `512`/`1024`-byte caps), Python `@shield` JSON-safe structured redaction (duplicate keys, strict `1e400` JSON preservation, dict/JSON key collision disambiguation, `RecursionError`, linear JWT/PEM, fallback edge cases) + linear-time boundary/encoded/IPv6-NAT64/wildcard-DNS SSRF parity + UTF-8 subprocess decoding, GPT Actions multi-OpenAPI structural coverage (Swagger 2.0 & OpenAPI 3.x), `--coverage-report`/`--status-file` symlink-aware collision guard, `fix --baseline --scan-root`, JSON `owasp_mcp` (incl. `--experimental-risk`) & SARIF `autofixable`, byte-bounded HTTP audit writer (`256` / `1 MiB`, write-ordered telemetry & bounded `Drop` drain), VS Code in-flight open/reopen revalidation + `minimatch` lockfile audit fix, tag-gated `!cancelled()` PyPI workflow with `macos_universal2` fallback, and `v1.3.0` CI SemVer baseline. See [release notes](docs/releases/1.3.1.md). |
| 1.3.2 | 1384 | Wave A security hardening patch release: raw-before-redact Runtime Guard & full-`arguments` SSRF inspection (redacted evidence only), Rust `net_policy` & Python `@shield` SSRF alignment (legacy IPv4, WHATWG whitespace/scheme & UTS #46 dot/ignorable normalization), `SHIELD-033` word-bounded multi-family detection & all-secrets JSON/description snippet redaction, symlink-safe atomic `init`/`quickstart`/`ci install`, VS Code `binaryPath` `scope: "machine"`, PEP 701 f/t-string (`:format_spec`, `:=` sign-align, `\{`, linear `O(k)` in-place nested calls), standalone `\r`/CRLF, comment/docstring/backslash-string/compound-expression Python parser & sanitizer hardening, Tree-sitter AST function-scoped `SHIELD-020` guard (`--no-default-features` gated) & `cross_file` production-only homonymy guard, HTTP `408`/`400` transport rejection audit events, decoupled Open VSX publish job, and `v1.3.1` CI SemVer baseline. See [release notes](docs/releases/1.3.2.md). |
| 1.4.0 | 1417 | Waves A.2, B, and C architecture & release-governance release: shared cross-language conformance corpus (`tests/fixtures/conformance/`), canonical Draft 2020-12 JSON Schemas (`schemas/scan-report.schema.json`, `schemas/scan-status-v1.schema.json`) with fail-closed `agentshield.scan()` and `vscode/src/types.ts` parity, `ScanContext` + declarative `FrameworkSpec` + `src/adapter/mcp_config.rs`, `AnalysisIndex` (`src/analysis/index.rs`) + `os.path.realpath` confinement tightening, single-pass `RegexSet` text rules & non-destructive overlap dominance, Tokio-free `BoundedAuditWriter` (`src/runtime/audit_sink.rs`) & pre-compiled `CompiledPolicy`, unified `ReportModel` (`src/output/model.rs`), zero production module SCCs (`src/fix/support.rs`), SemVer-safe `#[non_exhaustive] PolicyBinding`, stdio 1 MiB cap + duplicate JSON key rejection + nested redaction + `/metrics` audit counters + egress & shell/Python coverage hardening, multi-root VS Code scanning with coverage-gap surfacing, reusable `.github/workflows/quality-gate.yml` + testable `scripts/action/` helpers + `.github/scripts/verify-release-channels.sh`, OMG BPMN 2.0.2 XSD + 19-mutant CI validation, and `docs/decisions/ADR-001-structured-mcp-results.md`. See [release notes](docs/releases/1.4.0.md). |
