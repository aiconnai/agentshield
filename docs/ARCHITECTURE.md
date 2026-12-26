# Architecture

AgentShield is an offline static scanner for AI agent extensions, with an
optional runtime guard. This document maps responsibilities to modules. It names
directories and entry points rather than every source file.

## Scan pipeline

```text
CLI / Library API
  -> policy resolution (config and trust boundary)
  -> adapters (discover files, parse, cross-file sanitization, build IR)
  -> interprocedural enrichment
  -> rule engine (built-in, contextual, and custom rules)
  -> policy (ignores, overrides, suppressions, verdict)
  -> output (console, JSON, SARIF, HTML)
```

The [Rust API](RUST_API.md) routes scan requests through `ScanRequest::run`. The orchestration lives in `src/lib.rs`. The CLI in `src/bin/cli.rs` and
`src/bin/cli/` adds baselines, scan status, attestation, and reporting.

## Responsibilities

| Responsibility | Location | Notes |
|----------------|----------|-------|
| Framework detection and loading | `src/adapter/` | Turns a project into `ScanTarget` values. |
| Language parsing | `src/parser/` | Python, TypeScript/JavaScript, shell, and JSON Schema. |
| Intermediate representation | `src/ir/` | The contract between adapters and detectors. |
| Static analysis | `src/analysis/` | Cross-file, interprocedural, and composite value flow. |
| Detection | `src/rules/` | Rule engine, 37 built-in rules, custom rules, fingerprints. |
| Policy and trust | `src/config/`, `src/rules/policy.rs`, `src/baseline.rs` | Configuration, suppressions, baselines. |
| Coverage accounting | `src/coverage.rs` | What was read, parsed, skipped, or left unanalyzed. |
| Reports | `src/output/`, `src/risk/` | Formatters and the opt-in experimental risk index. |
| Attestation | `src/certify/` | DSSE envelopes and verification. |
| Remediation | `src/fix/` | Deterministic auto-fixes. |
| Client discovery | `src/discovery/` | Allowlisted local client configuration reads. |
| Egress control | `src/egress/` | Egress policy and forward proxy. |
| Runtime guard | `src/runtime/` | Event evaluation, MCP proxies, redaction. |
| User guidance | `src/ux/`, `src/doctor.rs` | Explain output, CI setup, diagnostics. |

## Adapters

The `Adapter` trait is defined in `src/adapter/mod.rs`. There are 11 adapter
families: MCP, OpenClaw, Hermes Agent, CrewAI, LangChain/LangGraph, GPT Actions,
Cursor Rules, Vercel AI SDK, AutoGen, LlamaIndex, and Semantic Kernel. Every
matching adapter runs, so one repository can produce several targets.

Shared loading logic lives in `src/adapter/pipeline.rs`, bounded tree walking in
`src/adapter/walk.rs`, and framework-registered handler detection in
`src/adapter/entry_points/`.

## Parsers

Parsers in `src/parser/` produce a `ParsedFile`: commands, file and network
operations, environment access, dynamic execution, function definitions, call
sites, and sanitized variables. TypeScript uses tree-sitter when the
`typescript` feature is enabled and a regex fallback otherwise.

## Intermediate representation

`ScanTarget` (`src/ir/mod.rs`) has five surfaces: tool, execution, data,
dependency, and provenance. `ArgumentSource` records where an argument came from
(literal, parameter, environment variable, interpolation, unknown, or
sanitized). Detectors call `is_tainted()`, which is false only for literal and
sanitized values.

## Analysis

- `src/analysis/cross_file/` downgrades a parameter to sanitized only when every
  discovered call site passes a safe value. It looks one caller level deep.
  Exported functions without call sites and registered tool handlers stay
  tainted.
- `src/analysis/interprocedural/` propagates taint through the call graph before
  detectors run.
- `src/analysis/composite_flow/` builds value-flow candidates for contextual
  rules such as read-then-send chains.

## Rules and policy

Target-only rules implement `Detector` in `src/rules/mod.rs`. Rules that need
analysis results outside the public IR are contextual detectors. Both kinds are
registered in `src/rules/builtin/mod.rs`. Detectors read their inputs from the
analysis pipeline and do not access the filesystem.

Policy is separate from detection. Detectors run first; policy then applies
ignores, severity overrides, and suppressions, and compares the result with the
`fail_on` threshold. A scan target's own configuration is applied only under the
trust rule in `src/config/trust.rs`.

## Outputs and errors

Formatters live in `src/output/`. Finding fingerprints are computed over the
complete finding set before policy filtering.

`ShieldError` (`src/error.rs`) is the library error type. CLI exit codes are `0`
for pass, `1` for findings above the threshold, `2` for scan errors, and `3` when
the runtime guard blocks or fails closed.

## Runtime guard

The runtime guard is experimental and feature-gated. It must reuse the static
policy vocabulary, redact sensitive values before logging, and leave the scanner
output contracts unchanged unless they are explicitly versioned. See
[RUNTIME_GUARD.md](RUNTIME_GUARD.md) and [EGRESS.md](EGRESS.md).

## Extension points

- **Framework:** implement `Adapter` in `src/adapter/` and register it in
  `src/adapter/mod.rs`. Detectors should not need changes.
- **Parser:** implement it under `src/parser/`, feature-gate any grammar in
  `Cargo.toml`, and emit `ParsedFile`.
- **Rule:** implement it under `src/rules/builtin/` and register it in
  `src/rules/builtin/mod.rs`.
- **Output format:** add it under `src/output/` and to `OutputFormat`.

## Related documents

- [Rules](RULES.md)
- [Benchmarks](benchmarks.md)
- [BPMN process model](architecture/agentshield-v1.2.4-processes.bpmn)
  (main after v1.2.4) · [Diagram guide](architecture/agentshield-v1.2.4-bpmn-guide.md)
