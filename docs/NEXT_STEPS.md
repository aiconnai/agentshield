# AgentShield roadmap

[v1.4.0](releases/1.4.0.md) is prepared on `main` for release tagging (completing Waves A.2, B, and C from the 2027-01-01 architecture audit). [v1.3.2](releases/1.3.2.md) remains the latest published fallback across GitHub Releases, GHCR (`ghcr.io/aiconnai/agentshield:1.3.2`), PyPI (`aiconnai-agentshield==1.3.2`), `crates.io` (`agent-shield 1.3.2`), VS Code Marketplace (`aiconnai-vs.agentshield 1.3.2`), Homebrew (`aiconnai/tap`), universal installers, and GitHub Action pins until `v1.4.0` publication finishes. See the [changelog](../CHANGELOG.md) for shipped work and the [release checklist](RELEASE_CHECKLIST.md) for distribution steps.

## Recently shipped

### Wave C contract schemas, quality gate, and BPMN 2.0.2 CI (`#132`)

Prepared for [v1.4.0](releases/1.4.0.md): canonical JSON Schemas
(`schemas/scan-report.schema.json` and `schemas/scan-status-v1.schema.json`)
enforced fail-closed in `agentshield.scan()` and cross-checked in Rust, Python,
and VS Code conformance tests; multi-root VS Code workspace scanning with
explicit coverage-gap reporting; a single reusable
`.github/workflows/quality-gate.yml` invoked before tag publication across
GitHub Release, GHCR, PyPI, and VS Code workflows; testable Action Python
helpers under `scripts/action/`; automated (5-channel) vs manual (2-channel)
release verification in `.github/scripts/verify-release-channels.sh`; OMG
BPMN 2.0.2 XSD + 19-mutant validation in CI; and
[ADR-001](decisions/ADR-001-structured-mcp-results.md) resolving the structured
MCP result contract (retaining the fail-closed text-only boundary default in
`v1.x`, backed by `tests/guard_structured_results.rs`).

### Wave B architectural consolidation (`#131`)

Prepared for [v1.4.0](releases/1.4.0.md): shared `ScanContext` with a single
`Arc<CheckedDir>`, declarative `FrameworkSpec` across the 6 framework adapters,
unified `emit_mcp_server_surface` config handling, `AnalysisIndex` with
tri-state `SymbolResolution`, `os.path.realpath` confinement tightening,
single-pass `RegexSet` text rules, non-destructive overlap dominance compatible
with fingerprint scheme v2, Tokio-free `BoundedAuditWriter`, pre-compiled
egress `CompiledPolicy`, unified `ReportModel`, zero file-level production
SCCs, and SemVer-safe `#[non_exhaustive] PolicyBinding`.

### Wave A.2 conformance corpus & P1 hardening (`#129`)

Prepared for [v1.4.0](releases/1.4.0.md): shared cross-language conformance
corpus under `tests/fixtures/conformance/` verified in lockstep across Rust,
Python, and VS Code (`ssrf_vectors.json`, `redaction_vectors.json`,
`report_contract_vectors.json`, plus GCP `metadata.goog`), stdio 1 MiB line
cap, unconditional duplicate JSON key rejection, nested transport redaction,
HTTP Guard `/metrics` audit counters, egress `merge_override`/wildcard/userinfo
hardening, Hermes YAML and Python/Shell `Partial` coverage (including POSIX
command substitution and heredoc truncation tracking), `quickstart
--trust-target-config`, `discover` User-scope priority, `O(n)` `fix` diff
trimming, fail-closed `PolicyVerdict.from_dict`, `@shield` exception redaction,
VS Code transient-error diagnostic preservation, and `action.yml`
`trust-target-config` + `RUNNER_TEMP` downloads.

### Wave A security hardening (`v1.3.2`)

Shipped in [v1.3.2](releases/1.3.2.md) after the 2027-01-01 multi-model
architecture audit and five rounds of independent read-only review:
raw-before-redact Runtime Guard & full-`arguments` SSRF inspection, Rust
`net_policy` / Python `@shield` SSRF alignment (legacy IPv4, WHATWG whitespace/
scheme, and UTS #46 dot/ignorable normalization), `SHIELD-033` multi-family
all-secrets redaction, symlink-safe atomic `init`/`quickstart`/`ci install`,
VS Code `binaryPath` `scope: "machine"`, PEP 701 f/t-string & Python sanitizer
hardening, Tree-sitter AST function-scoped `SHIELD-020` & production-only
`cross_file` homonymy guards, HTTP `408`/`400` transport rejection audit events,
and decoupled Open VSX publishing.

### Verify attestations from the CLI

[Issue #125](https://github.com/aiconnai/agentshield/issues/125) shipped as
`agentshield verify` in `src/bin/cli/reporting.rs` with CLI integration tests
covering signature verification, trusted keys, and source re-verification.

## Proposals awaiting issue triage

The following items have no open issue yet and are not release commitments.
Check [open issues](https://github.com/aiconnai/agentshield/issues) before starting work.

### P1 · Verify Copilot Chat compatibility

The [live matrix](RUNTIME_GUARD.md#live-pilot-compatibility-matrix) lacks a
Copilot Chat result. This requires an interactive live client session and
cannot be automated or backfilled in CI. Record a row only after both opt-in
and default modes complete two calls in the same session with exact result
reuse. Document client versions and keep incomplete runs out of the verified
matrix.
