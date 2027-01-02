# Changelog

All notable changes to AgentShield will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.4.0] - 2027-01-02

### Added

- Canonical Draft 2020-12 JSON Schemas (`schemas/scan-report.schema.json` and `schemas/scan-status-v1.schema.json`), enforced fail-closed in `agentshield.scan()` (validating `scan-status-v1`, `verdict.pass == (exit_code == 0)`, `effective_findings`, `summary.total`, and `finding_count` consistency) and parity-tested across Rust (`tests/conformance_corpus.rs`), Python (`python/tests/test_conformance_corpus.py`), and VS Code (`vscode/src/test/conformance.test.ts` + `vscode/src/types.ts`).
- Shared cross-language conformance corpus under `tests/fixtures/conformance/` (`ssrf_vectors.json`, `redaction_vectors.json`, `report_contract_vectors.json`) plus GCP `metadata.goog` SSRF parity across Rust `net_policy` and Python `@shield`.
- Reusable `.github/workflows/quality-gate.yml` (`workflow_call`) invoked ahead of tag publication in `release.yml`, `docker.yml`, `python.yml`, and `vscode.yml`, testable Action Python helpers under `scripts/action/`, `.github/scripts/verify-release-channels.sh` separating automated (5) vs manual (2: `crates.io`, Homebrew) release channels, and `trust-target-config` input in `action.yml`.
- Official OMG BPMN 2.0.2 XSD validation + 19-mutant negative guard suite (`docs/architecture/audit-2027-01-01/validate_bpmn_202.py --test-mutants` with vendored `xsd/BPMN20.xsd`) running in CI.
- Multi-root VS Code workspace scanning with per-folder coverage-gap surfacing in the Output channel and status bar tooltip.
- SemVer-safe `#[non_exhaustive] PolicyBinding` with `DsseEnvelope::new_with_policy_binding` / `decode_policy_binding`, `quickstart --trust-target-config`, HTTP Guard `/metrics` `audit_degraded` / `audit_write_failures` counters, and [ADR-001](docs/decisions/ADR-001-structured-mcp-results.md) formalizing the `v1.x` fail-closed text-only HTTP result redaction contract.

### Changed

- Consolidated adapter scanning onto shared `ScanContext` (single `Arc<CheckedDir>`), declarative `FrameworkSpec` across 6 framework adapters, and unified `emit_mcp_server_surface` (`src/adapter/mcp_config.rs`).
- Added `AnalysisIndex` with tri-state `SymbolResolution` (`src/analysis/index.rs`), compiled line-scanning text rules onto `RegexSet` (`src/rules/builtin/source_scan.rs`), and switched overlap dominance to non-destructive evaluation (promoting shadowed findings on explicit `ignore_rules` while leaving fingerprint suppression, baseline filtering, and scheme-v2 fingerprints unchanged).
- Tightened `os.path.realpath` / `realpath` from unconditional sanitizers to `UNCONFINED_CANONICALIZER_NAMES` requiring a path confinement check.
- Consolidated the Tokio-free 256-entry / 1 MiB `BoundedAuditWriter` in `src/runtime/audit_sink.rs` for both stdio and HTTP MCP proxies, pre-compiled egress `CompiledPolicy` at `EgressProxy` startup, unified JSON/SARIF/HTML/Console rendering through `ReportModel` (`src/output/model.rs`), and eliminated the `fix` ↔ `rules::finding` cycle via `src/fix/support.rs` (`0` production module SCCs).
- Replaced `fix` unified diff tail loop with `O(n)` prefix/suffix trimming, delegated `action.yml` scan classification and PR summary rendering to `scripts/action/`, scoped `contents: write` to `Create Release` in `release.yml`, and pinned `ovsx@1.5.1` in `vscode.yml`.

### Security

- Enforced a fail-closed 1 MiB per-line cap on stdio MCP `pump_server_output` and unconditional duplicate JSON object key rejection across MCP stdio, HTTP proxy, and `guard eval`.
- Propagated secret-key context through nested arrays/objects in transport redaction (preserving JSON Schema property objects and `null`/`bool` scalars, adding `DB_PASSWORD`/`_PASSWORD` prefixes), redacted secrets in exceptions raised through Python `@shield`, made `PolicyVerdict.from_dict` fail-closed when `pass` is omitted, and moved `action.yml` binary archive downloads into `RUNNER_TEMP`.
- Hardened egress policies: preserve base `[audit]` config under `merge_override`, emit `deny = ["*"]` on empty inference, reject inert wildcards in `domains`/`per_domain`, and strip URL userinfo/query/fragment in `extract_domain`.

### Fixed

- Recorded `Parsed`/`Failed` coverage for Hermes YAML (including flow-style) and `Partial` coverage on Python/Shell parser limits, tracking POSIX command substitutions and heredocs in the shell truncation check.
- Deduplicated `suppress --scan-root` in target TOML, prioritized User-scope entries and pre-validated explicit `--root` paths in `discover`, rejected partial npm semver ranges as non-autofixable, narrowed `SHIELD-033` Bearer RFC/OAuth prose false positives, handled `{{` nested dict literals in Python `:format_spec`, removed temporary `Vec<char>` allocation in `calls.rs::code_parens`, and preserved prior VS Code diagnostics on transient scan/parse errors.

## [1.3.2] - 2027-01-01

### Security

- Runtime Guard (`evaluate_runtime_event`) now inspects raw `url`, `command`, and nested `arguments` (values and keys) for cloud metadata SSRF **before** redaction while constructing SSRF finding evidence strictly from redacted output, preventing Basic Auth / secret-key redaction from downgrading `Block` to `Warn` without leaking raw secrets; `tool_call_to_event` no longer lets a benign top-level `url` mask metadata endpoints hidden in sibling or nested MCP `arguments`.
- Shared `net_policy` and Python SDK `@shield(block_ssrf=True)` SSRF classifiers now align across trailing root dots (`169.254.169.254.`), empty ports (`169.254.169.254:`), malformed single-slash (`http:/...`), slashless (`http:2852039166/`), backslash (`http:\\...`), and scheme-relative (`//...`) URLs, WHATWG tab/CR/LF stripping, trailing control chars, UTS #46 ideographic dots (`U+3002`, `U+FF61`, `U+FF0E`) and default-ignorable code points (`U+00AD`, `U+200B`–`U+200D`, etc.), shell separators (`|`, `&`), two-pass percent-decoding, wildcard metadata DNS (`169.254.169.254.nip.io`), and WHATWG/`inet_aton` integer/hex/octal IPv4 spellings (with leading zeros) while preserving standalone free-text numbers (`created_at=1684301000`, `order_id=2852039166`) and comments and keeping egress dotted numeric wildcard suffixes (`*.169.254`) intact.
- `SHIELD-033` (`sensitive_schema_reflection`) now detects and masks all matched hardcoded secrets per tool description/input-schema snippet across case-sensitive word-bounded token families (adding `sk-ant-`/`sk-proj-`/`sk-svcacct-`, `sk_live_`/`sk_test_`, `gh[ousr]_`/`github_pat_`, `xox[abprs]-`, `AIza`, digit-bearing `Bearer`, and 3-part JWT signatures alongside `sk-`/`ghp_`/`AKIA`/`eyJ`), which may report new High-severity findings for those newly covered families. Scheme-v2 fingerprints remain unchanged for single-secret findings whose matched span did not change (including `ghp_`, `AKIA`, plain `sk-`, and `Bearer ghp_...`), whereas findings whose redacted span changed (multi-secret snippets with `>= 2` secrets and 3-part JWTs whose signature is now masked) receive an updated fingerprint because the redacted snippet enters `IdentityKey`.
- `agentshield init`, `quickstart`, and `ci install` now use `OpenOptions::create_new(true)` without `--force` (inheriting process `umask`) and `symlink_metadata` + atomic `NamedTempFile` `persist` with `--force` (preserving regular file permissions or `0o644` when replacing symlinks) so symlinks at the final path component are never followed.
- VS Code setting `agentshield.binaryPath` now declares `"scope": "machine"` so untrusted or shared workspace settings cannot override the scanner binary path.

### Fixed

- Python sanitizer collection, call scanning, and MCP Python decorator extraction now mask comments, docstrings, and string literals before recording sanitizer assignments or containment checks, normalize Python universal newlines (`\r\n` and standalone `\r`), track PEP 701 nested quotes, `\{` literal backslashes, and `:format_spec` tails (`f"{addr:#x}"`, `f"{n:=#10x}"`, `f"{dt:%d %b '%y}"`) inside f/t-string `{...}` expressions (`f"{""""""}"`, `f"{"#"}"`), preserve linear `O(k)` in-place sibling call scanning in `calls.rs`, keep `t"""..."""` (Python 3.14) and `f"""..."""` inspectable with synchronized function scopes across LF/CRLF backslash-continued quotes (`'a\\\n"""'`), and accept pure sanitized references (including literal-argument methods such as `safe.with_suffix(".json")`) while keeping compound expressions (`safe[:0] + user_path`) tainted.
- `SHIELD-020` (`composite_flow`) containment checks now inspect the Tree-sitter AST scoped to the enclosing function body (skipping nested functions/closures, comments, strings, and regex literals, with proper `--no-default-features` test gating), and `cross_file` sanitization conservatively refuses to downgrade ambiguous homonymous production functions (ignoring test-file mocks).
- HTTP Guard audit logging now also records `rejected_body_timeout` (`408`) and `rejected_incomplete_body` (`400`) transport rejections alongside `413`/`417`.
- VS Code release workflow (`.github/workflows/vscode.yml`) now decouples Open VSX publishing from the Visual Studio Marketplace job so an Open VSX failure never blocks VS Marketplace releases; CI SemVer checks now also compare against `v1.3.1`.

## [1.3.1] - 2026-12-29

### Security

- `agentshield verify --trusted-key` now unconditionally decodes exact 64-character hexadecimal values inline before consulting the filesystem so an untrusted file in the working directory can never shadow a pinned Ed25519 public key (prefix a 64-hex filename with `./` to load it from disk).
- MCP proxy audit logs (`stdio` and `http`) now redact secret patterns in `tool_name`, `session_id`, `method`, and individual HTTP `path` segments (raw, single/double percent-decoded, and `%2F`-delimited subsegments), scrub URL query parameter values, and cap audit field lengths (`512` bytes / `1024` bytes for `path`) before writing JSONL records.
- Python SDK `@shield(redact_secrets=True)` now parses structured JSON strings safely (preserving valid strict JSON including out-of-range floats like `1e400`, handling duplicate keys and `RecursionError`, redacting secrets inside dict/JSON keys with deterministic collision disambiguation, and leaving benign `null`/`bool` values intact), propagates secret-key context through nested containers and numeric scalars (with context-aware cycle/sharing memoization), uses linear-time JWT/PEM matching, preserves keys and quotes in regex fallbacks (including escaped quotes, trailing backslashes inside quotes, and unquoted tokens starting with `none-`/`true-`/`{`/`[` or containing `[`), and ports Rust's standalone 40-character AWS secret access key value heuristic.

### Fixed

- GPT Actions adapter now detects any in-scope OpenAPI filename (`openapi.*`, `swagger.*`), validates top-level document structure (`openapi` string or `swagger` string/`2.0` version + object `paths`, `webhooks`, or `components` section), and records coverage (`Parsed` / `Failed`) for every OpenAPI spec and extension-matched OpenAI tool manifest rather than stopping at the first OpenAPI match, preventing secondary or malformed specs (including `null`, `{}`, or `{"openapi": null, "paths": []}`) from passing `--require-complete-coverage` or `certify`.
- `agentshield scan --coverage-report` pre-write destination collision checks now include `--status-file` and resolve dangling symlink targets before scanning, failing cleanly before creating any file when destinations collide.
- `agentshield fix` now accepts `--scan-root` without requiring `--fingerprint` (and fails closed if passed with a directory target) so single-file `--baseline` runs on nested files match workspace-rooted v2 fingerprints.
- JSON scan output (`agentshield scan --format json`, including `--experimental-risk`) now emits additive `owasp_mcp` rule mappings so Python SDK `Finding.owasp_mcp` populates reliably across built-in and custom rules.
- SARIF result `properties` now include `autofixable`, and the GitHub Action PR comment Quick Fix banner uses finding-level `autofixable` metadata (falling back to rule IDs only on older CLIs).
- HTTP Guard audit logging now uses a dedicated bounded-queue writer thread (`256` entries / `1 MiB` aggregate byte cap) with bounded wait, zero-wait degradation while stalled (preserving degraded state and async error accounting until a genuine write succeeds), and bounded drain on `Drop` so hung disk I/O never blocks forwarding, saturates the 64-connection pool, hangs shutdown, or retains unbounded memory.
- Python SDK `@shield(block_ssrf=True)` now uses a linear-time embedded-URL scanner combined with host/IP classification (handling trailing dots, empty ports, scheme-relative `//` URLs, malformed single-slash schemes, nested IPv6 NAT64 URLs, wildcard metadata DNS such as `169.254.169.254.nip.io`, and percent-encoded inputs) and boundary-aware endpoint matching to eliminate false positives (`168.63.129.160`, `metadata.google.example.com`) and ReDoS; `agentshield.scan()` now passes explicit `encoding="utf-8"` to `subprocess.run`.
- VS Code extension now schedules a consolidated revalidation scan when a clean document is opened (or cleanly reopened after an invalidating edit) while an earlier scan is already in flight, resolves `minimatch` advisories in `vscode/package-lock.json`, and documents minimum CLI `v1.3.0+` (`v1.3.1+` recommended) for suppression and workspace fixes.
- PyPI workflow (`.github/workflows/python.yml`) now enforces tag-only publication with `check-release-invariants.sh` before builds, uses `!cancelled()` so cancelled runs never publish, and adds an opt-in `macos_universal2` dispatch fallback (with `lipo -archs` and `codesign --verify` checks) when hosted Apple Silicon runners are unavailable; CI SemVer checks now compare against both `v1.2.4` and `v1.3.0`.

## [1.3.0] - 2026-12-29

### Added

- `agentshield verify <ENVELOPE|-> --trusted-key <FILE|HEX>... [--source <DIR> [--config <PATH>] [--rules-dir <PATH>] [--ignore-tests] [--trust-target-config]] [--format <console|json>]` verifies DSSE attestation envelopes against trusted Ed25519 public keys from the CLI, preserving fail-closed malformed-signature rejection. Exits `0` when verified, `1` on verification failure, and `2` on input, configuration, IO, JSON, or coverage errors. Legacy `v1` attestations are accepted for signature-only verification with a `stderr` warning and rejected with `--source`.
- `agentshield certify --sign-key` now prints `Public key (hex): <64-hex>` to `stderr`, keeping `stdout` JSON output intact.
- `DsseEnvelope::verify_with_keys_detailed` distinguishes rejected envelopes (exit code `1`) from input errors (exit code `2`) without extending the exhaustive `ShieldError` enum.
- Stable Rust scan facade `ScanRequest` / `ScanOutcome` (with `.baseline(...)`, `.require_complete_coverage(...)`, `apply_baseline`, `status`, `coverage_report`, `ensure_complete_coverage`, `rule_metadata`, `ScanStatus`, `ScanStatusOutcome`, and `CoverageReport`).
- `agentshield scan --coverage-report <PATH>` writes full parser inventory and coverage gaps (`scan-coverage-v1`) with pre-write destination collision/alias checks.
- Explicit runtime guard subcommands `agentshield guard eval`, `agentshield guard stdio` (now supporting `--audit-log`), and `agentshield guard http`, while keeping legacy top-level flags hidden and backward-compatible.
- Uniform `--format <console|json>` output across `verify`, `list-suppressions` (full untruncated fingerprints and reasons), `fix`, and `doctor` (`--json` retained as a hidden alias), plus `agentshield init --egress` to emit a starter `agentshield.egress.toml`.
- `agentshield suppress` now accepts `--scan-root`, `--rules-dir`, and `--ignore-tests` so policies stored outside the workspace root validate against the same scan settings.
- Additive `autofixable` flag in scan JSON findings and `list-rules --format json`, backed by `Finding::is_autofixable()`, `RuleMetadata::is_autofixable()`, and `is_rule_autofixable()`.
- Python SDK: `NoAdapterError` (subclass of `AgentShieldExecutionError`) via `--status-file`, cached `find_agentshield_bin()`, and `fingerprint`, `cwe_id`, `owasp_mcp`, `autofixable`, and `coverage` fields on `Finding` / `ScanReport`.
- Interactive 31-diagram OMG BPMN 2.0.2 viewer (`docs/architecture/`) with automated desktop/mobile navigation tests and 36-control traceability enforcement in CI.

### Changed

- Shared `WorkspaceSnapshot` (including `parsed_cache`) and `SyntaxTreeCache` (with explicit input-byte and entry budgets excluding expanded IR) share walks, reads, and TypeScript syntax trees across compatible adapters, `composite_flow`, and `interprocedural` analysis.
- Single-pass `RegexSet` prefilter + zero-alloc `Cow::Borrowed` fast path in `P_Redaction`, zero-alloc JSON secret-key classifier, single-pass `mcp_proxy::decide_with_audit`, rotation-safe persistent `AuditSink` with non-blocking HTTP audit writes, target address caching, and queued `tokio::sync::Semaphore(16)` DNS admission in `http_transport`.
- Unified policy flags via `ScanPolicyArgs` across `scan`, `fix`, `certify`, and `verify --source`; `fix` now accepts `--config`, `--rules-dir`, `--ignore-tests`, `--baseline`, and `--trust-target-config` without requiring `--fingerprint`, and scopes local rules (`SHIELD-009`/`SHIELD-016`) to the target file while preserving `scan_root` v2 fingerprints.
- Eliminated duplicate policy evaluation and duplicate expired-suppression warnings when running `scan --baseline`, skipped redundant `SHIELD-002` `credential_paths` re-parses and empty-tool `composite_flow` builds, replaced dynamic regex compilation in `has_containment_check`, and removed the unused `ignore` dependency.
- Streamlined CI workflows (consolidated scan + coverage regression and feature-matrix checks, native `ubuntu-24.04-arm` release builds, `--locked` in `action-e2e.yml`) and gated Action Quick Fix guidance on fixable findings.

### Fixed

- `doctor` now resolves effective settings through `ResolvedPolicy::resolve` so untrusted target configs are not displayed as active.
- SARIF rendering now retains loaded custom rule metadata (`defaultConfiguration.level`, descriptions, OWASP MCP relationships) without reconstructing `RuleEngine::new()`.
- All 11 adapters now record out-of-language/unsupported code files as `parser_unsupported` and malformed `openapi.*` / `tools.json` manifests as `parser_failed`.
- HTTP Guard audit logs now record `-32003` (`http_result_withheld`), `http_result_masked`, and `413`/`417` rejections; stdio proxy idle child supervision reduces idle polling overhead by 95%.
- VS Code extension now distinguishes `no_adapter` via `--status-file` (showing `$(info)` instead of `$(error)`), caches `--version` per binary, honors `agentshield.configPath` in `runSuppress`, reconciles locationless findings (`SHIELD-008`) between Problems and status bar counts, and revalidates unbound diagnostics on `onDidOpenTextDocument`.

### Security

- Unified cloud metadata SSRF classification across `SHIELD-013`, runtime guard, MCP proxies, and egress policies via the acyclic `net_policy` leaf module, closing evasions using Azure WireServer (`168.63.129.16`), AWS IPv6 (`fd00:ec2::254`), IPv4-mapped/NAT64/6to4/IPv4-compatible IPv6 forms, and fullwidth IDNA digits.
- Upgraded Python `@shield` decorator to recursively inspect and redact `dict`, `list`, `tuple`, and `set` values with `ipaddress` SSRF parity and all 12 secret families.
- Hardened `EgressProxy` with RFC 9110 hop-by-hop and dynamic `Connection:` token stripping, error-response body draining to prevent `TCP RST`, and deduplicated audit outage reporting.

## [1.2.4] - 2026-12-13

### Added

- `DsseEnvelope::verify_with_keys` verifies a certification envelope against trusted Ed25519 public keys. It ignores well-formed signatures from other keys, rejects unsigned envelopes and malformed signature entries (fail-closed), and treats `keyid` as an unauthenticated hint, as DSSE specifies.

### Fixed

- SHIELD-030 reads the docstring of a Python tool as its description when the decorator has no `description=`, as FastMCP does. Prompt injection in a tool docstring was previously not reported. An explicit description still takes precedence.
- A list or tuple of string literals passed to `subprocess.run`, `call`, `check_call`, `check_output` or `Popen` is classified as a literal command, so `subprocess.run(["git", "status"])` no longer raises a Critical SHIELD-001. A list with any non-literal element stays tainted.
- The Python parser reads the full arguments of a call whose first argument contains a nested call or a `)` inside a string. `open(os.path.expanduser(path), "a")` was recorded as a read because the mode argument was cut off.
- The Python parser records a call nested in the arguments of another call on the same line, once. `str(subprocess.run(user, shell=True))` raised no SHIELD-001 because only the outer call was read. Call text inside a string literal is still not a call, and calls more than 16 parentheses deep are not read.
- Python tools whose decorator spreads its arguments over several lines (`@mcp.tool(\n    name="x",\n)`) are extracted, so SHIELD-030 checks their `description=` or, without one, their docstring. These tools were previously dropped.
- GitPython calls such as `repo.git.log(...)` are classified on their full arguments, so `repo.git.log("--format=(%h)")` no longer raises SHIELD-001 because the literal was cut at its `)`.
- OpenClaw, Hermes Agent and Cursor Rules record the code files they do not analyze as `parser_unsupported` coverage gaps, following the MCP adapter's policy, so `--require-complete-coverage` and `certify` no longer pass a skill whose scripts were never read. A file that another adapter analyzes is not a gap.
- Cursor Rules records a `.cursor/mcp.json` that is not valid JSON as a `parser_failed` gap instead of dropping its servers silently.
- Vercel AI SDK detection requires an `ai` or `@ai-sdk/*` dependency in `package.json`. A `package.json` that only mentions `"ai"`, for example in `keywords`, no longer selects the adapter.
- The HTTP Guard audit log records `rule_id` and `tool_name` for blocked `tools/call` requests and `tool_name` for forwarded ones. Forwarded `warn` verdicts are recorded as `allowed_warned`. Failures to open or write the log are reported on stderr once per outage instead of being dropped, and the proxy keeps serving.
- Attestations record the release version as `rules_version` instead of a fixed `"v0.5"`.
- SARIF rules take `defaultConfiguration.level` from the rule's default severity instead of from its first finding. Each result keeps its own level.

### Security

- `DsseEnvelope::verify` and `verify_detailed` only check each signature against the key named by its own `keyid`, so a payload re-signed with another key passes them. Their docs and [CERTIFICATION.md](docs/CERTIFICATION.md) now say so and point to `verify_with_keys`, which requires a key obtained separately.

## [1.2.3] - 2026-12-12

Completed roadmap issues [#105](https://github.com/aiconnai/agentshield/issues/105),
[#106](https://github.com/aiconnai/agentshield/issues/106),
[#107](https://github.com/aiconnai/agentshield/issues/107),
[#108](https://github.com/aiconnai/agentshield/issues/108) and
[#109](https://github.com/aiconnai/agentshield/issues/109). The
[expanded traceability matrix](docs/architecture/agentshield-v1.2.2-source-map.json)
records the linked tests. Structured rewriting was not enabled.

### Added

- Guard reports three counters at `GET /metrics` for selected HTTP results that it leaves unchanged, masks or withholds. Selection remains opt-in.
- Regression tests cover overlapping Guard sessions with reused request IDs and the limits of text-only masking. The BPMN map now links 21 controls to 63 tests across 17 Cargo targets.
- Local test tools compare labeled detector cases and measure Guard latency and memory on loopback.

### Changed

- `scan --explain` and `quickstart` reuse the original filter patterns when explaining why no adapter matched. They skip a second compilation and preserve filter validation, display order and exit codes.

## [1.2.2] - 2026-12-12

### Added

- The MCP HTTP proxy can mask text results from tools selected by exact name in `[runtime.proxy].redact_http_response_tools`. The default list is empty. If the proxy cannot safely deliver a selected non-SSE result, it returns JSON-RPC error `-32003`. The tool may already have run.
- Regression tests cover scan status persistence, Action outcomes, DSSE verification and two-call HTTP sessions. CI runs the tests linked to the BPMN controls.

### Fixed

- Guard now masks SSE data after an initial UTF-8 BOM and on CR-only lines.
- Pages deployment waits for the artifact from the current workflow run.
- The MCP stdio bridge and SSE stream now mask secrets in decoded JSON text, including assignments after escaped line breaks. Unchanged fields and line endings retain their original bytes.

### Changed

- Renamed the Python distribution to `aiconnai-agentshield` ahead of its first PyPI release. The Python import and CLI remain `agentshield`.
- Manual runs of the Python workflow now build wheels and the source distribution with publishing disabled by default.

## [1.2.1] - 2026-12-10

### Added

- `guard --strict-schema` enables strict validation of runtime event types.
- `scan --require-complete-coverage` lets automation reject scans with unexpected
  coverage gaps. `scan --status-file` supplies a versioned outcome and finding
  count independently of the report format.
- Scan coverage distinguishes artifacts read, code parsed, and partial,
  failed, or unsupported analysis. Rust callers can opt into detailed
  coverage. The end-to-end benchmark covers a mixed Python and TypeScript target.

### Fixed

- Explicit policy files must load successfully. Policy sections that control
  enforcement reject unknown keys. Baseline refresh retains all current findings,
  and suppression listings handle UTF-8.
- Fixing one file confines changes to that file. VS Code Quick Fix selects a
  finding by fingerprint in the scanned document revision. The extension
  reports the CLI version it uses.
- The MCP HTTP proxy validates its destination before listening, preserves the
  upstream authority, and bounds connection and buffering costs.
- Scans enforce the file intake boundary during reads, and v2 certification
  refuses incomplete coverage.
- The dependency scan reads PEP 621 project dependencies and matches locks to
  their ecosystem. SHIELD-002 and SHIELD-036 use value flow to distinguish
  evidence from unrelated calls and formatting.
- Repeated Python framework probes and binding analysis for identical source
  inputs share work within one scan.
- The Action preserves paths as individual arguments and exposes a fresh SARIF
  result per invocation. The Python SDK preserves async tools and redacts
  resolved returns. The wheel workflow verifies installed artifacts before upload.

## [1.2.0] - 2026-12-03

### Added

- **MCP Streamable HTTP Proxy & Client Compatibility (`src/runtime/mcp_proxy_http/`, `tests/mcp_client_compat.rs`, `docs/RUNTIME_GUARD.md`)**: Streamable HTTP (`/mcp`) reverse-proxy support under `agentshield guard --listen --target` with `--allowed-origin` DNS-rebinding checks, `Mcp-Session-Id` validation, SSE `data:` frame secret redaction, JSON-RPC batch inspection, and client compatibility matrix tests.
- **Single-Walk Adapter `FileInventory` & `DoctorReport` Trust Visibility (`src/adapter/inventory.rs`, `src/doctor.rs`, `benches/scan.rs`)**: Cached manifest/lockfile inventory pilot in `McpAdapter` with Criterion benchmark (`mcp_adapter_load`), plus additive `target_config_trusted_by_default` and `target_config_trust_note` fields in `agentshield doctor`.
- **Action Outcome Telemetry & OMG BPMN 2.0 Architecture (`action.yml`, `docs/architecture/`)**: Additive `scan-outcome` and `effective-findings` Action outputs, validated AS-IS BPMN 2.0 diagram/SVG/PNG/guide, and 5 hierarchical TO-BE BPMN 2.0 views with centralized `CONTRACTS.md`.

### Fixed

- **Guard CLI Validation & Action PR Comments (`src/bin/cli.rs`, `action.yml`)**: Explicit `GuardMode` validation rejects incomplete or conflicting `guard` flags with exit code `2`; Action PR comments no longer report false-green passes on non-zero exits, location-less `SHIELD-008` findings, or `strict=false` `NoAdapter` outcomes.
- **Egress Proxy HTTP Framing & Audit Guarantees (`src/egress/proxy.rs`)**: Bounded incremental HTTP head reads (`8 KiB`, `10s` timeout -> `408`/`431`/`400`), `Transfer-Encoding` rejection (`501`), strict `Content-Length <= 10 MiB` (`413`), `Connection: close` rewriting, `CONNECT` IP pinning, and guaranteed `403`/`502` `AuditEntry` records (`outcome`, `http_status`).
- **Explicit `--rules-dir` Contract & Coverage Parity (`src/rules/custom.rs`, `src/adapter/`, `src/parser/python/`)**: Explicit `--rules-dir`, `[rules].custom_dir`, and `agentshield rules --rules-dir` fail closed with `ShieldError::Config` (exit `2`) when missing or malformed; `CursorRules` and `GptActions` align on the `8 MiB` `CoverageRecorder` and `source_files` contract; eliminated Python docstring, `Popen`, and bare `Path` false positives; locked `NoAdapter` precedence ahead of missing `--baseline`.

### Changed

- **Single Policy Resolution, Zero-SCC DAG & CI Hardening (`src/lib.rs`, `src/semantics.rs`, `src/ir/sanitizer_policy.rs`, `.github/workflows/`)**: `scan_with_resolved_policy` eliminates double `.agentshield.toml` reads; extracted leaf heuristics eliminate all production multi-node module SCCs (`0` SCCs); workflows upgraded to Node 24 SHA-pinned Actions, CodeQL v4, isolated `runtime-guard` feature-matrix check, and dynamic Action footer checks in `check-release-invariants.sh`.

## [1.1.1] - 2026-11-29

### Fixed

- **Supply Chain & RustSec Advisories (`Cargo.toml`, `Cargo.lock`)**:
  - Updated `url` (`2.5.8` -> `2.5.9`, `RUSTSEC-2026-0592`).
  - Migrated all timestamp formatting and strict `YYYY-MM-DD` parsing from `chrono` (`RUSTSEC-2026-0543` unmaintained) to `jiff` (`0.2.46`).
  - Upgraded `ed25519-dalek` (`2` -> `3.0.0`, resolving `curve25519-dalek 5.1.0`, `RUSTSEC-2026-0620`) and `sha2` (`0.10` -> `0.11.2`), keeping `cargo deny check` green with zero `deny.toml` exceptions.
- **Corpus-Driven Parser Precision (`src/parser/python/`, `src/parser/typescript/`, `src/analysis/cross_file/`)**:
  - Excluded non-executing GitPython `git.cmd.Git` metadata/env helpers (`clear_cache`, `environment`, `update_environment`, `custom_environment`, `transform_kwarg`, `transform_kwargs`, `polish_url`) from `SHIELD-001`.
  - Replaced suffix-based `FILE_PATTERNS` matching with import- and receiver-aware `FsBindings` (`src/parser/typescript/fs_bindings.rs`) and function-scoped `: number` parameter tracking (`src/parser/typescript/scoped.rs`), eliminating `FileHandle.writeFile` and numeric `fd` `SHIELD-004` false positives while preserving aliased `fs` / `node:fs/promises` detection and `string` paths.
  - Added ordered, block-scoped, reassignment-aware statement assertion guards (`assertPermittedTarget`, `ensurePermittedUrl`, etc.) via `guard_sanitizer_label` and `ScopedSanitizers::view_at` so dominating SSRF checks clear `SHIELD-003`/`SHIELD-013` while out-of-order, conditional, reassigned, or wrong-sink calls remain flagged.

### Changed

- **Corpus Re-Validation & Issue Tracking (`docs/VALIDATION_REPORT.md`, `AGENTS.md`)**: Recorded `v1.1.0` 37-rule scan telemetry across `modelcontextprotocol/servers`, updated `docs/NEXT_STEPS.md` / `docs/launch-kit.md`, and retired the defunct `huly.app` skill in favor of GitHub Issues.

## [1.1.0] - 2026-11-13

### Added

- **Scan Coverage Telemetry (`src/coverage.rs`)**: JSON scan reports include an additive `coverage` summary listing any pruned directories, files truncated above the 8 MiB per-file read limit, depth-capped paths, or unreadable entries so nothing is silently skipped.
- **Target Policy Trust Boundary (`--trust-target-config`, `src/config/trust.rs`)**: Scanning an external directory no longer implicitly loads its `.agentshield.toml` suppressions or custom `.agentshield/rules` unless invoked from `cwd == target`, supplied via explicit `--config` / `--rules-dir`, or opted in with `--trust-target-config`.
- **Framework-Registered Entry-Point Detection (`src/adapter/entry_points/`)**: Python (`@tool`, `@mcp.tool`, FastMCP, CrewAI `BaseTool`, LangChain, AutoGen `register_function` / `@register_tool`, LlamaIndex `FunctionTool`, Semantic Kernel `@kernel_function`, class inheritance, and alias chains) and TypeScript (Vercel AI `tool({ execute })`, factory wrappers, and bound/shorthand references) mark registered handlers on `ParsedFile::entry_points` so internal literal-argument call sites cannot sanitize untrusted tool inputs.
- **Scheme-v2 Finding Fingerprints & Baseline Schema v2 (`src/rules/fingerprint.rs`, `src/baseline.rs`)**: Distinct, scan-root-relative, line-shift-resilient SHA-256 fingerprints with per-scan occurrence disambiguation; legacy `schema_version = 1` baselines remain readable with a stderr migration notice.
- **DSSE Attestation v2 (`src/certify/`)**: `agentshield certify` emits `https://agentshield.dev/attestation/v2` predicates whose subject `digest.sha256` hashes a sorted source-file content manifest and whose Ed25519 signature signs the standard `DSSEv1` pre-authentication encoding (PAE) of the raw payload bytes.

### Fixed

- **Path Sanitizer Scope & Containment (`src/analysis/cross_file/sanitizer.rs`, `src/parser/python/scope.rs`, `src/parser/typescript/scoped.rs`)**: Sanitized variables are tracked per function rather than across an entire file, and `path.resolve` / `path.normalize` / `os.path.abspath` / `os.path.normpath` count as path sanitizers only when followed by a containment check (`commonpath`, `is_relative_to`, or trailing-separator `startswith`; `os.path.realpath` remained unconditional for backward compatibility until `1.4.0`).
- **Source Walker Anti-Evasion (`src/adapter/walk.rs`)**: Shared walker across MCP, OpenClaw, Hermes Agent, Vercel AI SDK, and framework detection ignores `.gitignore`, `.ignore`, global gitignores, and `.git/info/exclude`; prunes `.git`, `.venv`, `venv`, `node_modules`, `.tox`, `.nox`, and verified linked Git worktrees (`is_linked_git_worktree`, validated against bidirectional `.git/worktrees/<id>` metadata) only when authentic markers exist; and walks up to depth `512` and `8 MiB` per file.
- **Parser Accuracy (`src/parser/python/`, `src/parser/typescript/`, `src/parser/shell/`)**:
  - Multi-line Python call arguments and string concatenations are joined before classification, and `import` / `from ... import ... as` aliases are resolved to canonical sinks.
  - TypeScript `exec(...)` / `execSync(...)` calls resolve against `child_process` / `node:child_process` imports (avoiding `RegExp.prototype.exec` false positives while catching aliased imports).
  - Shell command extraction treats positional data arguments to non-shell commands as non-executing while flagging `sh`/`bash`/`zsh`/`dash`/`ksh` `-c` invocations including combined short flags (`-ec`, `-lc`).
- **Runtime Guard & MCP Proxy Enforcement (`src/runtime/`)**:
  - `agentshield guard` fails closed (exit non-zero) when an explicit or malformed `.agentshield.toml` cannot be loaded.
  - Stdio and HTTP/SSE MCP proxies inspect every member of JSON-RPC batch arrays and reject the entire batch if any call is blocked.
  - MCP HTTP proxy enforces strict RFC 9112 HTTP/1.1 framing (rejecting `Transfer-Encoding`, malformed/conflicting/signed `Content-Length`, unsupported HTTP methods with `405`, `GET`/`HEAD` requests carrying bodies with `400`, and non-JSON request bodies with `400`, while draining unread bytes cleanly before socket close).
- **Egress Proxy & Policy Hardening (`src/egress/`)**:
  - Domain rules and target hosts normalize through IDNA (UTS #46) so Unicode and punycode spellings match identically; empty-label patterns (`*.`, `.`, `*..x`) are rejected at policy load time.
  - IPv6-embedded IPv4 forms (`::ffff:x.x.x.x`, NAT64 `64:ff9b::/96`, IPv4-compatible, 6to4 `2002::/16`), zone IDs (`%eth0`), and all of `0.0.0.0/8` are normalized before network range checks, and upstream sockets connect directly to the policy-verified resolved IP addresses to prevent DNS rebinding.
  - `agentshield wrap` sets `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (upper and lower case) and strips `NO_PROXY` / `no_proxy` from child environments.
- **Report Output Escaping (`src/output/console.rs`, `src/output/html.rs`)**: Console output escapes ANSI/control characters from untrusted source snippets and paths; HTML reports escape CWE identifiers and dynamic metadata.
- **Supply Chain & CI**: Updated `rustix` (`1.1.6`, resolving `RUSTSEC-2026-0486`), cleared VS Code extension transitive `npm audit` advisories, and configured self-scan CI (`.github/workflows/agentshield.yml`) to build and run the checked-out scanner binary directly.

### Changed

- **Source Collection & Policy Defaults (behavior change)**: `.gitignore` is no longer honored when scanning a target tree (use `[scan] exclude` or `--exclude` for intentional exclusions), walk depth increased from `64` to `512`, per-file scan cap increased from `1 MiB` to `8 MiB`, and untrusted target configs require `--trust-target-config` when scanning outside `cwd`.

## [1.0.3] - 2026-11-10

### Fixed

- **GitHub Action Exit Codes**: `action.yml` now fails the step when the scanner exits with any code other than `0`, `1` (policy failure) or `2` (scan error), and propagates that code. The `v1.0.2` Action treated a scanner crash as success.
- **Scan Evasion Paths (`SHIELD-001` and related detectors)**:
  - Quote-bounded string concatenation (`"ls " + arg`) is classified as interpolated instead of literal (`src/parser/common.rs::single_string_literal`). Adjacent Python literals (`"ls " "-la"`) still count as one literal.
  - Call sites inside test files no longer count as proof that a function only receives sanitized input during cross-file analysis (`src/analysis/cross_file/engine.rs`).
  - Interprocedural propagation expands a function again only when it is reached at a shallower depth, which removes the exponential blowup on dense call graphs without losing paths cut short by the depth limit (`src/analysis/interprocedural/propagate.rs`).
- **Adapter Detection**: Framework detection no longer treats test fixtures under nested test directories as the scanned project (`is_test_file_in` in `has_recursive_python_import` and `contains_mcp_source`).
- **Egress Policy Merge and Matching (`wrap`)**:
  - Disjoint operator and project allow lists now resolve to deny-all instead of allow-all, and overlapping lists keep the narrower pattern (`src/egress/policy/merge.rs`).
  - IP literals are classified by parsed range instead of string prefix, so spellings such as `[::ffff:127.0.0.1]` are blocked and hostnames such as `fd-cdn.example.com` are not mistaken for addresses (`src/egress/policy/network.rs`).
  - Domains and `per_domain` rate-limit keys match regardless of ASCII case and a trailing root dot (`src/egress/policy/domain.rs`, `src/egress/policy/merge.rs`, `src/egress/proxy.rs`).
- **Release Pipeline**: Upgraded the Dockerfile Rust toolchain, moved `python.yml` off the retired `macos-13` runner, and aligned the Python package name to `agent-shield`. Tag pushes no longer try to publish to PyPI unless the `PYPI_PUBLISH` repository variable is `true`.

### Changed

- **Source Collection and Detection (behavior change)**: The source walker used for MCP collection and for framework detection now descends into dot-directories, ignores `.ignore` files, walks up to depth 64 and decodes non-UTF-8 sources lossily (`src/adapter/mcp/loader.rs::source_walker`). Scans of the same tree can report findings from files that were previously skipped, which also appear as new entries against existing baselines. `.gitignore` is still honored.
- **Egress Network Blocking (behavior change)**: `block_private` now covers carrier-grade NAT (`100.64.0.0/10`, used by Tailscale and some cloud networks); `block_localhost` now covers the unspecified addresses `0.0.0.0` and `::` and every `*.localhost` name. Existing `agentshield.egress.toml` policies can block destinations they previously allowed.
- **Egress Policy Merge (behavior change)**: A rate limit of `0` means unlimited when merging, so the other policy's limit applies; previously `0` won as the minimum and disabled limiting. Disjoint allow lists now block every destination.
- **Detector Deduplication**: Shared source scanning and test helpers across built-in rules.
- **Repository Self-Scan**: `.github/**` and `python/**` are excluded from the repository's own `.agentshield.toml` scan.
- **Documentation**: Removed the `pip install agent-shield` instructions and PyPI badge from the README; the Python package has not been published to PyPI. The README now documents installing the SDK from source.

## [1.0.2] - 2026-10-14

### Fixed

- **Composite Flow Engine Wiring (`SHIELD-020`)**:
  - Wired `compute_composite_flows_for_target` into `RuleEngine::run()` (`src/rules/mod.rs`) and `LegacyAnalysisAdapter::load_analysis_with_filter()` (`src/adapter/mod.rs`) so direct library callers and non-MCP adapters (CrewAI, LangChain, Vercel AI SDK, AutoGen, LlamaIndex, Semantic Kernel) evaluate `SHIELD-020` composite toxic flows.
- **Scan-Root-Relative `--ignore-tests` Filtering**:
  - Introduced `is_test_file_in(root, path)` in `src/adapter/mcp/filter.rs` to strip the scan root prefix before checking for `test`/`tests`/`__tests__` directory components, preventing false exclusion when the target directory itself resides under a test-named ancestor path.
- **Supply Chain & Advisory Hygiene (`RUSTSEC-2024-0449` + `npm audit`)**:
  - Replaced deprecated `serde_yaml` (`unsafe-libyaml`) with safe-Rust `serde-saphyr`, leaving `deny.toml` with zero advisory exceptions (`ignore = []`).
  - Upgraded `@vscode/vsce` to `^4.0.0` in `vscode/` to resolve all 12 transitive `npm audit` advisories (`0` vulnerabilities, `-57.5%` package count from `287` to `122`).

### Changed

- **Adapter, Parser & Detector Test Deduplication**:
  - Unified Python/TypeScript framework detection, tool extraction, and 3-phase target loading in `src/adapter/pipeline.rs`.
  - Consolidated shared sanitizer call and variable classification helpers in `src/parser/common.rs`.
  - Extracted shared detector test builders (`loc`, `loc_at`, `empty_target`, `make_target_from_files`, `make_target_with_source`, `fixture_findings`) into `src/rules/builtin/test_helpers.rs` and completed the `SHIELD-001..037` TP/FP invariant matrix (`704` all-feature tests).
- **Repository Packfile Optimization**:
  - Cleaned historical build artifact blobs from Git pack storage (`73.17 MiB -> 1.54 MiB`).

## [1.0.1] - 2026-08-19

### Added

- **New Security Detectors (`SHIELD-034` .. `SHIELD-037`)**:
  - `SHIELD-034`: *Insecure Agent Checkpoint / Unsigned State Deserialization* (`torch.load`, `joblib`, `dill`, `cloudpickle`, `shelve`, `PickleCheckpointSaver`).
  - `SHIELD-035`: *Unauthenticated MCP SSE Transport / Missing Origin Validation* (prevention of Cross-Site SSE Hijacking and unauthorized tool execution).
  - `SHIELD-036`: *Tool Response Prompt Injection / Unsanitized Parameter Reflection* (`return f"{param}"`, template literals, string concatenation in tool handlers).
  - `SHIELD-037`: *Agent Memory Poisoning / Unsanitized Vector Store Write* (`.add(documents=)`, `.add_texts()`, `.upsert()`, `.saveContext()`, `.addDocuments()`).
- **Benchmarking & Continuous Fuzzing Infrastructure**:
  - Criterion benchmark suite in `benches/scan.rs` benchmarking parsers, rule engines, and taint analysis.
  - Generative property-based testing in `tests/proptest_parsers.rs` using `proptest`.
  - Continuous fuzz testing targets in `fuzz/` using `cargo-fuzz` and `libfuzzer-sys`.

### Fixed

- **SARIF 2.1.0 Schema Compliance**: Corrected the placement of `taxonomies` under the `run` root object per OASIS / GitHub Code Scanning specification.
- **Cross-Platform Compatibility**: Fixed Windows MSVC platform imports in `src/discovery/filesystem/mod.rs`.
- **Security & Supply Chain Auditing**: Resolved all open alerts on GitHub Security (Semgrep action SHA pins and Gitleaks test fixture isolation).

## [1.0.0] - 2026-08-14

### Added

- **General Availability (GA) & Interprocedural Call-Graph Taint Engine**:
  - Implemented cross-function and cross-method dataflow analysis in `src/analysis/interprocedural.rs`.
  - Automated call-graph construction across Python and TypeScript modules.
  - Interprocedural taint propagation tracking untrusted inputs passed through utility functions, helper wrappers, and class methods to downstream sinks (`subprocess.run`, `fetch`, arbitrary file operations).
  - Enriched multi-hop `TaintPath` synthesis across all core detectors (`SHIELD-001`, `SHIELD-003`, `SHIELD-004`, `SHIELD-020`).
- **Production API Stabilization**:
  - Stabilized public library surfaces, IR types, and CLI interfaces.

## [0.9.3] - 2026-08-14

### Added

- **Runtime Guard MCP SSE / HTTP Proxy Integration**:
  - Implemented async HTTP/SSE proxy engine in `src/runtime/mcp_proxy_http.rs` (`agentshield guard --listen <ADDR> --target <URL>`).
  - Real-time JSON-RPC request inspection (`tools/call`, `resources/read`) with policy enforcement and audit event logging.
  - Live outgoing Server-Sent Events (SSE) stream secret redaction via `redact_text`.
  - Built-in `/health` and `/metrics` telemetry endpoints.

## [0.9.2] - 2026-08-14

### Added

- **VS Code Extension v1.0 & Quick-Fix Code Actions**:
  - Lightbulb Quick-Fix Code Action Provider (`Cmd + .` / `Alt + Enter`) for instant remediation of fixable findings (`SHIELD-016`, `SHIELD-009`).
  - Direct finding suppression Code Action (`Suppress in .agentshield.toml`) with interactive rationale input.
  - Workspace commands: `agentshield.fix` (auto-remediate fixable findings) and `agentshield.suppressFinding`.
  - Added `agentshield.rulesDir` and `agentshield.enableQuickFix` extension configuration settings.

## [0.9.1] - 2026-08-14

### Added

- **Custom Declarative Rule Engine (`.agentshield/rules/*.yaml`)**:
  - Declarative YAML/JSON rule schema with custom rule metadata, severity, CWE IDs, and attack categories.
  - Source code regex pattern matchers with file glob filtering (`file_glob`).
  - Banned dependency matchers with custom deprecation/security rationales.
  - Prohibited tool name and description matchers (`tool_name_regex`).
  - Auto-discovery in `.agentshield/rules/` and config-specified directories via `[rules] custom_dir`.
  - Added `--rules-dir <PATH>` CLI option to `agentshield scan` and `agentshield list-rules`.

## [0.9.0] - 2026-08-14

### Added

- **Automated Remediation Engine (`agentshield fix`)**:
  - In-place and dry-run preview (`--dry-run`) with unified diff generation.
  - Automatic conversion of unsafe `yaml.load` to `yaml.safe_load` / `Loader=yaml.SafeLoader` and `pickle.loads` to `json.loads` (SHIELD-016).
  - Deterministic version pinning for loose dependencies in `requirements.txt` and `package.json` (SHIELD-009).
- **Runtime Guard MCP Stdio Proxy Hardening**:
  - Live JSON-RPC parameter inspection for parameter aliases (`cmd`, `filepath`, `target_url`) blocking private IPs and cloud metadata SSRF endpoints.
  - Outgoing response stream secret sanitization via `redact_text` in `mcp_proxy_stdio.rs`.
- **Expanded Framework Adapters**:
  - Support for OpenAI Tool and Function calling schemas in `tools.json`, `functions.json`, `tools.yaml`, `assistant.json`.
  - TypeScript and JavaScript LangChain tool support (`@langchain/core`, `langchain`, `langgraph`).

## [0.8.8] - 2026-08-14

### Added

- SARIF 2.1.0 `codeFlows` and `threadFlows` for taint paths, providing end-to-end dataflow visualization in SARIF viewers and GitHub Code Scanning.
- Run-level policy verdict metadata (`pass`, `fail_threshold`, `total_findings`, `effective_findings`, `invocations.executionSuccessful`) in SARIF output.
- `ScanReport::render(&self, format: OutputFormat) -> Result<String>` library API for standardized report generation.
- JSON output `schema_version` and severity summary statistics (`critical`, `high`, `medium`, `low`, `info`).
- Shell parser support for `http`/`https` (HTTPie), `aria2c`, `cargo install`, `gem install`, and `go install`.
- MCP adapter support for bare Python decorators (`@mcp.tool`, `@tool`) without parentheses.
- Dedicated unit tests for High and Critical detectors (SHIELD-013, SHIELD-015, SHIELD-016, SHIELD-017, SHIELD-018).
- CI workflow step for VS Code extension compilation.

### Changed

- `agentshield suppress` now uses `toml_edit` to mutate `.agentshield.toml` in-place, preserving comments, formatting, and layout.
- Tightened SHIELD-007 (Prompt Injection Surface) to verify tainted URL arguments for fallback requests.
- Tightened SHIELD-014 (Download-Write-Execute Chain) to verify script/executable targets or matching executed file arguments.

### Fixed

- Escaped `rule_id`, `target_name`, and `fingerprint` in HTML reports to prevent XSS.
- Expanded VS Code extension activation events to cover all 7 supported framework patterns.
- Updated VS Code scanner missing binary warning with Homebrew tap installation instructions.

## [0.8.7] - 2026-06-15

### Added

- `agentshield quickstart` for first-run setup: creates project config, suggests
  CI installation, runs the first scan, and prints an explained gate/coverage
  summary.
- `agentshield scan --explain` for a console-only summary with gate reason,
  coverage, security confidence, runtime-vs-supply-chain grouping, next actions,
  and clear limits.
- `agentshield ci install` to generate a GitHub Actions workflow.
- `agentshield ci install --baseline <path>` to generate GitHub Actions
  workflows that filter known findings through a baseline file.
- `[scan] include` and `[scan] exclude` path filters for scoping scans from
  `.agentshield.toml`.
- MCP subdirectory scans that keep source parsing bounded to the requested
  directory while reading project metadata from an ancestor root when needed.
- Explain-mode scan-root, metadata-root, and blocking-finding hotspot summaries.

### Changed

- Console scan output now separates runtime-risk findings from supply-chain
  hygiene recommendations before listing individual findings.
- `scan --explain` now highlights concentrated runtime, supply-chain, and rule
  hotspots so first-run triage points at the highest-value directories/files.

### Fixed

- Python parser no longer panics on incomplete quote tokens found during
  regex-level multiline call analysis.
- `ignore_tests = true` now excludes shell `*.test.sh`/`*.spec.sh` files and
  Python `*_test.py` files.
- MCP scans now count TypeScript/JavaScript SDK `server.tool(...)` declarations
  as discovered tools in coverage summaries.
- `agentshield ci install` no longer generates a workflow that points to the
  nonexistent `aiconnai/agentshield@v1` action ref.
- `agentshield ci install` now generates workflows with the canonical
  `aiconnai/agentshield@main` action ref.
- The GitHub Action now resolves release assets from the canonical
  `aiconnai/agentshield` repository.
- Path filters now also apply to dependency and provenance metadata files, so
  excluded manifests do not produce metadata-derived findings.
- GitHub Actions maintenance updated the Action E2E checkout step and SARIF
  upload actions to current major versions.

## [0.8.6] - 2026-06-07

### Added

- Experimental bidirectional stdio transport for
  `agentshield guard --mcp-proxy -- <server cmd...>` behind the `runtime-guard`
  feature. The proxy now spawns a downstream MCP server, forwards allowed and
  warning `tools/call` requests as original JSON-RPC bytes, and streams server
  responses back to the host.
- Transport integration coverage with a fake MCP server fixture, proving that
  blocked calls are answered by the proxy and never reach the downstream server.

### Fixed

- Blocked MCP tool calls continue to return safe JSON-RPC error `-32001`, while
  downstream write failures now return `-32002` (`Downstream MCP server
  unavailable`) instead of dropping allowed requests silently.
- Avoided a stdout locking deadlock in the transport pump by locking per
  response line.

### Changed

- `agentshield guard --mcp-proxy` without a server command keeps the 0.8.5
  line-protocol mode that emits `{"forward": <request>}` for allowed traffic.

## [0.8.5] - 2026-06-07

### Added

- Experimental `agentshield guard --mcp-proxy` support behind the
  `runtime-guard` feature. The proxy reads line-delimited JSON-RPC messages from
  stdin, evaluates `tools/call` requests with the shared runtime guard policy
  core, forwards allow/warn decisions, and returns safe JSON-RPC block errors.
- `[runtime.proxy]` config support with a default `fail_on` threshold and
  per-tool overrides.
- Runtime proxy hardening for nested metadata-service SSRF arguments,
  oversized-line fail-closed behavior, and audit output for `fail_on = "never"`
  suppressions.

### Changed

- Release documentation now reflects the implemented experimental runtime guard
  surfaces: `guard --stdin` and `guard --mcp-proxy`.

## [0.8.4] - 2026-06-05

### Added

- Release process maintenance: automated invariant checks and Docker multi-arch
  native publish pipeline.

## [0.8.0] - 2026-06-05

### Added

- GPT Actions and Cursor Rules are now part of the documented supported adapter scope alongside MCP, OpenClaw, CrewAI, and LangChain/LangGraph.
- Documentation for the current CLI command surface: `scan`, `list-rules`, `init`, `suppress`, `list-suppressions`, `certify`, and feature-gated `wrap`.
- `agentshield doctor` diagnostics for version, config, compile features, and adapter detection.
- Release notes for 0.8.0 in `docs/releases/0.8.0.md`.
- General release checklist in `docs/RELEASE_CHECKLIST.md`.

### Changed

- README now aligns with the 0.8.0 release scope and avoids stale exact framework or detector counts.
- GitHub Action metadata now describes the scanner as covering supported AI agent extension frameworks rather than MCP/OpenClaw only.


## [0.2.4] - 2026-02-20

### Added

- **CrewAI adapter (IBVI-487)** — auto-detects CrewAI Python projects via `pyproject.toml`, `requirements.txt`, or Python imports; reuses existing Python parser and all 12 detectors
- **LangChain adapter (IBVI-486)** — auto-detects LangChain/LangGraph projects via `pyproject.toml`, `requirements.txt`, `langgraph.json`, or Python imports
- **Shared adapter helpers** — `collect_source_files()`, `parse_dependencies()`, `parse_provenance()` promoted to `pub(super)` in `mcp.rs` for reuse across adapters
- Test fixtures: `crewai_project/` (SHIELD-001, -003) and `langchain_project/` (SHIELD-001, -003)
- 12 new tests (95 total, up from 83)

### Changed

- Version bump: 0.2.3 → 0.2.4
- 4 framework adapters total: MCP, OpenClaw, CrewAI, LangChain

## [0.2.3] - 2026-02-20

### Added

- **Test file exclusion (`--ignore-tests`)** — filters test files at file-walking stage before parsing
  - `is_test_file()` matches directories (`test/`, `tests/`, `__tests__/`, `__pycache__/`), suffixes (`.test.*`, `.spec.*`), prefixes (`test_*.py`), and config files (`conftest.py`, `jest.config.*`)
  - Available via CLI flag, `.agentshield.toml` `[scan] ignore_tests = true`, GitHub Action input, and library API
  - `ignore_tests: bool` parameter added to `Adapter::load()` and `auto_detect_and_load()`
- **PR inline annotations verified (IBVI-488)** — tested on [`agentshield-test` PR #1](https://github.com/aiconnai/agentshield-test/pull/1) with 7 inline annotations on `tools.py`
- 5-platform release binaries

### Changed

- Version bump: 0.2.2 → 0.2.3
- Re-scan of 7 Anthropic reference servers: 170 → 69 findings (59% reduction), signal-to-noise ratio 0.53 → 0.99

## [0.2.2] - 2026-02-20

### Added

- **Cross-file validation tracking (IBVI-482)** — post-parsing analysis phase that eliminates false positives from helper functions receiving already-validated input
  - New `Sanitized { sanitizer }` variant in `ArgumentSource` — `is_tainted()` returns `false`, zero detector changes needed
  - Sanitizer registry recognizes `validatePath`, `path.resolve`, `os.path.realpath`, `parseInt`, `URL.parse`, and pattern-based matches (`validate*Path`, `sanitize*`)
  - TypeScript parser extracts `FunctionDef`, `CallSite`, and `sanitized_vars` from both tree-sitter and regex paths
  - Python parser extracts same structures with Python-specific conventions (`_` prefix = non-exported)
  - `apply_cross_file_sanitization()` algorithm: when ALL call sites pass sanitized arguments, downgrades callee parameters from tainted to sanitized
  - Conservative: exported functions with zero discovered call sites stay tainted
  - 3-phase adapter pipeline (parse → cross-file analysis → merge) in both MCP and OpenClaw adapters
  - New `safe_filesystem` test fixture (3 TypeScript files mimicking Anthropic's filesystem MCP server pattern)
  - Integration test verifying 0 SHIELD-004 findings on the safe filesystem fixture
  - 14 new tests (83 total, up from 69)

### Changed

- Version bump: 0.2.1 → 0.2.2

## [0.2.1] - 2026-02-20

### Fixed

- **Python parser: async HTTP client detection** — `httpx.AsyncClient` / `aiohttp.ClientSession` context manager method calls (`client.get(url)`) now detected as SSRF sinks (SHIELD-003)
- **Python parser: multi-line call support** — function calls spanning multiple lines now detected via `PARTIAL_CALL_RE` with next-line lookahead
- **Python parser: GitPython command detection** — `repo.git.*` dynamic method dispatchers now detected as command injection sinks (SHIELD-001)
- **Typosquat allowlist** — known-safe packages (`vitest`, `nuxt`, `vite`, etc.) no longer flagged as typosquats (SHIELD-010)

### Changed

- Version bump: 0.2.0 → 0.2.1
- License: MIT → MIT OR Apache-2.0 (dual license)
- Published to [GitHub Marketplace](https://github.com/marketplace/actions/agentshield-security-scanner)
- Validation: 0 false negatives remaining across 7 Anthropic MCP reference servers (170 total findings)

## [0.2.0] - 2026-02-20

### Added

- **TypeScript tree-sitter parser** — AST-based parsing replaces regex for TypeScript/JavaScript
  - Multi-line call expression detection (regex parser missed calls spanning multiple lines)
  - Accurate line/column source locations from AST node positions
  - Proper scope-aware parameter tracking across nested callbacks and closures
  - Destructured parameter support (`{ url }` patterns now tracked for taint analysis)
  - TSX/JSX file support via `LANGUAGE_TSX` grammar
  - Feature-gated: `typescript` feature (enabled by default)
  - Regex fallback preserved when feature is disabled (`--no-default-features`)
- **Homebrew formula** — `cargo install agent-shield`
- **Pre-built binaries** — 5-platform release (Linux x86/arm64, macOS x86/arm64, Windows)

### Changed

- Default features now include `typescript` alongside `python`
- `full` feature includes both `python` and `typescript`
- Crate renamed to `agent-shield` on crates.io (binary name unchanged: `agentshield`)
- Version bump: 0.1.0 → 0.2.0

### Fixed

- **Python parser: async HTTP client detection** — `httpx.AsyncClient` / `aiohttp.ClientSession` context manager method calls (`client.get(url)`) now detected as SSRF sinks (SHIELD-003)
- **Python parser: multi-line call support** — function calls spanning multiple lines now detected (e.g., `client.get(\n    url,\n    ...`)
- **Python parser: GitPython command detection** — `repo.git.*` dynamic method dispatchers now detected as command injection sinks (SHIELD-001)
- **Typosquat allowlist** — known-safe packages like `vitest` and `nuxt` no longer flagged as typosquats (SHIELD-010)
- SARIF `startColumn` now 1-based (was 0-based, rejected by GitHub Code Scanning)
- SARIF `fixes[]` replaced with `properties.remediation` (missing required `artifactChanges`)
- SARIF skips location-less findings (supply-chain rules SHIELD-009, -012 have no source location)
- Dockerfile now copies `benches/` directory (build failed when Cargo.toml referenced missing bench)
- Dockerfile bumped to `rust:1.85-slim` (tree-sitter-typescript requires edition2024)

## [0.1.0] - 2026-02-13

### Added

- **12 built-in security detectors**
  - SHIELD-001: Command Injection (Critical, CWE-78)
  - SHIELD-002: Credential Exfiltration (Critical, CWE-522)
  - SHIELD-003: SSRF (High, CWE-918)
  - SHIELD-004: Arbitrary File Access (High, CWE-22)
  - SHIELD-005: Runtime Package Install (High, CWE-829)
  - SHIELD-006: Self-Modification (High, CWE-506)
  - SHIELD-007: Prompt Injection Surface (Medium)
  - SHIELD-008: Excessive Permissions (Medium, CWE-250)
  - SHIELD-009: Unpinned Dependencies (Medium, CWE-1104)
  - SHIELD-010: Typosquat Detection (Medium, CWE-506)
  - SHIELD-011: Dynamic Code Execution (Critical, CWE-95)
  - SHIELD-012: No Lockfile (Low)

- **Framework adapters**
  - MCP (Model Context Protocol) server auto-detection
  - OpenClaw SKILL.md adapter

- **Language parsers**
  - Python (tree-sitter AST + regex source/sink detection)
  - Shell (regex-based command extraction)
  - JSON Schema (MCP tool input parsing)

- **Output formats**
  - Console (plain text with severity badges)
  - JSON (structured findings + verdict)
  - SARIF 2.1.0 (GitHub Code Scanning compatible)
  - HTML (self-contained dark-themed report)

- **Policy system**
  - `.agentshield.toml` configuration
  - Configurable fail-on severity threshold
  - Rule ignore list and severity overrides

- **CLI**
  - `agentshield scan` — scan with format/threshold/output options
  - `agentshield list-rules` — display all rules (table or JSON)
  - `agentshield init` — generate starter config

- **CI/CD**
  - GitHub Action (`action.yml`) with SARIF upload
  - CI workflow (test, clippy, fmt, smoke test on 3 OS)
  - Release workflow (5-platform binary builds with SHA256 checksums)

- **Supply chain analysis**
  - Lockfile detection (pip, poetry, uv, npm, yarn, pnpm)
  - Typosquat detection via Levenshtein distance against popular packages
  - Unpinned dependency version detection

[1.4.0]: https://github.com/aiconnai/agentshield/compare/v1.3.2...v1.4.0
[1.3.2]: https://github.com/aiconnai/agentshield/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/aiconnai/agentshield/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/aiconnai/agentshield/compare/v1.2.4...v1.3.0
[1.2.4]: https://github.com/aiconnai/agentshield/compare/v1.2.3...v1.2.4
[1.2.3]: https://github.com/aiconnai/agentshield/compare/v1.2.2...v1.2.3
[1.2.2]: https://github.com/aiconnai/agentshield/compare/v1.2.1...v1.2.2
[1.2.1]: https://github.com/aiconnai/agentshield/compare/v1.2.0...v1.2.1
[1.1.1]: https://github.com/aiconnai/agentshield/releases/tag/v1.1.1
[1.1.0]: https://github.com/aiconnai/agentshield/releases/tag/v1.1.0
[1.0.3]: https://github.com/aiconnai/agentshield/releases/tag/v1.0.3
[1.0.2]: https://github.com/aiconnai/agentshield/releases/tag/v1.0.2
[1.0.1]: https://github.com/aiconnai/agentshield/releases/tag/v1.0.1
[1.0.0]: https://github.com/aiconnai/agentshield/releases/tag/v1.0.0
[0.9.3]: https://github.com/aiconnai/agentshield/releases/tag/v0.9.3
[0.9.2]: https://github.com/aiconnai/agentshield/releases/tag/v0.9.2
[0.9.1]: https://github.com/aiconnai/agentshield/releases/tag/v0.9.1
[0.9.0]: https://github.com/aiconnai/agentshield/releases/tag/v0.9.0
[0.8.8]: https://github.com/aiconnai/agentshield/releases/tag/v0.8.8
[0.8.7]: https://github.com/aiconnai/agentshield/releases/tag/v0.8.7
[0.8.6]: https://github.com/aiconnai/agentshield/releases/tag/v0.8.6
[0.8.5]: https://github.com/aiconnai/agentshield/releases/tag/v0.8.5
[0.8.0]: https://github.com/aiconnai/agentshield/releases/tag/v0.8.0
[0.2.4]: https://github.com/aiconnai/agentshield/releases/tag/v0.2.4
[0.2.3]: https://github.com/aiconnai/agentshield/releases/tag/v0.2.3
[0.2.2]: https://github.com/aiconnai/agentshield/releases/tag/v0.2.2
[0.2.1]: https://github.com/aiconnai/agentshield/releases/tag/v0.2.1
[0.2.0]: https://github.com/aiconnai/agentshield/releases/tag/v0.2.0
[0.1.0]: https://github.com/aiconnai/agentshield/releases/tag/v0.1.0

