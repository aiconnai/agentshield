# AgentShield architecture contracts

These contracts describe AgentShield on `main` (v1.2.4+). The [v1.2.4 process guide](../agentshield-v1.2.4-bpmn-guide.md) and [v1.2.4 control matrix](../agentshield-v1.2.4-source-map.json) link the behavior to code and tests. Earlier snapshots remain archived in [v1.2.2](../agentshield-v1.2.2-bpmn-guide.md) and [v1.2.1](../agentshield-v1.2.1-bpmn-guide.md).

## 1. Execution outcomes and exit codes

The CLI translates command results into process exit codes. A policy decision, an artifact write and a client delivery can each succeed or fail independently.

| Surface / Command | `0` | `1` | `2` | `3` | Pass-through / Other |
|---|---|---|---|---|---|
| `scan` | `passed` | `failed_policy` | `no_adapter` (inconclusive), `scan_error` or status write failure | — | — |
| `quickstart` | Policy pass or inconclusive explanation when no adapter matches | Policy gate failed | Configuration or execution error | — | — |
| `certify` | DSSE envelope emitted, including any findings | — | Incomplete coverage, scan, signing or output error | — | — |
| `verify` | DSSE signature, payload, and optional `--source` manifest match | Signature, key, or source mismatch (`verify` failed) | Envelope / key / source read or parse error | — | — |
| `fix` | Completed (`FixResult` applied/previewed) | — | Parse / config / IO error | — | — |
| `discover` | `agentshield.discovery/v1` emitted (soft profile warnings allowed) | — | Explicit `--root` open failure or Unix path-gate error | — | — |
| `doctor` | Diagnostics report emitted (incl. `target_config_trust_note`) | — | Config load failure (`--config`) | — | — |
| `init` / `ci install` | Artifact written cleanly | Overwrite refused without `--force` | Config / IO error | — | — |
| `list-rules` | Rules listed cleanly | — | Strict `--rules-dir` missing / non-directory / invalid rule | — | — |
| `guard` (`--stdin` / `--mcp-proxy` / `--listen --target`) | `allow` / `warn` / clean HTTP SIGINT shutdown | — | `GuardMode` conflict/incomplete flags (`exit 2`), or `--listen --target` without `runtime` feature | `GUARD_BLOCK_EXIT` (`--stdin` block or invalid/oversized input; `--mcp-proxy` shutdown after any block) | `run_transport` forwards unblocked child exit code |
| `wrap` | — | — | Policy load / override merge / listener bind error | — | Propagates wrapped child exit code |

### Scan status and evidence

[Scan implementation](../../../src/bin/cli/scan.rs) · [13 regression cases](../../../tests/scan_status_cli.rs) · [Quickstart](../../../src/bin/cli/setup.rs)

`scan` validates options and opens the root before resolving policy. An unknown format warns and falls back to console. Incompatible options such as `--explain --format json`, or `--coverage-report` aliasing `--output` / `--status-file` / `--write-baseline` / `--emit-egress-policy`, fail with `scan_error` (`exit 2`) before writing any report files. After policy and baseline filtering, a passing report can still contain findings below the threshold. Loaded custom rules propagate their `RuleMetadata` (`defaultConfiguration.level`, `owasp_mcp`) into SARIF 2.1.0 descriptors via `ScanOutcome::rule_metadata()`.

| Internal result | Status outcome | If writing the requested status fails |
| --- | --- | --- |
| `Ok` with a report | `passed` or `failed_policy` | Return output error 2 even if the report was written |
| `Ok` with an inconclusive explanation | `no_adapter` | Keep the emitted explanation and return output error 2 |
| `Err(NoAdapter)` | `no_adapter` | Warn and preserve the original diagnostic and exit 2 |
| Other `Err` | `scan_error` | Warn and preserve the original diagnostic and exit 2 |

Without a status request or after a successful write, the original exit code stands. `scan-status-v1` contains `schema_version`, `outcome`, `exit_code` and `finding_count`. Both error outcomes use a zero count. The CLI syncs a temporary file in the destination directory and uses `persist_noclobber` to protect existing files. Atomicity depends on the platform.

[Certification](../../../src/bin/cli/reporting.rs) emits an in-toto Statement v1 with the AgentShield v2 predicate and optional Ed25519 signature. Consumers evaluate findings against their own policy. The [DSSE interoperability test](../../../tests/certify_dsse_interop.rs) checks an attestation for a target that fails the scan gate.

A scoped [fix](../../../src/fix/mod.rs) rechecks the canonical path and original contents before replacing a file. Suppression writes compare the previous configuration under a lock. The [fix regression](../../../tests/fix_scope_cli.rs) covers an intervening edit.

### GitHub Action (`action.yml`) Contract

- `exit-code` preserves the scanner process exit code. `scan-outcome` reports `passed`, `failed_policy`, `no_adapter_allowed`, `no_adapter_error`, or `scan_error` for both the check and the PR summary.
- `finding-count` is the post-policy and post-baseline count from `scan --status-file`. It includes locationless findings such as `SHIELD-008` across console, JSON, and SARIF. Older binaries supply the count through their report format when available.
- `sarif-file` points to a validated report in a temporary directory created for the scan. With a typed status, the SARIF effective count and verdict must agree with scan status and the process exit code. Results are available after pass and policy-fail exits, so optional upload can run before the final check.
- `strict: false` permits exit `2` only when `scan-status-v1` reports `no_adapter`. For an older binary, the sole stderr diagnostic must match the scanned path and stdout must be empty.
- Missing required status invalidates even well-formed SARIF. The Action withholds the report and classifies the run as `scan_error`. The final check preserves a nonzero scanner exit and converts zero or missing exit to 2. See [Action E2E cases 10k and 10l](../../../.github/workflows/action-e2e.yml).
- `require-complete-coverage: true` requires the CLI coverage gate and classifies unexpected gaps as `scan_error`.

---

## 2. Policy, Trust & Custom Rules (`src/config/trust.rs`, `src/rules/custom.rs`, `src/lib.rs`)

- **Single policy resolution:** `ResolvedPolicy::resolve` + `scan_with_resolved_policy` resolve `.agentshield.toml` and rules paths once per `scan` / `certify` invocation (eliminating TOCTOU double-reads).
- **Target trust boundary:** `.agentshield.toml` and `.agentshield/rules/` inside the target tree are ignored unless canonicalized `scan_root == cwd`, `--trust-target-config` is set, or explicit `--config` / `--rules-dir` are passed.
  - Ignored-policy notices go **strictly to `stderr`** (never injected into JSON, SARIF, or HTML report files).
  - `doctor` (`src/doctor.rs`) resolves policy through `ResolvedPolicy::resolve` (matching `scan` and `certify`) and exposes additive `target_config_trusted_by_default` and `target_config_trust_note` (printed as `Trust notice:` on console) so operators see beforehand whether an external `.agentshield.toml` is ignored.
- **Custom rules contract:**
  - **Explicit paths** (`--rules-dir`, `[rules].custom_dir`, and `agentshield list-rules --rules-dir`): loaded via `load_custom_rules_from_dir_strict` / `RuleEngine::load_custom_rules_from_strict` — fails closed with `ShieldError::Config` (`exit 2`) if missing, not a directory, unreadable, or containing invalid YAML/JSON/regex.
  - **Implicit target path** (`.agentshield/rules/` when trusted): loaded deterministically (sorted filenames) via `load_custom_rules_from_dir`; missing directories return empty, and invalid sibling files emit `tracing::warn!` while preserving valid rules.
- **NoAdapter precedence:** `scan` evaluates adapter detection (`ShieldError::NoAdapter`) before opening `--baseline`.

---

## 3. Input Bounds, Coverage & `source_files` Integrity (`src/adapter/`)

- **Shared walk policy (`src/adapter/walk.rs`):**
  - Ignore files (`.gitignore`, `.ignore`, global gitignore) are never honoured on untrusted target trees; hidden directories are walked.
  - Maximum directory depth `MAX_SOURCE_WALK_DEPTH = 512`; per-file read cap `MAX_SOURCE_FILE_BYTES = 8 MiB` with lossy UTF-8 decoding; symlink following disabled (`follow_links(false)`).
  - Dependency/tooling pruning requires marker verification (e.g., `.git/HEAD`, `pyvenv.cfg`, linked worktree backlink validation).
- **Single-walk inventory (`src/adapter/inventory.rs`):** `FileInventory` walks once per `McpAdapter` target and caches capped manifest/lockfile reads (`tools.json`, `package.json`, `package-lock.json`, `pyproject.toml`, `requirements.txt`, etc.) for dependencies and provenance.
- **Unified coverage accounting:**
  - Readers open files relative to a checked root and verify regular-file type. Discovery uses the same read cap and records an incomplete probe when it encounters a real gap. Absent optional inputs and deliberate filters remain out of scope.
  - Detailed coverage records files read as artifacts, parser outcomes, and work limits reached during analysis. A scan can opt into error exit `2` on unexpected gaps.
  - `certify` checks coverage before signing the v2 manifest built from the report's source files.

---

## 4. Runtime Guard Engine (`src/runtime/`, `src/bin/cli.rs`, `src/bin/cli/runtime.rs`)

- **CLI mode validation (`GuardMode` + `validate_guard_mode`):** rejects incomplete `--listen` / `--target` pairs, conflicting flags (`--stdin` + `--mcp-proxy` / `--listen`), `-- <server>` without `--mcp-proxy`, and HTTP-only flags (`--audit-log`, `--allowed-origin`) outside `--listen --target` with exit code `2`.
- **Compile-time feature split:** `runtime-guard` enables `--stdin` and `--mcp-proxy`; `--listen --target` additionally requires `runtime` (`ShieldError::Config`, exit `2` when absent).
- **Transport invariants:**
  - `--stdin`: capped at `1 MiB` (`GUARD_STDIN_MAX_BYTES`), fail-closed (`AGENTSHIELD-RUNTIME-INVALID-INPUT`, exit `3`).
  - `--mcp-proxy`: stdio JSON-RPC bridge; blocked `tools/call` returns JSON-RPC error `-32001` without forwarding, redacts downstream stdout secrets, and returns exit `3` at shutdown if any block occurred.
  - `--listen --target`: the proxy validates the HTTP origin before binding and preserves its authority, including a non-default port. It enforces RFC 9112 request framing, checks `Origin` and `Mcp-Session-Id`, and redacts SSE `data:` frames. Connection and stream limits reserve capacity for ordinary requests during SSE traffic.

The [shared line redactor](../../../src/runtime/redaction/transport.rs) inspects decoded strings in complete JSON lines from downstream stdio and SSE `data:` fields. It rewrites only affected tokens. Each SSE field is checked independently, including when a single field spans HTTP chunks. The reader recognizes an initial UTF-8 BOM and CR, LF or CRLF line endings. Plain text retains the text redactor.

### HTTP response masking pilot

[Request routing](../../../src/runtime/mcp_proxy_http/server.rs) · [Response inspection](../../../src/runtime/mcp_proxy_http/response_redaction.rs) · [Delivery](../../../src/runtime/mcp_proxy_http/forward.rs)

1. **Decide before forwarding.** A policy block takes precedence. For other JSON-RPC POSTs the Guard reads `[runtime.proxy].redact_http_response_tools`. The default list is empty. Exact tool names select calls independently of `fail_on`, including forwarded calls with a suppressed block.
2. **Bind the response to the request.** With the pilot active, reject ambiguous routing, any batch containing a selected tool, and selected calls without a string or integer ID. Return JSON-RPC `-32600` where a response is due. HTTP acknowledges a rejected notification-only request with an empty 202.
3. **Choose the transport.** Valid SSE keeps its existing `data:` masking. Unselected non-SSE responses retain their body bytes. A selected non-SSE response must have HTTP 200, a single `application/json` media type, identity encoding, known nonzero length, matching JSON-RPC 2.0 ID and supported text blocks. The result accepts only `content` and an optional boolean `isError`. Each block contains only `type: "text"` and `text`. The read deadline is 30 seconds. Input and rewritten output each have a 64 KiB limit.
4. **Deliver or withhold.** Unchanged content keeps its original bytes. A rewrite recalculates `Content-Length`, removes stale validators, sets `Cache-Control: no-store`, and audits `http_result_masked`. Unsupported results, read failures during inspection and oversized rewrites yield HTTP 200 with JSON-RPC `-32003`, the original ID, and an `http_result_withheld` audit record (`rule_id` = withhold reason). Framing rejections (`413`, `417`, `403`, etc.) increment `blocked_requests` and emit matching `rejected_*` audit records. This is a delivery failure after dispatch. Check for side effects before retrying. Connection and framing failures have separate HTTP error paths.

The [loopback E2E](../../../tests/guard_http_chaining.rs) verifies exact text reuse in concurrent sessions with reused request IDs. [Live client evidence](../../RUNTIME_GUARD.md#live-pilot-compatibility-matrix) distinguishes VS Code extension invocation from Copilot Chat.

---

## 5. Egress Wrapper Engine (`src/egress/proxy.rs`)

- **Cross-process policy handoff:** `scan --emit-egress-policy` writes the policy as TOML. A separate `wrap` invocation loads it and can restrict it further with `--override-policy`. The [child environment](../../../src/egress/proxy.rs) sets `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` and clears `NO_PROXY`, including lowercase variants. Only traffic sent through the proxy is subject to its policy.
- **Hardened HTTP framing & tunnel pinning:**
  - Incremental header read up to `MAX_HEADER_BYTES = 8192` with `10s` read timeout (`408` / `431` / `400`).
  - `Transfer-Encoding` rejected (`501`), strict `Content-Length <= 10 MiB` (`413`), unsupported `Expect` (`417`), bounded request-body drain on error responses (preventing TCP `RST`), RFC 9110 hop-by-hop + `Connection:` token header stripping on requests and responses, and `Connection: close` rewriting preventing keep-alive smuggling.
  - `CONNECT` enforces IDNA UTS #46 normalization (shared via `src/net_policy.rs` with `SHIELD-013` and Runtime Guard SSRF checks), DNS re-resolution with IP pinning to the dial target, and forwarding of any buffered trailing bytes.
- **Audit guarantees (`AuditEntry`):**
  - Additive optional `outcome` and `http_status` fields (`skip_serializing_if = "Option::is_none"`).
  - Policy denials (`403`), generated gateway errors (`502` including upstream `Content-Length` + `Transfer-Encoding` smuggling), and upstream header timeouts (`504`) are written when audit logging is enabled, even if allowed-request logging is off. Write outages log to `stderr` once per outage and once on recovery.

---

## 6. Module DAG & CI Verification Gates

- **Single-crate DAG:** `agent-shield` stays a single crate with **`0`** production multi-node SCCs inside `src/`, enforced via leaf modules [semantics.rs](../../../src/semantics.rs), [net_policy.rs](../../../src/net_policy.rs), [atomic_io.rs](../../../src/atomic_io.rs), [sanitizer_policy.rs](../../../src/ir/sanitizer_policy.rs), [mod.rs](../../../src/analysis/composite_flow/mod.rs), and [inventory.rs](../../../src/adapter/inventory.rs).
- **CI Cargo feature matrix ([feature-matrix.yml](../../../.github/workflows/feature-matrix.yml)):** tests `--no-default-features` and checks `python`, `typescript`, `runtime`, isolated `runtime-guard`, and `runtime,runtime-guard` with `--locked` across two lean jobs.
- **Quality & Release gates:** `cargo fmt --check`, `cargo clippy --all-features --locked -- -D warnings`, Node 24 SHA-pinned Actions, CodeQL v4, native `ubuntu-24.04-arm` Linux ARM64 release builds, `check-release-invariants.sh`, and 7-channel release verification.


### BPMN Traceability

The [CI job](../../../.github/workflows/ci.yml) checks the v1.2.4 control matrix ([agentshield-v1.2.4-source-map.json](../agentshield-v1.2.4-source-map.json)) against the 31-diagram OMG BPMN 2.0.2 model ([agentshield-v1.2.4-processes.bpmn](../agentshield-v1.2.4-processes.bpmn)). The [checker](../../../.github/scripts/check-bpmn-traceability.py) resolves control IDs and source/test anchors, groups distinct tests by Cargo target, and requires exactly one passing result per target and test name under `--all-features`. Missing, ignored, failed or duplicate results fail the check. A shared test may support multiple controls. The [checker tests](../../../.github/scripts/test_bpmn_traceability.py) guard against removed controls and empty evidence. Human review still checks the correspondence between assertions and prose.
