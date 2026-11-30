# AgentShield Architecture Contracts (TO-BE Baseline)

> **Codebase alignment:** `aiconnai/agentshield` (`main` at `ac724e7`, post-`P0`/`P1`/`P2` adjustments)  
> **Scope:** Cross-boundary contracts shared across CLI/SDK/Action surfaces, Static Engine, Runtime Guard Engine, Egress Engine, and CI/CD.

---

## 1. Execution Outcomes & Exit Codes

All internal stages return typed `Result<T, ShieldError>` or structured outcome values to the outer command boundary (`src/bin/cli.rs`, `action.yml`). Exit-code translation happens once at the outer dispatcher boundary—never inside parsers, detectors, or adapters.

| Surface / Command | `0` | `1` | `2` | `3` | Pass-through / Other |
|---|---|---|---|---|---|
| `scan` / `quickstart` | Policy `verdict.pass` | Policy gate fail (`>= fail_on`) | CLI parse, `ShieldError::Config`, `NoAdapter` (`--explain` / missing baseline checked after adapter), IO/render error | — | `101` on Rust panic |
| `certify` | Attestation emitted & policy pass | Findings fail policy gate | Sign / config / `NoAdapter` error | — | — |
| `fix` | Completed (`FixResult` applied/previewed) | — | Parse / config / IO error | — | — |
| `discover` | `agentshield.discovery/v1` emitted (soft profile warnings allowed) | — | Explicit `--root` open failure or Unix path-gate error | — | — |
| `doctor` | Diagnostics report emitted (incl. `target_config_trust_note`) | — | Config load failure (`--config`) | — | — |
| `init` / `ci install` | Artifact written cleanly | Overwrite refused without `--force` | Config / IO error | — | — |
| `rules` | Rules listed cleanly | — | Strict `--rules-dir` missing / non-directory / invalid rule | — | — |
| `guard` (`--stdin` / `--mcp-proxy` / `--listen --target`) | `allow` / `warn` / clean HTTP SIGINT shutdown | — | `GuardMode` conflict/incomplete flags (`exit 2`), or `--listen --target` without `runtime` feature | `GUARD_BLOCK_EXIT` (`--stdin` block or invalid/oversized input; `--mcp-proxy` shutdown after any block) | `run_transport` forwards unblocked child exit code |
| `wrap` | — | — | Policy load / override merge / listener bind error | — | Propagates wrapped child exit code |

### GitHub Action (`action.yml`) Contract
- **Primary & additive outputs:**
  - `scan-outcome`: `passed` | `failed_policy` | `no_adapter_allowed` | `no_adapter_error` | `scan_error`.
  - `effective-findings`: parsed from SARIF `runs[0].properties`, ensuring location-less rules (such as `SHIELD-008`) are counted even though SARIF omits location-less result entries.
- **PR comment gating:** never posts a false-green comment when exit `!= 0`, when `effective-findings > 0`, or when `strict=false` hits `no_adapter_allowed`.
- **Fail-closed strictness:** `strict=false` suppresses exit `2` **only** when stderr reports `No suitable adapter found`; config errors, crashes (`134`), and policy failures (`1`) fail the Action step.

---

## 2. Policy, Trust & Custom Rules (`src/config/trust.rs`, `src/rules/custom.rs`, `src/lib.rs`)

- **Single policy resolution:** `ResolvedPolicy::resolve` + `scan_with_resolved_policy` resolve `.agentshield.toml` and rules paths once per `scan` / `certify` invocation (eliminating TOCTOU double-reads).
- **Target trust boundary:** `.agentshield.toml` and `.agentshield/rules/` inside the target tree are ignored unless canonicalized `scan_root == cwd`, `--trust-target-config` is set, or explicit `--config` / `--rules-dir` are passed.
  - Ignored-policy notices go **strictly to `stderr`** (never injected into JSON, SARIF, or HTML report files).
  - `doctor` (`src/doctor.rs`) exposes additive `target_config_trusted_by_default` and `target_config_trust_note` (printed as `Trust notice:` on console) so operators see beforehand whether an external `.agentshield.toml` would be ignored.
- **Custom rules contract:**
  - **Explicit paths** (`--rules-dir`, `[rules].custom_dir`, and `agentshield rules --rules-dir`): loaded via `load_custom_rules_from_dir_strict` / `RuleEngine::load_custom_rules_from_strict` — fails closed with `ShieldError::Config` (`exit 2`) if missing, not a directory, unreadable, or containing invalid YAML/JSON/regex.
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
  - `read_file_capped_with_coverage` records `Truncated` / `Unreadable` into the scan's `CoverageRecorder`.
  - `read_file_capped_for_detect` enforces the same `8 MiB` cap during speculative `detect()` probes without recording false `Unreadable` entries on absent optional files.
  - All 11 adapters (including `CursorRules` and `GptActions`) use `walk::read_source_file`, keeping `ScanCoverage` and `certify`'s `source_files` manifest identical.

---

## 4. Runtime Guard Engine (`src/runtime/`, `src/bin/cli.rs`, `src/bin/cli/runtime.rs`)

- **CLI mode validation (`GuardMode` + `validate_guard_mode`):** rejects incomplete `--listen` / `--target` pairs, conflicting flags (`--stdin` + `--mcp-proxy` / `--listen`), `-- <server>` without `--mcp-proxy`, and HTTP-only flags (`--audit-log`, `--allowed-origin`) outside `--listen --target` with exit code `2`.
- **Compile-time feature split:** `runtime-guard` enables `--stdin` and `--mcp-proxy`; `--listen --target` additionally requires `runtime` (`ShieldError::Config`, exit `2` when absent).
- **Transport invariants:**
  - `--stdin`: capped at `1 MiB` (`GUARD_STDIN_MAX_BYTES`), fail-closed (`AGENTSHIELD-RUNTIME-INVALID-INPUT`, exit `3`).
  - `--mcp-proxy`: stdio JSON-RPC bridge; blocked `tools/call` returns JSON-RPC error `-32001` without forwarding, redacts downstream stdout secrets, and returns exit `3` at shutdown if any block occurred.
  - `--listen --target`: Streamable HTTP (`/mcp`) + HTTP/SSE reverse proxy enforcing RFC 9112 (`Transfer-Encoding` rejected, strict `Content-Length <= 10 MiB`), `Origin` DNS-rebinding protection (`403`), `Mcp-Session-Id` validation (`400`), raw forwarding for non-SSE bodyless methods, SSE `data:` frame redaction, and clean shutdown response to operator.

---

## 5. Egress Wrapper Engine (`src/egress/proxy.rs`)

- **Cross-process policy handoff:** Static scan `--emit-egress-policy` writes `DataStore_EgressPolicy` TOML; `wrap` loads it independently and intersects `--override` rules (`HTTP(S)_PROXY` set on child, `ALL_PROXY` / `NO_PROXY` stripped).
- **Hardened HTTP framing & tunnel pinning:**
  - Incremental header read up to `MAX_HEADER_BYTES = 8192` with `10s` read timeout (`408` / `431` / `400`).
  - `Transfer-Encoding` rejected (`501`), strict `Content-Length <= 10 MiB` (`413`), and `Connection: close` rewriting preventing keep-alive smuggling.
  - `CONNECT` enforces IDNA UTS #46 normalization, DNS re-resolution with IP pinning to the dial target, and forwarding of any buffered trailing bytes.
- **Audit guarantees (`AuditEntry`):**
  - Additive optional `outcome` and `http_status` fields (`skip_serializing_if = "Option::is_none"`).
  - Policy denials (`403`) and upstream/DNS failures (`502`: `dns_unresolvable`, `connect_failed`) are always written when audit logging is enabled, even if allowed-request logging is off.

---

## 6. Module DAG & CI Verification Gates

- **Single-crate DAG:** `agent-shield` stays a single crate with **`0`** production multi-node SCCs inside `src/`, enforced via leaf [semantics.rs](file:///Users/ronaldo/Projects/_aiconnai/agentshield/src/semantics.rs), [sanitizer_policy.rs](file:///Users/ronaldo/Projects/_aiconnai/agentshield/src/ir/sanitizer_policy.rs), [mod.rs](file:///Users/ronaldo/Projects/_aiconnai/agentshield/src/analysis/composite_flow/mod.rs), and [inventory.rs](file:///Users/ronaldo/Projects/_aiconnai/agentshield/src/adapter/inventory.rs).
- **CI Cargo feature matrix ([feature-matrix.yml](file:///Users/ronaldo/Projects/_aiconnai/agentshield/.github/workflows/feature-matrix.yml)):** tests/checks `--no-default-features`, `python`, `typescript`, `runtime`, isolated `runtime-guard`, and `runtime,runtime-guard` with `--locked`.
- **Quality & Release gates:** `cargo fmt --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings`, Node 24 SHA-pinned Actions, CodeQL v4, `check-release-invariants.sh`, and 7-channel release verification.
