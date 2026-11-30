# AgentShield OMG BPMN 2.0 Architecture & Process Guide

> **Artifact:** [agentshield-processes.bpmn](agentshield-processes.bpmn) | **Vector SVG:** [agentshield-processes.svg](agentshield-processes.svg) | **PNG:** [agentshield-processes.png](agentshield-processes.png)  
> **Codebase baseline:** `aiconnai/agentshield` (`main` at `beafd78`, post-`v1.1.1` + `v1.2.0` Streamable HTTP & Round-2 Python precision)  
> **Collection & review method:** 18 accepted `claude-sonnet-5-5` `medium` repository slice collectors (`C01`–`C11`, `C12A/B`, `C13`–`C15`, `C16A/B`) cross-verified by 4 `claude-sonnet-5-5` `xhigh` architecture reviewers (`R01B`, `R02`, `R03`, `R04`) and iteratively audited & refined to `VERDICT: PASS` across 6 `xhigh` BPMN 2.0 audits (`R05`, `R06`, `R07`, `R08`, `R09`, `R10`).

---

## 1. Collaboration Overview (5 Pools, 18 Lanes, 161 Flow Nodes)

| Pool ID | Pool Name | Lanes | Core Responsibility |
|---|---|---:|---|
| `Pool_Ecosystem` | External Ecosystem, Developers, Action & MCP Clients | 3 | CLI operator invocations, Git push/tag triggers, GitHub Composite Action (`action.yml`), VS Code Extension, Python SDK, and MCP clients (Claude Code / Cursor / VS Code) |
| `Pool_StaticScanner` | AgentShield CLI Dispatcher, Static Scanner, Discovery, Fix & Certify | 8 | `Cli::parse()`, compile-time feature routing, `cli::discovery` (private module), trust gate (`trust.rs`), `walk.rs` + 11 adapters, per-file language-dispatched parsers (Python/TS/Shell/JSON Schema), IR/taint/cross-file/interprocedural/composite analysis, rule engine (`001..037`), outputs + `DataStore_EgressPolicy` write, `fix`, and Ed25519 DSSE v2 |
| `Pool_RuntimeGuard` | Runtime Guard & MCP Proxy (Stdin, Stdio & Streamable HTTP/SSE) | 3 | Three separate transport execution paths under `guard`: one-shot `--stdin` JSON evaluator (`exit 3` on block or invalid input), `--mcp-proxy` stdio line/bidirectional bridge, and `--listen --target` Streamable HTTP (`/mcp`) + HTTP/SSE reverse proxy (`10 MiB` cap) with clean SIGINT reply to operator |
| `Pool_EgressWrap` | Egress Proxy Wrapper (`agentshield wrap`) | 2 | Policy load (reading `DataStore_EgressPolicy` TOML + `--override` merge), concurrent child execution (`HTTP(S)_PROXY` steering with `ALL_PROXY`/`NO_PROXY` stripped) paired with continuous HTTP/`CONNECT` IDNA UTS #46 + DNS re-resolved IP proxy loop and split `403`/`502` audit outcomes |
| `Pool_CICD` | GitHub Actions CI/CD & 7-Channel Release Pipeline | 2 | PR/`main` Node 24 + CodeQL v4 quality & security gates joined before `v*` tag checks, `check-release-invariants.sh`, and 7-channel distribution with explicit status/failure feedback to ecosystem |

---

## 2. Key Architectural Gates & Verified Nuances

1. **Compile-Time Feature Gates vs Runtime Dispatch (`src/bin/cli.rs`, `src/bin/cli/runtime.rs`, `src/error.rs`)**
   - `runtime-guard` compiles `guard` stdin and `--mcp-proxy` stdio modes.
   - `runtime` compiles `wrap` egress proxy and the HTTP/SSE + Streamable HTTP server (`mcp_proxy_http`).
   - Invoking `agentshield guard --listen ... --target ...` when `runtime-guard` is enabled without `runtime` returns `Err(ShieldError::Config)` (`ShieldError::exit_code() == 2` verified at `src/error.rs:42-44`). A lone `--listen` or `--target` without its pair falls through to `--mcp-proxy` or stdin.
   - `typescript` toggles `parser/typescript/scoped.rs` and `FsBindings` precision (leaving regex `fallback.rs` active when off) and gates `SHIELD-020` composite toxic flow (`observation_complete`).
2. **Trust Boundaries (`src/config/trust.rs`, `src/doctor.rs`, `src/discovery/`, `src/adapter/walk.rs`)**
   - `resolve_scan_policy` (`G1`..`G4`) ignores `.agentshield.toml` on untrusted targets unless `--trust-target-config` or an explicit `--config` is passed (`quickstart` and `suppress` intentionally set `trust_target_config: true`). Note from `R01B`: a relative `rules.custom_dir` in an explicit config currently resolves relative to `scan_root`.
   - `run_doctor` (`src/doctor.rs:32-37`) resolves `config_path.unwrap_or_else(|| target.join(".agentshield.toml"))` directly on the target directory rather than routing through `resolve_scan_policy`.
   - `cli::discovery` is binary-private (`#[path = "../discovery/mod.rs"]`), uses `O_NOFOLLOW` (`openat`) on Unix, treats profile-root open failures softly, treats explicit `--root` failures as hard errors (exit `2`), and emits `agentshield.discovery/v1` directly (exit `0`).
   - `walk.rs` enforces depth `<= 512`, `8 MiB` read caps, `.gitfile` linked-worktree checks, marker-gated dir pruning, and records events into `CoverageRecorder` (while `Cursor`/`GPT Actions` 1 MiB checks and dropped unsupported/unparsed files omit coverage records).
3. **Per-File Parsing, Sequential Rule Engine & Cross-Process Egress Policy (`src/lib.rs`, `src/analysis/`, `src/rules/`)**
   - Pipeline order: Adapter walk & read -> Per-file language dispatch (`Prs_LangJoin -> Prs_GwLang` across `Python`, `TypeScript`, `Shell`, `JsonSchema`, with unsupported languages dropped to `Prs_DropSilent`) + MCP composite toxic-flow candidate construction (`SHIELD-020`, `src/adapter/mcp/loader.rs:62`) -> Entry-point marking & cross-file sanitization -> IR `DataSurface` & capability projection -> Interprocedural call-graph (`depth <= 16`) -> Sequential Builtin/Context/Custom detectors (`SHIELD-001`..`037`, omitting location-less findings such as `SHIELD-008` in `sarif.rs:136` while still counting them toward `--fail-on`) -> `OVERLAPPING_RULE_PAIRS` suppression -> v2 fingerprints -> Baseline filter (before `--write-baseline`) & `fail_on` verdict -> Render / `--emit-egress-policy` (`DataStore_EgressPolicy` TOML on disk, read independently by `Pool_EgressWrap::Egr_LoadMerge` without blocking `wrap` on a live scan message).
4. **Runtime Guard Transport Separation (`src/runtime/`, `src/bin/cli/runtime.rs`)**
   - `--stdin`: reads `<= 1 MiB` (`GUARD_STDIN_MAX_BYTES`), fail-closed via `emit_invalid_guard_input` (`AGENTSHIELD-RUNTIME-INVALID-INPUT`, `GUARD_BLOCK_EXIT = 3` verified at `src/bin/cli/runtime.rs:16,53,299`), exits `0` (`allow`/`warn`) or `3` (`block`).
   - `--mcp-proxy`: continuous per-line/batch JSON-RPC loop; blocked `tools/call` emits `-32001` without forwarding, flags exit `3` at shutdown (`Rt_GwStdioExit`), and continues proxying subsequent lines while redacting downstream stdout lines.
   - `--listen & --target`: continuous TCP accept loop enforcing RFC 9112 (`Transfer-Encoding` rejected, strict `Content-Length`, `MAX_HTTP_BODY_BYTES = 10 * 1024 * 1024` verified at `src/runtime/mcp_proxy_http/types.rs:13`), `Origin` DNS-rebinding check (`403`), `Mcp-Session-Id` validation (`400`), forwarding bodyless non-SSE `GET`/`HEAD`/`OPTIONS`/`DELETE` directly (`Rt_HttpRawFwd -> MF_GuardRaw_To_McpClient`), running `decide()` on `POST` JSON/batches (`200 -32001` / `202` on block), redacting chunked/close-delimited SSE `data:` frames, and replying cleanly on shutdown (`Rt_HttpEnd -> MF_RtHttpEnd_To_Eco`).
5. **Egress Proxy Audit & Connect Behaviour (`Pool_EgressWrap`)**
   - `Egr_GwConnect` splits upstream dial failures (`Egr_Conn502`, returns `502` with no audit entry) from successful tunnels (`Egr_AuditAllow`, logs `"allowed"`).
   - `Egr_GwDenyKind` splits policy denials (`Egr_Deny403`) from unresolvable DNS lookups (`Egr_Unres502`), which return `502 Bad Gateway` while writing an `AuditEntry` with verdict `"allowed"` (noted by `R04`/`R07`–`R10`).
6. **GitHub Action Contract Nuance (`action.yml` & `src/output/sarif.rs`)**
   - `strict=false` downgrades exit `2` only when stderr contains `"No suitable adapter found"`; exit `134` or config errors fail the step.
   - `sarif.rs` omits location-less findings (such as `SHIELD-008`), which still count toward `--fail-on` thresholds; `action.yml` comment gating currently relies on SARIF finding counts (`As-is` false-green risk if exit `!= 0` or `SHIELD-008` alone fails).
7. **Exit Code Legend Across Commands**

| Command / Surface | `0` | `1` | `2` | `3` | Pass-through / Other |
|---|---|---|---|---|---|
| `scan` / `quickstart` | Verdict pass (or unverified `quickstart` NoAdapter) | Verdict fail (`>= fail_on`) | CLI parse, `ShieldError::Config`, `--explain` NoAdapter, baseline/render IO err | — | Rust panic `101` |
| `init` / `ci install` | Written cleanly | Overwrite refused (no `--force`) | Config / IO error | — | — |
| `discover` | `discovery/v1` emitted (even soft diags) | — | Explicit `--root` or Unix gate error | — | — |
| `fix` | `0` (label unverified in final audit) | — | Parse/IO error before return | — | — |
| `certify` | Attestation emitted & policy pass | Findings fail policy gate | Sign/config error | — | — |
| `guard` (`stdin` / `mcp-proxy` / HTTP) | Allow / Warn / clean HTTP shutdown | — | `ShieldError::Config` / missing `runtime` (`src/error.rs:42`) | `GUARD_BLOCK_EXIT` (`stdin` block/invalid-input or `stdio` block) | `run_transport` forwards child code if unblocked |
| `wrap` | — | — | Policy load/bind error | — | Propagates wrapped child exit code |

---

## 3. OMG BPMN 2.0 Validation & Audit Status

Validated with [validate_bpmn.py](/Users/ronaldo/.gemini/antigravity/brain/5709ca3a-6257-4406-b629-e5a62ef6e6ba/scratch/bpmn-lot/validate_bpmn.py) and approved by final `xhigh` audit `R10` (`VERDICT: PASS`):
- **`0` structural and semantic errors** (`5` pools / processes, `18` lanes, `161` flow nodes, `198` sequence flows, `26` message flows, `3` `dataStoreReference` nodes across `2` root data stores, `6` text annotations, `10` associations, `193` `BPMNShape` elements, `234` `BPMNEdge` paths).
- Every splitting `exclusiveGateway` (`>= 2` outgoing) declares a condition-free `default` flow; `100%` lane geometry coverage; `incoming`/`outgoing` symmetry; typed `messageEventDefinition` on every message-touching start/end event; cross-process file persistence via `DataStore_EgressPolicy`.
