# AgentShield v1.2.0 OMG BPMN 2.0 Architecture & Process Guide

> **Model:** [agentshield-v1.2.0-processes.bpmn](agentshield-v1.2.0-processes.bpmn) | **Vector SVG:** [agentshield-v1.2.0-processes.svg](agentshield-v1.2.0-processes.svg) | **PNG:** [agentshield-v1.2.0-processes.png](agentshield-v1.2.0-processes.png)  
> **Codebase release baseline:** `aiconnai/agentshield` `v1.2.0` (`cde5317` on `main`, post-`P0`/`P1`/`P2` hardening `6fd5a08..2dc25e4`)  
> **Related views:** Frozen `v1.1.1` AS-IS baseline ([agentshield-processes.bpmn](agentshield-processes.bpmn), [agentshield-bpmn-guide.md](agentshield-bpmn-guide.md)) and hierarchical TO-BE views ([to-be/README.md](to-be/README.md), [to-be/CONTRACTS.md](to-be/CONTRACTS.md)).

---

## 1. Collaboration Overview (5 Pools, 18 Lanes, 161 Flow Nodes)

| Pool ID | Pool Name | Lanes | Core Responsibility (`v1.2.0`) |
|---|---|---:|---|
| `Pool_Ecosystem` | External Ecosystem, Developers, Action & MCP Clients | 3 | Operator CLI/Git triggers, hardened `action.yml` (`scan-outcome` + `effective-findings` + dynamic PR comment footer), VS Code Extension / Python SDK diagnostics, and MCP Streamable HTTP / SSE clients |
| `Pool_StaticScanner` | AgentShield CLI Dispatcher, Static Scanner, Discovery, Fix & Certify | 8 | Clap CLI dispatch, `cli::discovery` (`agentshield.discovery/v1`), single-read `ResolvedPolicy::resolve` + `scan_with_resolved_policy`, unified `8 MiB` `walk::read_source_file` + `CoverageRecorder` + `McpAdapter` `FileInventory`, language-dispatched parsers, acyclic IR/interprocedural/composite flow (`0` production SCCs), fail-closed explicit custom rules (`--rules-dir` / `[rules].custom_dir`), SARIF (`effective_findings`), `fix`, and Ed25519 DSSE v2 `certify` |
| `Pool_RuntimeGuard` | Runtime Guard & MCP Proxy (Stdin, Stdio & Streamable HTTP/SSE) | 3 | Fail-closed `validate_guard_mode()` CLI gate (`GuardMode::HttpProxy \| McpProxy \| Stdin`, exit `2` on invalid/conflicting flags or lone `--listen`/`--target`), `--stdin` (`<= 1 MiB`), `--mcp-proxy` stdio bridge (`exit 3` on block), and `--listen --target` Streamable HTTP (`/mcp`) + HTTP/SSE reverse proxy (`10 MiB` cap, `Origin` check, `Mcp-Session-Id`, chunked SSE redaction) |
| `Pool_EgressWrap` | Egress Proxy Wrapper (`agentshield wrap`) | 2 | Policy load (`DataStore_EgressPolicy` TOML + `--override`), child `HTTP(S)_PROXY` steering (`ALL_PROXY`/`NO_PROXY` stripped), bounded `read_http_head` (`<= 8 KiB`, `10s` timeout), `Content-Length <= 10 MiB`, `Transfer-Encoding` `501` rejection, pinned IP `CONNECT` forwarding buffered trailing bytes, and structured `AuditEntry` logging (`outcome` + `http_status`) across allow/block/DNS/connect outcomes |
| `Pool_CICD` | GitHub Actions CI/CD & 7-Channel Release Pipeline | 2 | Parallel CI (`1,074` all-feature + `888` no-default-features tests + doc-tests), 6-feature Cargo matrix (including isolated `runtime-guard`), CodeQL v4/Semgrep/Gitleaks/self-scan, `check-release-invariants.sh` (`v1.2.0` + dynamic Action footer), and 7-channel release |

---

## 2. Key `v1.1.1 -> v1.2.0` Architectural Deltas

1. **GitHub Composite Action Outcomes & Comment Gating (`Pool_Ecosystem::Lane_Eco_Action`, `action.yml`)**
   - `Act_RecvScan` consumes `exit-code`, `scan-outcome` (`passed`, `failed_policy`, `no_adapter_allowed`, `no_adapter_error`, `scan_error`), `sarif-file`, `finding-count`, and `effective-findings` (from SARIF `runs[0].properties`).
   - `Act_GwComment` routes on `scan-outcome` rather than SARIF count alone: location-less failures (such as `SHIELD-008`) and scan/NoAdapter errors produce explicit failure/error PR comments instead of false-green pass summaries, and PR comment footers render `steps.version.outputs.version` dynamically.
2. **Single-Read Trust Resolution & Doctor Trust Notice (`Pool_StaticScanner::Lane_Stat_Trust`, `Lane_Stat_CLI`)**
   - `scan` and `certify` resolve policy once via `ResolvedPolicy::resolve` + `scan_with_resolved_policy`, removing double-read TOCTOU windows and emitting stderr-only notices when untrusted target `.agentshield.toml` files are ignored.
   - `agentshield doctor` (`Stat_CmdSetup` + `Annot_DoctorTrust`) surfaces `target_config_trusted_by_default` and `target_config_trust_note` (`Trust notice:` on console) whenever an external target config would be ignored by a default `scan`.
3. **Unified Adapter Coverage, `FileInventory` & Precedence (`Pool_StaticScanner::Lane_Stat_Adapters`)**
   - All `11` adapters (including `CursorRules` and `GptActions`) use unified `8 MiB` capped reads via `walk::read_source_file` / coverage helpers with consistent `CoverageRecorder` parity for `certify`, plus single-walk `FileInventory` in `McpAdapter`.
   - `Stat_GwNoAdapter` locks `NoAdapter` precedence ahead of missing `--baseline`.
4. **Acyclic Analysis Modules & Split Custom Rule Loading (`Lane_Stat_Analysis`, `Lane_Stat_Rules`)**
   - Shared semantics (`src/semantics.rs`), `src/ir/sanitizer_policy.rs`, and `src/analysis/composite_flow/mod.rs` eliminate all multi-node production module cycles (`0` prod SCCs).
   - `Rul_GwCustom` separates **explicit** custom rules (`--rules-dir`, `[rules].custom_dir`, `agentshield rules --rules-dir` -> fail-closed `Err(Config)` exit `2` via `load_custom_rules_from_dir_strict`) from **implicit** `.agentshield/rules/` (deterministic order, `tracing::warn!` skip invalid sibling files).
5. **Fail-Closed Runtime Guard Mode Validation (`Pool_RuntimeGuard::Lane_Rt_Stdin`)**
   - `validate_guard_mode()` executes at `Rt_GwFeature` before transport dispatch: lone `--listen` or `--target`, conflicting transport flags, `-- <server>` without `--mcp-proxy`, `--audit-log`/`--allowed-origin` outside HTTP/SSE, or `--listen --target` without the `runtime` feature all fail closed with exit `2` (`Rt_CfgErrEnd`) instead of falling through to stdin.
6. **Hardened Egress HTTP Proxy Framing & Audit Consistency (`Pool_EgressWrap::Lane_Egr_Proxy`)**
   - `Egr_ParseReq` performs bounded incremental `read_http_head` (`<= 8 KiB`, `10s` timeout -> `408`/`431`/`400`), rejects plain HTTP `Transfer-Encoding` (`501`), enforces `Content-Length <= 10 MiB` (`413`), forces `Connection: close`, and forwards buffered trailing `CONNECT` bytes using the pinned upstream IP.
   - `Egr_AuditAllow` (`allowed` / `200`), `Egr_Deny403` (`blocked` / `403`), `Egr_Unres502` (`dns_unresolvable` / `502`), and `Egr_Conn502` (`connect_failed` / `502`) emit consistent `AuditEntry` records with additive `outcome` and `http_status` fields.

---

## 3. `v1.2.0` Exit Code Contract Across Commands

| Command / Surface | `0` | `1` | `2` | `3` | Pass-through / Other |
|---|---|---|---|---|---|
| `scan` / `quickstart` | Verdict pass (`NoAdapter` allowed only in `quickstart`) | Verdict fail (`>= fail_on`) | CLI parse error, `ShieldError::Config` (incl. explicit `--rules-dir` errors), `NoAdapter` on `scan` / `--explain`, baseline/render IO error | — | Rust panic `101` |
| `init` / `ci install` / `doctor` / `rules` | Success | Overwrite refused (no `--force`) | Config / IO error (incl. invalid explicit `--rules-dir`) | — | — |
| `discover` | `agentshield.discovery/v1` emitted | — | Explicit `--root` error / non-Unix gate | — | — |
| `fix` | `0` | — | Parse/IO error before return | — | — |
| `certify` | Attestation emitted & policy pass | Findings fail policy gate | Sign/config error | — | — |
| `guard` (`stdin` / `mcp-proxy` / HTTP) | Allow / Warn / clean HTTP shutdown | — | `ShieldError::Config` (`validate_guard_mode` failure or missing `runtime`) | `GUARD_BLOCK_EXIT` (`stdin` block/invalid-input or `stdio` block) | `run_transport` forwards child code if unblocked |
| `wrap` | — | — | Policy load/bind error | — | Propagates wrapped child exit code |

---

## 4. OMG BPMN 2.0 Validation & Export Summary

Validated with zero structural, semantic, gateway-default, overlap, or lane-containment errors:
- **Pools / Processes:** `5` (`18` lanes total)
- **Flow Nodes:** `161` (`8` `startEvent`, `23` `endEvent`, `46` `exclusiveGateway`, `5` `parallelGateway`, `39` `serviceTask`, `14` `sendTask`, `7` `receiveTask`, `19` `task`)
- **Connections & Artifacts:** `199` `sequenceFlow`, `26` `messageFlow`, `3` `dataStoreReference` (across `2` root `dataStore` definitions), `6` `textAnnotation`, `10` associations (`193` `BPMNShape`, `235` `BPMNEdge`)
- **Vector & Raster Reproduction:**
  ```bash
  rsvg-convert -z 1.5 docs/architecture/agentshield-v1.2.0-processes.svg -o docs/architecture/agentshield-v1.2.0-processes.png
  ```
