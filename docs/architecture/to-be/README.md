# AgentShield TO-BE Architecture (Hierarchical OMG BPMN 2.0 + Contracts)

> **Codebase alignment:** `aiconnai/agentshield` (`main` at `ac724e7`)  
> **Frozen AS-IS baseline:** [agentshield-processes.bpmn](../agentshield-processes.bpmn) ([SVG](../agentshield-processes.svg), [PNG](../agentshield-processes.png), [AS-IS Guide](../agentshield-bpmn-guide.md))  
> **Current implementation** — [Process guide after v1.2.4](../agentshield-v1.2.4-bpmn-guide.md) · [v1.2.2 contracts](CONTRACTS.md) · [v1.2.1 snapshot](../agentshield-v1.2.1-bpmn-guide.md)

---

## 1. Purpose of the TO-BE Decomposition

The AS-IS collaboration diagram captures the entire product in a single flat canvas (`5` pools, `18` lanes, `161` flow nodes, `51` gateways, `198` sequence flows, `26` message flows).  
This `to-be/` architecture preserves every capability, parser, trust boundary, runtime transport, egress defense, and release check while splitting responsibilities into **5 purpose-scoped OMG BPMN 2.0 diagrams** (`17–26` flow nodes per view) connected by OMG `callActivity` boundaries and explicit [CONTRACTS.md](CONTRACTS.md):

| Diagram | BPMN 2.0 XML | Vector SVG | Pools | Lanes | Flow Nodes | Gateways | Sequence Flows | Message Flows | Scope |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| **00. Overview** | [00-overview.bpmn](00-overview.bpmn) | [00-overview.svg](00-overview.svg) | 2 | 4 | 18 | 4 | 21 | 2 | CLI/SDK/Action invocation -> `callActivity` engines -> single outer `ExecutionOutcome` exit/Action mapper |
| **01. Static Analysis** | [01-static-analysis.bpmn](01-static-analysis.bpmn) | [01-static-analysis.svg](01-static-analysis.svg) | 2 | 4 | 26 | 6 | 30 | 2 | Single `ResolvedPolicy`, `FileInventory` / `walk.rs` (`8 MiB`), `NoAdapter` precedence, strict vs implicit custom rules, zero-SCC IR/rules pipeline, `certify`/`fix`/`--emit-egress-policy` |
| **02. Runtime Guard** | [02-runtime-guard.bpmn](02-runtime-guard.bpmn) | [02-runtime-guard.svg](02-runtime-guard.svg) | 2 | 4 | 22 | 5 | 25 | 2 | `GuardMode` CLI validation (`exit 2`), feature gate, `--stdin` (`<= 1 MiB`), `--mcp-proxy` stdio, `--listen --target` Streamable HTTP/SSE |
| **03. Egress Wrap** | [03-egress-wrap.bpmn](03-egress-wrap.bpmn) | [03-egress-wrap.svg](03-egress-wrap.svg) | 2 | 3 | 20 | 4 | 22 | 5 | `DataStore_EgressPolicy` merge, `read_http_head` (`8 KiB`/`10s`), `501`/`413`/`Connection: close`, IDNA/DNS IP pinning, guaranteed `403`/`502`/`200` `AuditEntry` |
| **04. CI/CD & Distribution** | [04-cicd-distribution.bpmn](04-cicd-distribution.bpmn) | [04-cicd-distribution.svg](04-cicd-distribution.svg) | 2 | 3 | 17 | 3 | 17 | 3 | Isolated from runtime views: 6-feature Cargo matrix (incl. isolated `runtime-guard`), Node 24/CodeQL v4, tag invariants, 7-channel release |

---

## 2. AS-IS vs TO-BE Comparison

| Metric | AS-IS (Single Monolithic Diagram) | TO-BE (5 Hierarchical Views + `CONTRACTS.md`) |
|---|---|---|
| **Diagrams / Views** | `1` diagram (`161` flow nodes together) | `5` focused views (`17`–`26` flow nodes per view) |
| **OMG Hierarchy (`callActivity`)** | `0` (`process`-level flat spiderweb) | `4` `callActivity` nodes in `00-overview` |
| **Lanes per Diagram** | `18` in one canvas (`8` in scanner alone) | `3`–`4` per diagram (`max 4`) |
| **Outcome / Exit Coupling** | `Stat_ExitMapper` with `15` incoming arrows | Single outer `ExecutionOutcome` boundary + [CONTRACTS.md](CONTRACTS.md) |
| **CI/CD Separation** | Coupled to CLI/runtime canvas | Dedicated `04-cicd-distribution` collaboration |

---

## 3. Validation Status

All 5 `.bpmn` files passed strict OMG BPMN 2.0 structural/semantic validation (`validate_bpmn.py`: `0` errors across all 5 files), geometric containment/non-overlap verification (`0` bounding-box overlaps, `0` out-of-lane nodes), and SVG XML validation (`0` parse errors).
