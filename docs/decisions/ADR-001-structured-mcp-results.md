# ADR-001: Structured MCP Tool Result Redaction Contract

- **Status:** Accepted
- **Date:** 2027-01-02
- **Related:** [Issue #108](https://github.com/aiconnai/agentshield/issues/108), [Issue #132](https://github.com/aiconnai/agentshield/issues/132), [`docs/RUNTIME_GUARD.md`](../RUNTIME_GUARD.md)

## Context

In MCP `2025-11-25` (Streamable HTTP `POST /mcp`), tool responses may return:

1. Plain `content` blocks of type `"text"` (e.g. `{"content": [{"type": "text", "text": "..."}]}`).
2. `structuredContent` objects alongside an optional text mirror in `content`.
3. Mixed non-text content blocks (`image`, `audio`, `resource`, `resource_link`, signed/chunked/transformed HTTP payloads).

When `agentshield guard --mcp-proxy --redact-response-tools <tool>` is opted in for a specific tool, rewriting a structured or mixed JSON-RPC payload naively risks:

- **Silent data corruption** (loss of numeric precision like `1.00`, JSON key ordering, Unicode escaping, or schema validation failures against the tool's declared `outputSchema`).
- **Partial secret leakage** (masking `content[0].text` while leaving the raw secret inside `structuredContent` or an embedded binary/resource block).

## Decision

AgentShield retains the **fail-closed text-only boundary** as the default and only supported transformation contract for `--redact-response-tools` in `v1.x`:

| Response shape (for an opted-in tool) | Guard behavior | HTTP / JSON-RPC result |
|---|---|---|
| Plain `content` array containing only `{"type": "text", "text": "..."}` with no secrets matched | **Unchanged** (byte-exact pass-through) | Original status, headers, and exact response bytes |
| Plain `content` array containing only `{"type": "text", "text": "..."}` with secret pattern matched | **Masked** (`[REDACTED_BY_AGENTSHIELD]`) | Rewritten JSON body, recalculated UTF-8 `Content-Length`, `Cache-Control: no-store`, audited as `http_result_masked` |
| Response carrying `structuredContent` (with or without text mirror) | **Withheld (fail-closed)** | JSON-RPC error `-32003` without leaking body, audited as `http_result_withheld` |
| Mixed `content` (e.g. `text` + `image`/`resource`/`audio`) | **Withheld (fail-closed)** | JSON-RPC error `-32003` without leaking body, audited as `http_result_withheld` |
| Unsupported HTTP framing (`chunked`, non-identity `Content-Encoding`, `Cache-Control: no-transform`, body > `64 KiB`, non-`200` status, or JSON-RPC batch containing a selected tool) | **Withheld / Rejected (fail-closed)** | JSON-RPC error `-32003` (or pre-forward `-32600` for batches), audited |
| Unselected tools (default) | **Not transformed** | Original bytes forwarded untouched |

## Rationale

1. **Zero silent leakage:** Withholding `structuredContent` and mixed blocks guarantees a secret can never slip past redaction via a parallel structured field or binary mirror.
2. **Zero silent schema breakage:** Clients declaring strict `outputSchema` validation fail explicitly with `-32003` rather than receiving silently mutated JSON values that break downstream parsers or corrupt financial/numeric fields.
3. **Predictable migration path:** Any future opt-in structured redaction mode (tentatively `--redact-structured-mode=json-strings`, gated behind explicit opt-in) must satisfy three prerequisites before shipping:
   - Schema-preserving string-leaf rewriting that never coerces numbers/booleans/nulls or drops unknown object fields.
   - Synchronized redaction of both `structuredContent` and any `content` text mirror (withholding if synchronization cannot be proven).
   - End-to-end live pilot verification across representative MCP clients (Claude Code, Cursor, VS Code, Copilot Chat).

## Verification & Regression Coverage

The contract above is enforced by live HTTP proxy integration tests:

- [`tests/guard_structured_results.rs`](../../tests/guard_structured_results.rs):
  - `structured_result_with_text_mirror_is_withheld_only_when_selected` (verifies byte-exact passthrough when unselected, `-32003` withholding with zero secret leak when selected).
  - `mixed_text_and_image_result_is_withheld_only_when_selected` (verifies mixed `text` + `image` responses are withheld when selected and preserved verbatim when unselected).
- [`tests/guard_http_chaining.rs`](../../tests/guard_http_chaining.rs):
  - `streamable_http_chains_original_text_by_default` and `streamable_http_isolates_selected_and_unselected_chains` (verifies unchanged and masked plain-text tool chaining).
- [`tests/guard_session_isolation.rs`](../../tests/guard_session_isolation.rs):
  - `withholding_one_session_does_not_affect_other_calls_with_the_same_string_id`.
