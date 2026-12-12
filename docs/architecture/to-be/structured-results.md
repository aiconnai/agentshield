# Structured MCP results over HTTP

**Proposal only.** No new configuration or structured masking is enabled by this document.

## Current boundary

The [HTTP contract](CONTRACTS.md) selects exact tool names with
`[runtime.proxy].redact_http_response_tools` (empty by default). After dispatch, a selected
non-SSE JSON response with `result.structuredContent` is withheld even if its text is safe.
A text block alongside an image is also unsupported. The client receives HTTP 200 with
JSON-RPC error `-32003`, the request ID, reason `unsupported_tool_result` and
`upstream_may_have_executed: true`. Unselected calls retain the original body bytes.
[Loopback tests](../../../tests/guard_structured_results.rs) exercise both shapes through
the public proxy. They characterize this boundary only.

## Proposed opt-in profile

Keep the [existing routing and transport checks](../../../src/runtime/mcp_proxy_http/response_redaction.rs).
Policy blocks still precede dispatch. Reject selected batches and missing or ambiguous
routing as today. Change only single selected `tools/call` responses on non-SSE HTTP.
Leave stdio, SSE, unselected calls and the existing text-only path unchanged.

Require a separate operator-approved profile per upstream, protocol version and exact
selected tool. Pin the reviewed output schema and a finite list of string paths.
Use JSON Pointer escaping for property names and a separate array-item selector
that visits every element. Reject profiles with unresolved paths, ambiguous selectors,
or incompatible types at load time. Bind the profile snapshot to the forwarded call.
Never infer authorization from the returned data or look up calls by ID alone.
Without an active matching profile retain today's withholding behavior.

1. **Validate before release.** Buffer the entire eligible response. Keep the 30-second
   read deadline and 64 KiB input and serialized output caps. Require a unique-key
   JSON-RPC 2.0 object containing only the matching typed ID, version and result.
   Require an object-valued `structuredContent`, a `content` array and optional boolean
   `isError` in the result. Withhold structured errors (`isError: true`), unknown fields,
   duplicate decoded keys at any depth, metadata, binary blocks and embedded resources.
2. **Constrain the schema.** Require a verified match between the tool's advertised
   `outputSchema` and the local pin for the active session. Invalidate on tool changes,
   session reset or profile replacement. Withhold on missing or stale evidence.
   Start with closed objects, homogeneous arrays and explicitly typed scalars.
   Reject unsupported keywords and external references. Validate both input and output
   against the same schema locally. Withhold on validation failure, including a mask
   that violates an enum, length or pattern constraint. Never relax the schema,
   coerce a value, drop a required field or fetch a schema over the network.
3. **Mask once.** Apply the current text redactor to each decoded string at approved
   paths. Withhold if a detected match occurs elsewhere, including a property name.
   Preserve keys, array order and cardinality, nulls, booleans, number tokens,
   untouched strings, ID and presence of optional fields. Preserve numeric precision
   through lossless parsing. If preservation cannot be proved, withhold.
4. **Keep both representations consistent.** Accept an empty content array or exactly
   one plain text block whose decoded text parses as a complete, duplicate-free JSON
   mirror of the original object. Compare recursively, ignoring object order and
   whitespace while requiring identical numeric tokens. Reject summaries, divergent
   mirrors, extra blocks and mixed content. When masking changes a value, regenerate
   the existing mirror from the masked object and verify equality again. Never add a
   missing mirror or send one representation before the other passes.
5. **Deliver atomically.** For a validated no-op forward the original bytes. On change,
   recalculate UTF-8 Content-Length, remove stale validators and set Cache-Control to
   `no-store`. Retain existing transport and size failure reasons. Map unsupported
   structured shapes, profile drift and schema failures to the current
   `unsupported_tool_result` error above. Never return partial content or fall back
   to the raw body on inspection failure. Framing and connection errors retain
   their existing HTTP paths.

## Chaining, evidence and rollback

For example, if an approved string contains `password=TEST-ONLY-123`, both the
structured value and its parsed mirror must read `password=[REDACTED:generic_secret]`.
A second tool receives the client-supplied masked value verbatim. Guard never stores a
reverse map or restores the original. Exclude tools requiring exact opaque tokens
from this pilot. A withheld response ends the chain. Reconcile upstream side effects
before retrying, especially for writes.

Record aggregate counts by outcome and fixed reason only for this profile. Keep
payloads, mirrors, paths, IDs, validation excerpts and matched values out of telemetry.
Pattern matching cannot guarantee removal of arbitrary secrets.

Before enabling one read-only canary, test successful nested rewrites, clean byte
preservation, schema drift, duplicate keys, mismatched mirrors, mixed blocks,
boundary sizes and concurrent chains reusing IDs across sessions. Verify the second
upstream request and inspect logs with synthetic markers. Stop on leaks, invalid
output, chain divergence or unexpected withholding. Disable the structured profile,
keep the tool selected, drain in-flight calls and replay the synthetic checks to
confirm withholding. Removing the tool from the selection would expose raw results.
