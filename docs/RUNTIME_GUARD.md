# Runtime Guard

## Status

Runtime guard support is experimental. AgentShield's stable contract remains offline static scanning and policy evaluation for AI agent extensions before they run.

The current scanner analyzes MCP servers, OpenClaw skills, CrewAI tools, LangChain tools, and related agent extension surfaces, then reports findings through console, JSON, SARIF, and HTML outputs. Runtime guard work extends that model incrementally; it does not redefine AgentShield as a hosted monitoring service, marketplace, or runtime sandbox.

## Shared policy event model

Runtime guard work uses one shared JSON event shape that can represent:

- Static scanner findings.
- Runtime guard observations.
- MCP proxy guard decisions.

The event model should carry common policy fields such as rule ID, severity, confidence, target, location or runtime context, evidence summary, remediation, and verdict. Static detection and runtime decisions should use the same policy concepts so users do not need separate mental models for scan-time and run-time enforcement.

Events may include sensitive runtime data, including tool arguments, prompts, paths, URLs, headers, or environment-derived values. Secret redaction must run before events are written to logs or structured output.

## Secret redaction

Runtime guard code must redact secrets in the events, findings, and diagnostics
it generates before writing them to stdout, stderr, or logs. Forwarded MCP
traffic follows the [handling rules for each transport](#mcp-traffic-by-transport).

Supported categories include OpenAI API keys, GitHub tokens, AWS access key IDs,
AWS secret access key key/value entries and high-confidence standalone AWS secret
access key values, bearer tokens, JWT-like tokens, PEM private key blocks,
basic-auth URL userinfo, Slack tokens, Google API keys, Stripe secret keys, and
generic `api_key`, `apikey`, `token`, `secret`, and `password` key/value
entries.

Runtime JSON event arguments are redacted with object-key context. Values under
secret-like keys such as `secret`, `password`, `passwd`, `pwd`, `token`,
`api_key`, `apikey`, `access_key`, `secret_access_key`,
`aws_secret_access_key`, `private_key`, `credential`, and `auth` are redacted
even when the value itself is not formatted as `key=value`. Matching is
boundary-aware so benign keys such as `secretary`, `tokenize`, `monkey`, and
`keynote` do not cause ordinary values to be redacted.

JSON redaction recursion is depth-bounded so deeply nested attacker-controlled
arguments cannot stack-overflow the process; the remaining subtree is scrubbed
iteratively at the bound, failing closed.

Secret redaction reports include only the secret kind and byte offsets from the
original field value. Reports must never include raw secret text.

## Feature gate

Runtime guard support is behind the opt-in Cargo feature `runtime-guard`. It is
not enabled by default.

Use `cargo run --features runtime-guard -- guard --stdin` during development, or
build/install AgentShield with `--features runtime-guard` if the guard CLI should
be available. Release builds use `--features full`, which includes
`runtime-guard`.

## CLI

`agentshield guard --stdin` reads one `RuntimeEvent` JSON document from stdin and
writes a pretty-printed `RuntimeGuardResult` JSON document to stdout.

Example:

```bash
printf '%s\n' '{"schema_version":"v1","source":"stdin","action":"network_request","tool_name":null,"command":null,"url":"http://169.254.169.254/latest/meta-data/","path":null,"arguments":{},"redacted":false}' | cargo run --features runtime-guard -- guard --stdin
```

The command exits `0` for `allow` and `warn` verdicts, exits `3` for `block`
verdicts, and exits `3` for fail-closed invalid input blocks.

Invalid input includes unsupported invocation, malformed JSON, truncated JSON,
non-UTF-8 stdin, and stdin larger than 1 MiB. These cases emit a synthetic
`RuntimeGuardResult` with `schema_version: "v1"`, `verdict: "block"`, and an
`AGENTSHIELD-RUNTIME-INVALID-INPUT` finding. Raw invalid stdin is never echoed in
the finding evidence.

This runtime guard CLI is experimental and does not alter AgentShield static
scanner output contracts for console, JSON, SARIF, or HTML reports.

## MCP proxy guard mode

MCP proxy guard mode (`agentshield guard --mcp-proxy`) is a local, offline proxy
that sits between an MCP client (the agent host) and an MCP server (the tool
provider). It observes each tool call, evaluates it against runtime policy, and
forwards or blocks it before the underlying server runs. The design
goal is to make tool-call risk visible at the one boundary where arguments, tool
metadata, and policy can be evaluated together — without hosted telemetry.

> Status: experimental implementation. AgentShield 0.8.6 implements the pure
> decision core, the 0.8.5 line-delimited stdio JSON-RPC loop, and a
> bidirectional stdio bridge that can spawn a downstream MCP server. It
> intentionally reuses the existing `guard --stdin` evaluation core
> (`evaluate_runtime_event`) so the proxy reuses, rather than re-implements,
> policy and redaction.

### Request/response flow

The proxy speaks MCP JSON-RPC on both sides. Request policy applies to
`tools/call`. Response handling depends on the transport.

```
agent host ──tools/call──▶ agentshield proxy ──(allow)──▶ MCP server
                                  │                            │
                                  │ evaluate (policy)          │ result
                                  ▼                            ▼
                            allow / warn / block ◀──forward result──
```

1. In transport mode, `agentshield guard --mcp-proxy -- <server cmd...>` spawns
   the downstream MCP server and bridges line-delimited stdio in both
   directions.
2. In line mode, `agentshield guard --mcp-proxy` keeps the 0.8.5 behavior: it
   reads one JSON-RPC message per line and emits `{"forward": <request>}` for
   allowed traffic so an external transport can forward it.
3. The proxy forwards `initialize`, `tools/list`, `resources/*`, `prompts/*`,
   and any non-call traffic without policy modification.
4. On a `tools/call` request it pauses forwarding and builds a `RuntimeEvent`
   from the JSON-RPC `params` (`name` → `tool_name`, `arguments` → `arguments`,
   plus any `command`/`url`/`path` extractable from the arguments).
5. It evaluates the event with the shared `evaluate_runtime_event` core, getting
   a `RuntimeGuardResult` (`allow` / `warn` / `block`) and a redacted event.
6. **Allow / warn**: the original (unmodified) request is forwarded to the
   downstream MCP server in transport mode, or emitted as
   `{"forward": <request>}` in line mode.
7. **Block**: the request is NOT forwarded. The proxy synthesizes a JSON-RPC
   error response (see "Safe error response") and returns it to the host as if
   it came from the server. The server never sees the call.

### Tool-call inspection before forwarding

- Inspection happens on the request, before the byte stream reaches the server,
  so a blocked call has zero side effects on the tool provider.
- The proxy only deserializes the `tools/call` envelope; it never executes tool
  logic. Argument values flow through the same `ArgumentSource` taint model and
  the same secret-redaction layer used elsewhere, so what is logged is already
  redacted.
- Inspection is fail-closed: if the `tools/call` params cannot be parsed into a
  `RuntimeEvent`, the call is blocked (not forwarded), mirroring the stdin
  guard's invalid-input handling.

### Allow / warn / block behavior

| Verdict | Forwarded? | Returned to host | Audit |
|---|---|---|---|
| `allow` | yes | downstream server response in transport mode; forward marker in line mode | no stderr audit |
| `warn`  | yes | downstream server response in transport mode; forward marker in line mode | no stderr audit |
| `block` | no  | synthetic JSON-RPC error | rule id in safe error data |

The effective policy determines whether the proxy forwards a request or returns
a synthetic error. For a forwarded request, response handling follows the
transport, including stdout redaction in the stdio bridge and payload
redaction in SSE streams.

The stdio loop exits `3` if any line is blocked. Malformed JSON lines and lines
larger than 1 MiB fail closed with a safe JSON-RPC block error. A
`fail_on = "never"` override forwards the request but writes the suppressed rule
ID to stderr so the suppression remains auditable.

### MCP traffic by transport

| Transport | Traffic sent to the host |
|---|---|
| Stdio line mode (`--mcp-proxy`) | Emits the original allowed request in a `forward` object so the caller can forward it. The caller handles the downstream response. |
| Stdio bridge (`--mcp-proxy -- <cmd>`) | Masks secrets in each line of the downstream process's stdout. |
| HTTP with SSE responses | Masks each SSE `data:` payload while streaming it to the client. |
| HTTP with non-SSE responses | Relays the original body and `Content-Length` by default. Selected tools can opt in to [text redaction](#opt-in-redaction-for-http-json-results). |

In 1.2.2, the bridge and SSE stream decode strings
in each complete JSON line before checking for secrets. For example,
`"café\npassword=TEST-ONLY\n"` becomes
`"café\npassword=[REDACTED:generic_secret]\n"`. The proxy rewrites only
affected tokens and keeps the original line ending. It reassembles HTTP
chunks up to the line boundary. It checks plain text and incomplete JSON
as text, without joining separate SSE `data:` fields. The stream preserves
an initial UTF-8 BOM and recognizes CR, LF and CRLF line endings.

### JSON-RPC batches

A JSON-RPC 2.0 batch (a JSON array of requests) is inspected element by
element, so a `tools/call` cannot hide inside a batch. A batch is handled
atomically:

- If every member is allowed (or warned), the batch is forwarded unchanged.
  If some blocks were suppressed by `fail_on = "never"`, the suppressed rule
  IDs are written to stderr, comma-separated.
- If any member is blocked, or a member is not a JSON object (for example a
  nested array), **no member is forwarded**. The proxy answers with a JSON-RPC
  batch response: an array holding one error object (code `-32001`) for each
  member that has an `id`. Blocked members carry their own rule id; the other
  members carry `AGENTSHIELD-RUNTIME-BATCH-REJECTED`, meaning "not executed
  because the batch contained a blocked call". Non-object members are reported
  with a `null` id and `AGENTSHIELD-RUNTIME-INVALID-INPUT`. Notifications (no
  `id`) get no response object; if no member has an `id`, nothing is sent (over
  HTTP the proxy answers `202 Accepted` with an empty body).
- An empty batch (`[]`) is blocked with a single invalid-input error object.

The stdio loop exits `3` when a batch is blocked, as for a single blocked call.

### HTTP / SSE proxy input handling

The HTTP proxy inspects every `POST` body. A body that is not valid JSON
(including an empty body) is not forwarded: the proxy returns
`400 Bad Request` with a JSON-RPC parse error (`code` `-32700`, `id` `null`,
`data.rule_id` `AGENTSHIELD-RUNTIME-INVALID-INPUT`) and counts it as a blocked
request. Batches follow the rules above.

In transport mode, if an allowed request cannot be written to the downstream MCP
server, the proxy returns JSON-RPC error `-32002` with message
`Downstream MCP server unavailable` for that request instead of dropping it
silently. When the downstream process exits, the CLI finishes even if the
client keeps stdin open. It gives in-flight replies up to one second to
reach the client and reports an error if output is incomplete. Closing
downstream stdout triggers closure of downstream stdin and gives the server
up to 10 seconds to exit. The CLI preserves the downstream exit code when
output completes and no requests were blocked.

### MCP Streamable HTTP & HTTP/SSE proxy

Build or run with both `runtime-guard` and `runtime` features enabled (included
in `--features full`) to place AgentShield in front of remote or local HTTP MCP
servers over both MCP Streamable HTTP (`/mcp`) and legacy HTTP+SSE (`/sse` +
`/message`):

```bash
agentshield guard --listen 127.0.0.1:8080 --target http://127.0.0.1:3000 \
  [--allowed-origin <ORIGIN>] [--config .agentshield.toml] [--audit-log audit.jsonl]
```

The upstream target must use `http://`. The guard validates the target before
binding its listener. It preserves the client request path and query string.
The upstream `Host` header uses the target authority, including a nondefault port
and IPv6 brackets when present.

Supported endpoints and methods:

- **Streamable HTTP (`/mcp`)**:
  - `POST /mcp` inspects JSON-RPC requests and batches before forwarding,
    then relays `200 OK` JSON responses and `202 Accepted` notification
    acknowledgments. Responses with `Content-Type: text/event-stream` use
    the SSE redaction path.
  - `GET /mcp` opens a server-to-client SSE stream and forwards
    `Mcp-Session-Id`, `Last-Event-ID`, `MCP-Protocol-Version`, and
    `Authorization` headers.
  - `DELETE /mcp` forwards session termination and evicts the session ID from
    proxy tracking on `2xx`, `404`, or `405` upstream responses.
- **Legacy HTTP+SSE (`/sse` and `/message`)**:
  - `GET /sse` tunnels server-sent events (preserving `event: endpoint` data
    such as `/message?sessionId=...`) while redacting secrets line by line.
  - `POST /message` (including query parameters like `?sessionId=...`) inspects
    `tools/call` payloads before forwarding.
- **Observability**: `GET /health` reports supported transports
  (`["http-sse", "streamable-http"]`), and `GET /metrics` exposes
  `total_requests`, `allowed_requests`, `blocked_requests`, `redacted_events`,
  `active_sse_connections`, and `active_sessions`. The [HTTP result counters](guard-metrics.md)
  track unchanged, masked and withheld decisions for selected tools separately
  from request counts and SSE redactions.

Security and session controls:

- **DNS-rebinding `Origin` policy**: requests without an `Origin` header (typical
  for native CLI/desktop clients) are permitted. When an `Origin` header is
  present, loopback origins (`http://localhost`, `http://127.0.0.1`,
  `http://[::1]` on any port) are allowed by default; non-loopback browser
  origins require explicit opt-in via repeatable `--allowed-origin <ORIGIN>`
  flags and otherwise receive `403 Forbidden` before reaching the upstream
  server.
- **`Mcp-Session-Id` validation and tracking**: incoming `Mcp-Session-Id`
  headers must consist of 1–256 visible ASCII bytes (`0x21..=0x7E`); invalid
  values are rejected with `400 Bad Request` without contacting the upstream.
  Valid session IDs returned by the upstream are tracked in a bounded registry
  (up to 4,096 sessions), reflected in `/metrics` (`active_sessions`), and
  recorded as `session_id` in `--audit-log` JSONL events.
- **Chunked and close-delimited SSE secret redaction**: outgoing `GET` and
  `POST` `text/event-stream` bodies (both `Transfer-Encoding: chunked` and
  close-delimited) inspect `data:` payloads line by line,
  incrementing `redacted_events` in `/metrics` and stripping stale
  `Content-Length` headers on rewritten streams.

Audit log (`--audit-log`):

The HTTP guard appends one JSON object per line (JSONL) for each request it
admits, rejects or inspects. Fields: `timestamp`, `client_addr`, `method`,
`path`, `decision`, and, when known, `rule_id`, `tool_name` and `session_id`.
`decision` is one of:

| `decision` | Meaning |
|---|---|
| `allowed` | Forwarded. `tool_name` names the tools of a `tools/call`. |
| `allowed_warned` | Forwarded with a `warn` verdict. `rule_id` and `tool_name` identify it. |
| `allowed_suppressed` | Forwarded because a `fail_on = "never"` override suppressed a block. `rule_id` is the suppressed rule. |
| `blocked` | Not forwarded. `rule_id` is the rule in the JSON-RPC error and `tool_name` the blocked tool (for a batch, only the tools that blocked; `AGENTSHIELD-RUNTIME-BATCH-REJECTED` is not listed). |
| `rejected_*`, `session_terminate` | Rejected by transport checks (header, `Origin`, method, session ID, JSON) or a session `DELETE`. |

For a batch, `rule_id` and `tool_name` hold the distinct values joined by `,`.
Arguments and secrets are never written to the log.

A failure to open or write the log does not stop the proxy. The guard prints
one warning to stderr when the log stops working and one notice when it works
again, instead of one per request.

The HTTP guard admits up to 64 concurrent connections. It has separate
limits of 32 GET and 16 POST SSE slots. A GET reserves a slot before
forwarding when it uses the legacy `/sse` endpoint or explicitly accepts
`text/event-stream`. A POST reserves a slot before forwarding whenever
its `Accept` header permits SSE or is absent. An ordinary response releases
the reservation as soon as its headers arrive. The guard responds with
`503 Service Unavailable` when a limit is reached.

An HTTP request or response head has a 32 KiB total limit, an 8 KiB line limit
and up to 128 header fields. The guard allows 10 seconds for a request or
response head, 5 seconds total for upstream resolution and connect, and 30
seconds to receive a request body of at most 10 MiB. Responses can keep
transferring as long as data arrives within 30 seconds and the client keeps
reading. The process permits up to 16 simultaneous system DNS queries. A
query retains its slot until the OS resolver finishes, even if the guard has
already returned a timeout to the client.

SSE remains open between events. The guard bounds each SSE line to 1 MiB
across HTTP chunk boundaries and each HTTP chunk to 16 MiB. It requests
identity encoding so it can inspect SSE data. A successful legacy SSE
response can declare `text/event-stream` or omit the media type. The guard
responds with `502 Bad Gateway` if the upstream declares another type.
When a client half-closes its connection, the guard uses SSE comments to
check whether the client can still read. A failed write closes the upstream
stream and releases its SSE slot. An MCP session can still be resumed or
terminated after its SSE connection closes.

#### Client compatibility matrix

| Client | Streamable HTTP (`/mcp`) | Legacy HTTP+SSE (`/sse` + `/message`) | Local `stdio` (`--mcp-proxy -- <cmd>`) |
|---|---|---|---|
| **Claude Code** | Supported (`POST`/`GET`/`DELETE`, `Mcp-Session-Id`, `Last-Event-ID`, `MCP-Protocol-Version`) | Supported | Supported |
| **Cursor** | Supported | Supported (`GET /sse`, `POST /message?sessionId=...`, loopback `Origin`) | Supported |
| **VS Code** | Supported (use `--allowed-origin https://vscode.dev` for browser clients) | Supported | Supported |

See the [live pilot compatibility matrix](#live-pilot-compatibility-matrix)
for the two-call test with non-SSE HTTP response masking enabled and disabled.

### Opt-in redaction for HTTP JSON results

Set `redact_http_response_tools` to the exact names of tools that return text
for display. The list is empty by default. It is independent of `fail_on` and
applies only to non-SSE HTTP responses to the selected tools.

```toml
[runtime.proxy]
redact_http_response_tools = ["logs.read"]
```

The pilot accepts individual `tools/call` requests with a string or integer
ID. It buffers responses before forwarding headers and inspects HTTP `200`
JSON results with a matching ID, identity encoding and a known length. Both
the received and rewritten bodies are capped at 64 KiB. Reading the body has
a 30-second deadline. The Guard masks supported secret patterns in `content`
blocks of type `text`. Unchanged results retain their original bytes and
rewritten results use a new `Content-Length` and `Cache-Control: no-store`.

Use this with plain text tools. Structured content, non-text blocks, result
extensions, chunked or signed responses, and `Cache-Control: no-transform`
are outside the pilot. For a selected tool, an unsupported or unreadable
result is withheld and the client receives JSON-RPC error `-32003`. The tool
may already have run, so treat this as a delivery failure before deciding to
retry. Batches containing a selected tool are rejected before forwarding.
See [ADR-001: Structured MCP Tool Result Redaction Contract](decisions/ADR-001-structured-mcp-results.md)
for the formal `v1.x` contract decision, response-shape matrix, and regression
test coverage (`tests/guard_structured_results.rs`, `tests/guard_http_chaining.rs`,
and `tests/guard_session_isolation.rs`).

#### Live pilot compatibility matrix

These checks ran against Guard commit `9b01bc3` using MCP `2025-11-25` over
Streamable HTTP (`POST /mcp`). The `read_sample` tool returned an
`application/json` response with a synthetic secret in a text block. In the
same MCP session, the client passed that text to `verify_echo`. The server
checked it for an exact match, and the client received `VERIFIED` in every run.

| Client and test path | Masking disabled | Masking enabled |
|---|---|---|
| Claude Code CLI `2.1.345` | Passed with the original text | Passed with the masked text |
| Cursor CLI `2026.12.10-bbb5732` | Passed with the original text | Passed with the masked text |
| VS Code `1.150.0`, extension API (`vscode.lm.invokeTool`) | Passed with the original text | Passed with the masked text |

Copilot Chat compatibility is unverified. Its separate pilot is a non-blocking follow-up for 1.2.2.

With masking enabled, `[REDACTED:generic_secret]` replaced the synthetic
secret before the client received the first result.

### Proxy policy config format

Proxy policy extends `.agentshield.toml` with a `[runtime.proxy]` section so
static and runtime policy live in one file:

```toml
[runtime.proxy]
# Verdict that causes the call to be blocked. "block" (default) blocks only
# block verdicts; "warn" also blocks warn verdicts (strict mode).
fail_on = "block"

# Per-tool overrides, matched by MCP tool name.
[[runtime.proxy.tool]]
name = "shell.exec"
fail_on = "warn"        # stricter for a dangerous tool

[[runtime.proxy.tool]]
name = "calculator.add"
fail_on = "never"       # never block this tool, still audited
```

Defaults preserve the stdin guard's behavior (block only on `block`). The config
is optional; with no `[runtime.proxy]` section the proxy uses defaults.

The proxy reads the file given with `--config`, or `.agentshield.toml` in the
current directory. It fails closed on configuration errors: if the config file
exists but cannot be read, parsed or validated, or if a `--config` path does
not exist, `agentshield guard` prints `Error: ...` naming the file and exits
`2` without proxying anything. Only when no `--config` is given and no
`.agentshield.toml` exists does it fall back to the default policy, and it says
so on stderr.

### Safe error response for blocked tool calls

A blocked `tools/call` returns a well-formed JSON-RPC error so the host degrades
gracefully instead of hanging or crashing:

```json
{
  "jsonrpc": "2.0",
  "id": "<original request id>",
  "error": {
    "code": -32001,
    "message": "Blocked by AgentShield runtime guard",
    "data": {
      "verdict": "block",
      "rule_id": "AGENTSHIELD-RUNTIME-METADATA-SSRF",
      "schema_version": "v1"
    }
  }
}
```

- The error echoes the original request `id` so the host correlates it.
- `code` uses the JSON-RPC implementation-defined range (`-32000..-32099`);
  `-32001` is reserved here for a guard block.
- `data` carries only the verdict and the blocking rule id — never the raw tool
  arguments, and never an un-redacted secret. It is the `RuntimeGuardResult`
  contract minus any payload.

Proxy guard mode remains experimental until broader MCP client/server
compatibility testing and stable runtime compatibility guarantees are in place.

## Non-goals

- No hosted telemetry requirement.
- No network dependency for local guard decisions.
- No mutation of SARIF output used by GitHub Code Scanning.
- No bypass of existing static scanner policy controls.
