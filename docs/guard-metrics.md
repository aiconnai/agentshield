# Guard HTTP result metrics

The HTTP proxy exposes process-wide JSON counters at `GET /metrics`.
Each [selected tool](RUNTIME_GUARD.md#opt-in-redaction-for-http-json-results)
response that reaches a masking decision increments exactly one counter,
even if the client disconnects during delivery.

| Field | Decision |
| --- | --- |
| `http_results_unchanged` | The supported result passed inspection and retained its original bytes. |
| `http_results_masked` | The proxy replaced sensitive text. Multiple replacements in one result count once. |
| `http_results_withheld` | The proxy chose JSON-RPC error `-32003`, including for conflicting content types. The upstream may already have executed the tool. |

For a masking rate, divide the increase in `http_results_masked` by the
combined increase in all three counters over the same interval. With zero
decisions the rate is undefined. Counters reset when the proxy restarts.
Concurrent requests can update individual counters during a scrape.

The denominator excludes unselected calls, pre-dispatch rejections, SSE
streams and transport errors that end before a decision. SSE continues to
use `redacted_events`. Request counters track request handling separately.
A forwarded call can contribute to both `allowed_requests` and
`http_results_withheld`.

All three counters start at zero. The default tool selection is empty.
The endpoint adds only numeric fields, without tool names, request IDs,
session IDs, payloads or per-reason labels.
