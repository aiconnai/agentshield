# Guard HTTP benchmark

Run manually from the repo root on Linux or macOS with Python 3.9+ (standard
library only). Use the same release build and host for comparisons.

```sh
python3 -B tests/fixtures/guard_bench/guard_bench_test.py
cargo build --release --locked --features full
python3 tests/fixtures/guard_bench/guard_bench.py --requests 500 --concurrency 1
python3 tests/fixtures/guard_bench/guard_bench.py --requests 500 --concurrency 8
```

Use `--binary PATH` for another build with Guard enabled. Each invocation
starts a synthetic upstream and two successive Guard processes on IPv4
loopback, masking off first and then on for `read_sample`. Both use temporary
configs. Each mode gets one unmeasured warm-up and the specified number of
stateless JSON-RPC `tools/call` POSTs to `/mcp`. Concurrency caps in-flight
requests at 1–16 to fit Guard’s POST reservation for clients that accept SSE.
Concurrency must also fit within the request count.

Every response must be HTTP 200 JSON with the expected ID and exact decoded
result, including the synthetic password line or its expected redaction.
An error exits nonzero without a partial report. Payloads and child output
are never printed. To check failure handling, try `--concurrency 0` or
`--binary /usr/bin/false` (where installed). Both should fail with empty stdout.

* `p50_ms` and `p95_ms` are nearest-rank wall-clock latencies from sending
  the request on a fresh connection through reading the complete body.
  They include TCP setup, Guard and the Python upstream, excluding executor
  queueing, request serialization and client-side JSON validation.
* `guard_peak_rss_kib` is the child PID's lifetime high-water RSS from
  `wait4` at forced shutdown, including startup and warm-up. Linux reports
  KiB and macOS bytes, converted here to KiB. Process creation can affect
  the peak. This does not measure per-request allocations or the memory
  of the Python server and client.

Repeat both runs on a quiet host and record build revision, OS, hardware and
Python version. Scheduling, fixed mode order and the threaded Python fixture
can dominate small differences. These numbers do not establish a regression
threshold, production throughput, session isolation or SSE performance.

## Sample run on December 12, 2026

The published AgentShield 1.2.2 macOS arm64 binary ran on an Apple M5 Pro,
macOS 27.2.1 and Python 3.14.7. Each row covers 500 validated responses
after one warm-up. Other compilation jobs were running on this host.

| Concurrency | Masking | p50 (ms) | p95 (ms) | Peak Guard RSS (KiB) |
| ---: | --- | ---: | ---: | ---: |
| 1 | Off | 6.61 | 19.47 | 8,240 |
| 1 | On | 5.57 | 21.52 | 8,448 |
| 8 | Off | 15.08 | 56.15 | 8,320 |
| 8 | On | 13.97 | 47.09 | 8,576 |

The run verifies the harness under load. A single run in fixed order on a
busy host cannot isolate the latency cost of masking.


## Test boundary

Run this test fixture with a trusted local AgentShield executable. The
`--binary` argument selects a program to execute. The runner uses an argument
list without a shell. It writes only to a private temporary directory with
fixed filenames. CI runs the fixture explicitly. Like other test fixtures,
it is outside the production self-scan and the published Rust package.
