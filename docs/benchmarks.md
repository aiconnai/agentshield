# CLI scan benchmarks

agentshield 1.2.4 · rustc 1.96.0 (ac68faa20 2026-05-25) · macOS-27.2.1-arm64-arm-64bit-Mach-O · Apple M5 Pro

Median wall time over 20 runs per fixture after 3 warm-ups. Each run starts a new release CLI process with default features and captures JSON output. These are timings, not accuracy scores. Results depend on the machine and project.

| Fixture | Median (ms) | Min (ms) | Max (ms) |
| --- | ---: | ---: | ---: |
| safe_calculator | 47.47 | 42.11 | 56.92 |
| safe_filesystem | 47.32 | 39.18 | 71.12 |
| safe_redacted_logging | 41.14 | 35.42 | 70.56 |

## Reproduce

From the repository root, run `python3 scripts/benchmark.py` with Python 3.10+ and Rust.
It builds the locked release binary and runs `agentshield scan tests/fixtures/mcp_servers/<fixture> --format json`.
Review the [raw milliseconds](benchmark-samples.json) and both generated pages together.
Run `python3 scripts/benchmark.py --check` to verify the tables without measuring again.

For in-process microbenchmarks, run `cargo bench --locked --bench scan`.
