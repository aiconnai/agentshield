# Offline detector controls

From the repository root, use Python 3.9+ and a default-feature CLI build.

```sh
cargo build --locked --bin agentshield
python3 -B tests/fixtures/precision/precision_test.py
python3 tests/fixtures/precision/precision.py --binary target/debug/agentshield
```

Each entry in [pairs.json](../../tests/fixtures/precision/pairs.json) labels
one rule as expected in the positive case and absent in the negative case.
The runner inserts each body into a separate temporary FastMCP tool, checks
Python syntax and scans the directory with complete coverage required.
It never imports or executes the samples. No MCP installation, external
repository or network access is needed to run the benchmark.

## Baseline

On December 12, 2026 the published macOS arm64 binaries for
[1.2.1](https://github.com/aiconnai/agentshield/releases/tag/v1.2.1) and
[1.2.2](https://github.com/aiconnai/agentshield/releases/tag/v1.2.2)
produced identical per-case rule sets and scores. Both binaries used the
`full` feature set and passed their archive SHA-256 checks. Run the command
above once per binary with its absolute path to compare releases.

| Rule | Positive / negative control | TP | FP | TN | FN |
| --- | --- | ---: | ---: | ---: | ---: |
| SHIELD-003 | Async client with parameter / fixed URL | 1 | 0 | 1 | 0 |
| SHIELD-004 | Parameter / fixed file path | 1 | 0 | 1 | 0 |
| SHIELD-024 | Wildcard / loopback listener | 1 | 0 | 1 | 0 |
| SHIELD-025 | Predictable name / atomic creation, including a comment mentioning the old API | 2 | 0 | 2 | 0 |
| Total | 10 labeled cases | 5 | 0 | 5 | 0 |

Across these cases, precision was 5/5 and recall was 5/5. The JSON report
counts each labeled rule at most once per case. Precision is TP/(TP+FP)
(`null` when no positives are predicted). Recall is TP/(TP+FN).
The async positive also triggered SHIELD-007 and SHIELD-013. The report
lists these unreviewed IDs under `observed` and excludes them from scoring.

The runner accepts CLI exits 0 and 1 with a valid report. Scanner errors,
timeouts or incomplete coverage abort the run with exit 2 and no aggregate.
By default a completed measurement exits 0. CI adds `--check` to return 1
when a labeled decision disagrees with its expected outcome.

These small, balanced Python controls cover four rules. They cannot establish
real-world precision or replace the [historical validation corpus](../VALIDATION_REPORT.md).


## Test boundary

Run this test fixture with a trusted local AgentShield executable. The
`--binary` argument selects a program to execute. The runner uses an argument
list without a shell. It writes only to a private temporary directory with
fixed filenames. CI runs the fixture explicitly. Like other test fixtures,
it is outside the production self-scan and the published Rust package.
