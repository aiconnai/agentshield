# AgentShield roadmap

The current stable release is [v1.2.4](releases/1.2.4.md). Track follow-ups in [GitHub Issues](https://github.com/aiconnai/agentshield/issues).

## v1.2.4 — trusted-key DSSE verification and parser accuracy

The [release notes](releases/1.2.4.md) cover trusted-key DSSE verification, Python parser and adapter coverage fixes, HTTP Guard audit logging and SARIF rule defaults. The [distribution list](releases/1.2.4.md#distribution) links to the published packages and checksums. Both installers fall back to v1.2.4 if the GitHub release lookup fails.

## v1.2.3 — Guard metrics and CLI filters

The [release notes](releases/1.2.3.md) cover Guard result counters, CLI filter handling and BPMN verification. The [distribution list](releases/1.2.3.md#distribution) links to the published packages and checksums. Both installers fall back to v1.2.3 if the GitHub release lookup fails.

## v1.2.2 — reliability and compatibility

| Work | State | Evidence or completion criterion |
| --- | --- | --- |
| 1. Scan status | On main | [13 CLI cases](../tests/scan_status_cli.rs) check exit codes, findings, diagnostics and status persistence. |
| 2. Guard tool chaining | On main | [Two loopback E2E tests](../tests/guard_http_chaining.rs) check exact text reuse, default behavior, selective masking and concurrent sessions. |
| 3. Behavioral traceability | Passed | [CI](https://github.com/aiconnai/agentshield/actions/runs/49029055199/job/150808420311) verified 48 tests across 18 controls and 14 Cargo targets in the [release matrix](https://github.com/aiconnai/agentshield/blob/v1.2.2/docs/architecture/agentshield-v1.2.2-source-map.json). The [expanded matrix](architecture/agentshield-v1.2.2-source-map.json) links 63 tests to 21 controls. |
| 4. BPMN and contracts | Reviewed | The [CLI overview](architecture/agentshield-v1.2.2-overview.svg) introduces the [21 diagrams](architecture/agentshield-v1.2.2-processes.bpmn). The [guide](architecture/agentshield-v1.2.2-bpmn-guide.md) and [contracts](architecture/to-be/CONTRACTS.md) describe the behavior at `17ad5c5`. |
| 5. Release preparation | Complete | [Release notes](releases/1.2.2.md) and [changelog](../CHANGELOG.md) describe the 1.2.2 scope. |
| 6. Python distribution | Published | [PyPI 1.2.2](https://pypi.org/project/aiconnai-agentshield/1.2.2/) includes five wheels and the source distribution. |
| 7. Multiline JSON masking | Passed | [CI](https://github.com/aiconnai/agentshield/actions/runs/49029055199) covers stdio, SSE, split HTTP chunks, an initial BOM and CR-only lines. |

### Distribution of v1.2.2

The [release notes](releases/1.2.2.md#distribution) link to the platform artifacts and publishing workflows. The [public Homebrew formula](https://github.com/aiconnai/homebrew-tap/commit/5586c48774859212dc1cb8575b27d83f272afeaf) uses the four official Unix archive checksums.

## Installation and follow-ups

### Python distribution on PyPI

Install the published version in an active virtual environment and check the CLI:

```bash
python -m pip install aiconnai-agentshield==1.2.4
agentshield --version
```

See the [Python SDK instructions](../README.md#python-sdk) for `import agentshield` and a scan example.

For future releases, run [python.yml](../.github/workflows/python.yml) with `publish=false` to validate the artifacts. A manual run with `publish=true` can publish even when `PYPI_PUBLISH` is unset. Tag pushes require `PYPI_PUBLISH=true`.

### Guard pilot

Keep HTTP JSON masking opt-in by exact tool name. The [live compatibility matrix](RUNTIME_GUARD.md#live-pilot-compatibility-matrix) records both modes for Claude Code CLI, Cursor CLI and the VS Code extension API. Copilot Chat remains unverified. Record a separate row only after both modes pass and the second tool receives the exact first result in the same session. A missing quota or a failed call leaves the matrix unchanged.

### Release preparation

Follow the [release checklist](RELEASE_CHECKLIST.md). Verify each distribution before updating its installation examples and Homebrew checksums.

## [v1.3.0 milestone](https://github.com/aiconnai/agentshield/milestone/1)

The five issues below shipped in v1.2.3. The milestone remains open for new work.

- [Detector precision #105](https://github.com/aiconnai/agentshield/issues/105) compares labeled offline controls across releases. Keep the [real-world report](VALIDATION_REPORT.md) separate from synthetic scores.
- [Guard metrics #106](https://github.com/aiconnai/agentshield/issues/106) counts unchanged, masked and withheld decisions without logging payloads.
- [Guard benchmark #107](https://github.com/aiconnai/agentshield/issues/107) measures loopback latency and memory at different concurrency levels.
- [Structured results #108](https://github.com/aiconnai/agentshield/issues/108) defines a proposed compatibility contract and tests the existing text-only boundary. Structured rewriting remains disabled.
- [Session isolation #109](https://github.com/aiconnai/agentshield/issues/109) tests concurrent calls that reuse an ID and finish out of order.

## Historical references

- [v1.2.1 BPMN snapshot](architecture/agentshield-v1.2.1-bpmn-guide.md) and [original traceability matrix](architecture/agentshield-v1.2.1-source-map.json)
- [Earlier roadmap and implementation history](https://github.com/aiconnai/agentshield/blob/4139d45e7211dbe3267044a6502e79e8de6e5728/docs/NEXT_STEPS.md)
- [Release history](../CHANGELOG.md) and [release checklist](RELEASE_CHECKLIST.md)
