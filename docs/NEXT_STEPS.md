# AgentShield roadmap

The [v1.2.1 release](releases/1.2.1.md) is the baseline. The v1.2.2 working model describes changes on top of that release. Track follow-ups in [GitHub Issues](https://github.com/aiconnai/agentshield/issues).

## v1.2.2 — reliability and compatibility

| Work | State | Evidence or completion criterion |
| --- | --- | --- |
| 1. Scan status | On main | [13 CLI cases](../tests/scan_status_cli.rs) check exit codes, findings, diagnostics and status persistence. |
| 2. Guard tool chaining | On main | [Two loopback E2E tests](../tests/guard_http_chaining.rs) check exact text reuse, default behavior, selective masking and concurrent sessions. |
| 3. Behavioral traceability | CI pending | The [matrix](architecture/agentshield-v1.2.2-source-map.json) adds two transport regressions to the [46 tests verified at 33587dd](https://github.com/aiconnai/agentshield/actions/runs/48879646439/job/150326666048). Confirm all 48 tests across 18 controls and 14 Cargo targets. |
| 4. BPMN and contracts | Reviewed | The [16 diagrams](architecture/agentshield-v1.2.2-processes.bpmn), [guide](architecture/agentshield-v1.2.2-bpmn-guide.md) and [contracts](architecture/to-be/CONTRACTS.md) reflect the Python build and publication gates, scan status and Guard delivery behavior at `33587dd`. |
| 5. Release preparation | Draft | [1.2.2 notes](releases/1.2.2.md) and [unreleased changes](../CHANGELOG.md) track scope and remaining checks. |
| 6. Python distribution | Published | [PyPI 1.2.1](https://pypi.org/project/aiconnai-agentshield/1.2.1/) includes five wheels and the source distribution. |
| 7. Multiline JSON masking | Local regressions passed | The [stdio subprocess](../tests/runtime_mcp_proxy.rs) and [in-memory SSE streams](../src/runtime/mcp_proxy_http/sse.rs) check escaped line breaks. Verify the complete suite with local sockets enabled. |

### Distribution of v1.2.1

The [public Homebrew formula](https://github.com/aiconnai/homebrew-tap/commit/d71bdecfb32a36112bc421843dacbccc130f53f1) matches the [repository formula](../Formula/agentshield.rb) and the four official Unix archive checksums. [Homebrew CI](https://github.com/aiconnai/homebrew-tap/actions/runs/48975722759) audited, installed and tested it on Apple Silicon. Both installers fall back to v1.2.1 when the latest release lookup fails.

### Python distribution on PyPI

The [publication workflow](https://github.com/aiconnai/agentshield/actions/runs/48939036612) tested the wheels for Linux (x86_64 and ARM64), macOS (Intel and Apple Silicon) and Windows (x86_64). It published `aiconnai-agentshield` 1.2.1 from [commit 33587dd](https://github.com/aiconnai/agentshield/commit/33587dd65e951df8cf9aa00139d44477f1242536) on `main` using PyPI Trusted Publishing.

Install the published version in an active virtual environment and check the CLI:

```bash
python -m pip install aiconnai-agentshield==1.2.1
agentshield --version
```

See the [Python SDK instructions](../README.md#python-sdk) for `import agentshield` and a scan example.

For future releases, run [python.yml](../.github/workflows/python.yml) with `publish=false` to validate the artifacts. A manual run with `publish=true` can publish even when `PYPI_PUBLISH` is unset. Tag pushes require `PYPI_PUBLISH=true`.

### Guard pilot

Keep HTTP JSON masking opt-in by exact tool name. The [live compatibility matrix](RUNTIME_GUARD.md#live-pilot-compatibility-matrix) records both modes for Claude Code CLI, Cursor CLI and the VS Code extension API. Copilot Chat remains an independent check. Record a separate row only after both modes pass and the second tool receives the exact first result in the same session. A missing quota or a failed call leaves the matrix unchanged.

### Release preparation

The Rust, Python and VS Code packages target 1.2.2. Keep installation examples on 1.2.1. After the Copilot Chat pilot and a successful CI run, date the changelog, point its comparison link at the release tag and finalize the release notes. Then follow the [release checklist](RELEASE_CHECKLIST.md). Verify the platform jobs and distribution artifacts independently. Tagging and publishing require a separate decision.

## v1.3.0 — proposals for evaluation

- **Structured results.** Define which fields can change without breaking client schemas or follow-up calls. Keep unsupported responses outside the pilot until compatibility tests exist.
- **Guard observability.** Measure masking and withholding rates without logging payloads. Benchmark latency, memory and session isolation under concurrent requests.
- **Detector precision.** Re-run the [validation corpus](VALIDATION_REPORT.md) with documented versions, compare findings and review false positives before expanding rules.

## Historical references

- [v1.2.1 BPMN snapshot](architecture/agentshield-v1.2.1-bpmn-guide.md) and [original traceability matrix](architecture/agentshield-v1.2.1-source-map.json)
- [Earlier roadmap and implementation history](https://github.com/aiconnai/agentshield/blob/4139d45e7211dbe3267044a6502e79e8de6e5728/docs/NEXT_STEPS.md)
- [Release history](../CHANGELOG.md) and [release checklist](RELEASE_CHECKLIST.md)
