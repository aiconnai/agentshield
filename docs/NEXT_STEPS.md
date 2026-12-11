# AgentShield roadmap

The [v1.2.1 release](releases/1.2.1.md) is the baseline. The v1.2.2 working model describes changes on top of that release. Track follow-ups in [GitHub Issues](https://github.com/aiconnai/agentshield/issues).

## v1.2.2 — reliability and compatibility

| Work | State | Evidence or completion criterion |
| --- | --- | --- |
| 1. Scan status | On main | [13 CLI cases](../tests/scan_status_cli.rs) check exit codes, findings, diagnostics and status persistence. |
| 2. Guard tool chaining | On main | [Two loopback E2E tests](../tests/guard_http_chaining.rs) check exact text reuse, default behavior, selective masking and concurrent sessions. |
| 3. Behavioral traceability | On main | [CI at 4139d45](https://github.com/aiconnai/agentshield/actions/runs/48868164635/job/150277054772) verified 40 unique tests across 16 controls. |
| 4. BPMN and contracts | Working revision | Review the [16 diagrams](architecture/agentshield-v1.2.2-processes.bpmn), [guide](architecture/agentshield-v1.2.2-bpmn-guide.md) and [contracts](architecture/to-be/CONTRACTS.md). Confirm 18 controls and 46 unique tests in the revised [matrix](architecture/agentshield-v1.2.2-source-map.json) on CI. |
| 5. Roadmap | Working revision | Keep active work here. Record shipped changes in the [changelog](../CHANGELOG.md) and versioned release notes. |
| 6. PyPI readiness | Pending first release | Verify all five renamed wheels before authorizing publication. |

### Next decision — Python distribution

The [v1.2.1 package run](https://github.com/aiconnai/agentshield/actions/runs/48585565827) used the earlier distribution name. Its publish job was skipped. Build fresh artifacts from a revision containing the rename. The pending PyPI publisher for `aiconnai-agentshield` targets `aiconnai/agentshield`, [python.yml](../.github/workflows/python.yml) and the `pypi` environment.

1. Run the Python workflow manually with `publish=false`. Check the source distribution and all five wheel jobs, including both macOS architectures.
2. Verify the installed distribution metadata, `import agentshield`, the `agentshield` executable and a known fixture. See the [Python SDK instructions](../README.md#python-sdk).
3. Authorize publication separately. A manual run with `publish=true` can publish even when `PYPI_PUBLISH` is unset. Tag pushes require `PYPI_PUBLISH=true`. After publication, verify a clean installation from PyPI before updating the installation instructions.

### Guard pilot

Keep HTTP JSON masking opt-in by exact tool name. The [live compatibility matrix](RUNTIME_GUARD.md#live-pilot-compatibility-matrix) records both modes for Claude Code CLI, Cursor CLI and the VS Code extension API. Copilot Chat remains an independent check. Record a separate row only after both modes pass and the second tool receives the exact first result in the same session. A missing quota or a failed call leaves the matrix unchanged.

### Release preparation

After review, reconcile versions, changelog and release notes, then follow the [release checklist](RELEASE_CHECKLIST.md). Verify the platform jobs and distribution artifacts independently. Tagging and publishing require a separate decision.

## v1.3.0 — proposals for evaluation

- **Structured results.** Define which fields can change without breaking client schemas or follow-up calls. Keep unsupported responses outside the pilot until compatibility tests exist.
- **Guard observability.** Measure masking and withholding rates without logging payloads. Benchmark latency, memory and session isolation under concurrent requests.
- **Detector precision.** Re-run the [validation corpus](VALIDATION_REPORT.md) with documented versions, compare findings and review false positives before expanding rules.

## Historical references

- [v1.2.1 BPMN snapshot](architecture/agentshield-v1.2.1-bpmn-guide.md) and [original traceability matrix](architecture/agentshield-v1.2.1-source-map.json)
- [Earlier roadmap and implementation history](https://github.com/aiconnai/agentshield/blob/4139d45e7211dbe3267044a6502e79e8de6e5728/docs/NEXT_STEPS.md)
- [Release history](../CHANGELOG.md) and [release checklist](RELEASE_CHECKLIST.md)
