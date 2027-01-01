# AgentShield roadmap

[v1.3.0](releases/1.3.0.md) was tagged and published to GitHub Releases, GHCR, and the VS Code Marketplace; `crates.io` and PyPI publication was held for [v1.3.1](releases/1.3.1.md), which is prepared as a release candidate on `main`. Installer fallbacks, Action tags, and Homebrew checksums remain pinned to [v1.2.4](releases/1.2.4.md) until `v1.3.1` artifacts are published and verified. See the [changelog](../CHANGELOG.md) for shipped work and the [release checklist](RELEASE_CHECKLIST.md) for distribution steps.

## v1.3.1 release candidate

The [1.3.1 candidate notes](releases/1.3.1.md) address all security, coverage,
parity, and release-workflow findings from independent dual-model review of
`v1.3.0`: inline 64-hex `--trusted-key` precedence, MCP audit log redaction
(`tool_name`/`path`/`session_id`), Python `@shield` structured/quoted-JSON
redaction and SSRF host-parity fixes, GPT Actions multi-OpenAPI strict coverage,
`--coverage-report`/`--status-file` collision checks, `fix --baseline --scan-root`,
JSON `owasp_mcp` and SARIF `autofixable` parity, bounded HTTP audit writer,
VS Code mid-flight document revalidation, and tag-gated PyPI workflows with a
`macos_universal2` fallback. Keep installer fallbacks, Action tags, and Homebrew
checksums on `v1.2.4` until the `v1.3.1` artifacts are published and verified.

## Recently shipped

### Verify attestations from the CLI

[Issue #125](https://github.com/aiconnai/agentshield/issues/125) shipped as
`agentshield verify` in `src/bin/cli/reporting.rs` with CLI integration tests
covering signature verification, trusted keys, and source re-verification.

## Proposals awaiting issue triage

The following items have no open issue yet and are not release commitments.
Check [open issues](https://github.com/aiconnai/agentshield/issues) before starting work.

### P1 · Verify Copilot Chat compatibility

The [live matrix](RUNTIME_GUARD.md#live-pilot-compatibility-matrix) lacks a
Copilot Chat result. Record a row only after both opt-in and default modes
complete two calls in the same session with exact result reuse. Document
client versions and keep incomplete runs out of the verified matrix.

### P2 · Decide the structured result contract

The text-only boundary leaves clients that depend on structured values
without a documented migration path. Use the [previous design work](https://github.com/aiconnai/agentshield/issues/108)
to review compatibility with representative clients. Done when a decision
record states which result shapes are supported and regression tests cover
unchanged, unsupported and mixed results. Keep the default unchanged until then.
