# AgentShield roadmap

The current published release is [v1.2.4](releases/1.2.4.md); [v1.3.0](releases/1.3.0.md)
is prepared as a release candidate on `main`. See the [changelog](../CHANGELOG.md)
for shipped work and the [release checklist](RELEASE_CHECKLIST.md) for distribution steps.

## v1.3.0 release candidate

The [1.3.0 candidate notes](releases/1.3.0.md) cover CLI DSSE verification
(`agentshield verify`), `guard eval|stdio|http`, uniform `--format json`,
`init --egress`, `ScanRequest`/`ScanOutcome` orchestration with single-pass
baseline and `--coverage-report`, bounded `WorkspaceSnapshot`/`SyntaxTreeCache`,
single-pass runtime redaction and rotation-safe `AuditSink`, unified `net_policy`
SSRF classification, RFC 9110 egress hardening, and VS Code / Python SDK parity.
Keep installer fallbacks, Action tags, and Homebrew checksums on `v1.2.4` until
the `v1.3.0` artifacts are published and verified.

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
