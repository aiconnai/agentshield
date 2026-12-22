# AgentShield roadmap

The current release is [v1.2.4](releases/1.2.4.md). See the [changelog](../CHANGELOG.md)
for shipped work and the [release checklist](RELEASE_CHECKLIST.md) for distribution steps.

## Tracked work

### P1 · Verify attestations from the CLI

[Issue #125](https://github.com/aiconnai/agentshield/issues/125) tracks the gap
between the Rust verification API and command-line workflows. Operators need a
documented command they can use in CI without writing a Rust program.

Done when the command exposes the existing library behavior, CLI integration
tests cover success and failure exit codes, and a release example runs in CI.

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
