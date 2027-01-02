# AgentShield roadmap

[v1.3.1](releases/1.3.1.md) was tagged and published to GitHub Releases, GHCR, PyPI, `crates.io`, and the VS Code Marketplace. [v1.3.2](releases/1.3.2.md) is prepared on `main` to ship the Wave A security hardening fixes uniformly across all channels. Installer fallbacks, Action tags, and Homebrew checksums remain pinned to [v1.2.4](releases/1.2.4.md) until `v1.3.2` artifacts are published and verified. See the [changelog](../CHANGELOG.md) for shipped work and the [release checklist](RELEASE_CHECKLIST.md) for distribution steps.

## v1.3.2 release candidate

The [1.3.2 release notes](releases/1.3.2.md) deliver all Wave A security and
analysis hardening fixes verified across five rounds of independent review:
raw-before-redact Runtime Guard & full-`arguments` SSRF inspection, Rust
`net_policy` / Python `@shield` SSRF alignment (legacy IPv4, WHATWG whitespace/
scheme, and UTS #46 dot/ignorable normalization), `SHIELD-033` multi-family
all-secrets redaction, symlink-safe atomic `init`/`quickstart`/`ci install`,
VS Code `binaryPath` `scope: "machine"`, PEP 701 f/t-string & Python sanitizer
hardening, Tree-sitter AST function-scoped `SHIELD-020` & production-only
`cross_file` homonymy guards, HTTP `408`/`400` transport rejection audit events,
and decoupled Open VSX publishing. Keep installer fallbacks, Action tags, and
Homebrew checksums on `v1.2.4` until `v1.3.2` artifacts are published and
verified.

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
