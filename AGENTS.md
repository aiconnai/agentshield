# AGENTS.md

This file provides repository-specific guidance to Codex and other AI coding
agents.

## Authoritative Project Guide

Use `CLAUDE.md` as the canonical AgentShield project guide for:

- project overview and repository structure;
- supported adapters, detectors, CLI commands, and version history;
- architecture principles, key types, and implementation conventions;
- build, test, lint, and CLI examples.

Do not duplicate those sections here. If project facts change, update
`CLAUDE.md`; this file should stay a thin agent-facing pointer plus the
agent-specific notes below.

## Issue Tracking

The hosted `huly.app` service has been retired. Track AgentShield issues,
roadmap milestones, and release follow-ups in GitHub Issues
(`aiconnai/agentshield`) and `docs/NEXT_STEPS.md`.

## RTK Usage for Agent Check Loops

RTK is optional and should only filter command output seen by agents or humans.
RTK filters local command output only. It must not alter AgentShield JSON,
SARIF, HTML, or console output contracts consumed by users, clients, CI, or
GitHub Code Scanning.

Use filtered commands for noisy local checks:

```bash
rtk cargo test
rtk cargo clippy -- -D warnings
rtk cargo run -- scan tests/fixtures/mcp_servers/safe_calculator
```

Use raw commands for complete diagnostics:

```bash
rtk proxy cargo test
rtk proxy cargo run -- scan tests/fixtures/mcp_servers/safe_calculator --format sarif --output target/agentshield/scan.sarif
```

Rules:

- Do not filter final JSON, SARIF, HTML, or console artifacts consumed by users,
  clients, CI, or GitHub Code Scanning.
- Do not rely on filtered output to make security-critical decisions.
- If a test, parser, detector, or policy check fails, rerun the specific
  command raw before making code changes based on the failure.

## Build Velocity & Measurement Discipline

- **Destructive Measurement Rule (Warn Before Any `clean`):** `cargo clean` or
  `cargo clean -p <crate>` vaporizes warm incremental build artifacts and compiler
  caches. Never run `cargo clean` without explicit user confirmation.
- **Toolchain Pinning:** `rust-toolchain.toml` pins the canonical stable channel,
  `clippy`, and `rustfmt`.
- **High-Performance Linkers:** See `.cargo/config.toml.example` to opt into `mold`
  (Linux) or fast linkers locally for maximum iteration velocity.

