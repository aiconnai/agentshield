# Contributing

Thanks for helping improve AgentShield.

## Before you start

- Open an issue for discussion if the change is large.
- Fork the repository and create a feature branch.
- Keep commits focused and include context in commit messages.

## Development setup

- Install Rust and run:

```bash
git clone https://github.com/aiconnai/agentshield.git
cd agentshield
cargo build --release
```

## Code quality checks

Before opening a PR, run:

```bash
bash scripts/check.sh
```

The minimum supported Rust version is 1.96. The script runs the same format,
Clippy (all targets and features) and locked all-feature tests as CI.
For a single stage use `bash scripts/check.sh fmt`, `bash scripts/check.sh lint`
or `bash scripts/check.sh test`. See [the Rust API guide](docs/RUST_API.md).

Run the CLI smoke checks you changed before/after your edits when relevant:

```bash
cargo run -- scan tests/fixtures/mcp_servers/vuln_cmd_inject
cargo run -- --help
```

## PR expectations

- Add tests for behavioral changes when possible.
- Keep PRs small and scoped.
- Reference test results in the PR description.

## Questions

If you are unsure about scanner behavior, include a small reproduction sample so reviewers
can validate the finding or false-positive/false-negative change.
