# Changelog

## [1.4.0] - 2027-01-02

### Added

- Multi-root workspace scanning across all open workspace folders with per-folder coverage-gap surfacing in the Output channel and status bar tooltip.
- Canonical JSON Schema parity checks in `vscode/src/test/conformance.test.ts` validating `vscode/src/types.ts` against `schemas/scan-report.schema.json` and `schemas/scan-status-v1.schema.json` (adding `sql_injection`, `owasp_mcp`, `summary`, and `coverage` types).

### Fixed

- Preserve prior workspace diagnostics on transient scanner or parse errors instead of clearing visible findings.
- Update CLI compatibility guidance to recommend `v1.4.0+`.

## [1.3.2] - 2027-01-01

### Security

- Restrict `agentshield.binaryPath` to `"scope": "machine"` so untrusted or shared workspace settings cannot override the scanner binary path.

### Changed

- Decouple Open VSX publishing from the Visual Studio Marketplace release job and update CLI compatibility notes to recommend `v1.3.2+`.

## [1.3.1] - 2026-12-29

### Fixed

- Automatically schedule one consolidated revalidation scan when a clean document is opened while an existing workspace scan is already in flight, ensuring Quick Fix and Suppress bind to the active editor revision without requiring a manual rescan.
- Updated CLI compatibility notes in `vscode/README.md` to document the v1.3.0+ (`v1.3.1+` recommended) CLI requirement for `suppress --scan-root` and workspace `fix` policy flags.

## [1.3.0] - 2026-12-29

### Fixed

- Distinguish `no_adapter` workspaces from scan errors via `--status-file`, showing an informational status bar state instead of `$(error)`.
- Honor `agentshield.configPath` when invoking `agentshield suppress`.
- Reconcile locationless workspace findings (such as `SHIELD-008`) between the Problems panel and status bar finding count.
- Revalidate unbound diagnostics scanned while a file was closed when the document is opened (`onDidOpenTextDocument`).

### Changed

- Cache CLI `--version` lookups per configured binary path across scans.
- Read additive `autofixable` finding metadata when offering Lightbulb Quick Fixes, falling back to built-in fixable rule IDs on older CLIs.

## [1.2.4] - 2026-12-13

- Align the extension package version with the 1.2.4 CLI. The scan integration is unchanged.

## [1.2.3] - 2026-12-12

- Align the extension package version with the 1.2.3 CLI. The scan integration is unchanged.

## [1.2.2] - 2026-12-12

- Align the extension package version with the 1.2.2 CLI. The scan integration is unchanged.

## [1.2.1] - 2026-12-10

### Fixed

- Scope Quick Fix to the selected finding and scanned document revision.
- Apply the active scan policy and baseline when revalidating a fix.
- Show the version of the CLI that ran the scan.

### Added

- Documented current framework support for MCP, OpenClaw, CrewAI, LangChain/LangGraph, GPT Actions, and Cursor Rules.
- Added CLI compatibility notes for the extension's `agentshield scan --format json` integration and expected finding fields.
- Added suppression workflow notes explaining fingerprint-based CLI suppressions and how later scans honor them.

## [0.1.0] - 2026-02-20

### Added

- Initial release
- Inline diagnostics from AgentShield scan results
- Automatic scanning on file save (debounced 2s)
- Automatic scanning on workspace open
- Manual scan via command palette: "AgentShield: Scan Workspace"
- Status bar item showing scan status and finding count
- Configurable binary path, ignore-tests, timeout
- Severity mapping: Critical/High → Error, Medium → Warning, Low/Info → Information
- Clickable rule IDs linking to documentation
- Remediation text in related diagnostic information
