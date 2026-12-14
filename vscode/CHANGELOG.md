# Changelog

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
