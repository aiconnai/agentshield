# AgentShield for VS Code

**Inline security findings for AI agent extensions.**

AgentShield scans your AI agent tools for command injection, SSRF, credential exfiltration, and additional vulnerability patterns. Findings appear as inline squiggles and in the Problems panel.

## Features

- **Inline diagnostics** — security findings shown directly in the editor with severity-colored underlines
- **Automatic scanning** — rescans on file save (debounced, configurable)
- **Status bar** — shows scan status, finding count, and the installed CLI version
- **37 built-in rules** — SHIELD-001 through SHIELD-037, provided by the installed CLI
- **Framework coverage** — 11 adapter families, listed under [Supported Frameworks](#supported-frameworks)

## Requirements

AgentShield CLI must be installed:

```bash
# From crates.io
cargo install agent-shield

# Or download from releases
# https://github.com/aiconnai/agentshield/releases/latest
```

## Extension Settings

| Setting | Default | Description |
|---------|---------|-------------|
| `agentshield.binaryPath` | `""` | Path to binary (empty = use PATH) |
| `agentshield.ignoreTests` | `true` | Skip test files during scanning |
| `agentshield.scanOnSave` | `true` | Auto-scan after saving files |
| `agentshield.scanOnOpen` | `true` | Scan workspace when opened |
| `agentshield.timeout` | `30` | Scan timeout in seconds |

## Usage

1. Open a project containing AI agent tools
2. The extension auto-scans on open and shows findings inline
3. Use `Cmd+Shift+P` > **AgentShield: Scan Workspace** to trigger a manual scan
4. Click the status bar item to rescan
5. Click a finding's rule ID to view documentation

## Supported Frameworks

The VS Code extension displays findings produced by the installed AgentShield CLI, so coverage depends on the CLI version. Current AgentShield scans cover:

- MCP servers
- OpenClaw skills
- Hermes Agent projects
- CrewAI agents and tools
- LangChain tools and LangGraph projects
- GPT Actions
- Cursor Rules
- Vercel AI SDK projects
- AutoGen projects
- LlamaIndex projects
- Semantic Kernel projects

## CLI Compatibility

The extension shells out to the local AgentShield CLI instead of reimplementing scanning logic:

```bash
agentshield scan <workspace> --format json
```

Scanning requires AgentShield CLI v1.2.4+ (`scan --status-file`). Suppression (`suppress --scan-root`) and workspace fixes (`fix` policy flags without `--fingerprint`) require AgentShield CLI **v1.3.0+** (v1.3.2+ recommended; available from GitHub Releases and `cargo install agent-shield`). The extension reports an upgrade requirement when an older CLI is detected and never retries a write with fewer policy flags.

When `agentshield.ignoreTests` is enabled, the extension also passes `--ignore-tests`.

The extension expects JSON output containing a top-level `findings` array. Each finding should include rule IDs, severity, location, message, remediation, and fingerprint fields so diagnostics can be displayed consistently and suppression state can remain stable across scans.

For a supported finding, **Fix with AgentShield** applies the selected diagnostic in the current file using the workspace's scan policy and baseline. Scan with the file open to enable Quick Fix, and save and rescan after editing. Quick Fix requires a CLI that supports `fix --fingerprint`. After a scan, the AgentShield Output channel shows the version of the CLI selected by `agentshield.binaryPath` or found on `PATH`.

## Suppressions

Suppressions are managed by the AgentShield CLI using each finding's stable fingerprint. Once a finding is suppressed through the CLI workflow, later CLI scans honor that suppression, and the VS Code extension reflects the filtered JSON results it receives from `agentshield scan --format json`.

## Severity Mapping

| AgentShield | VS Code | Color |
|-------------|---------|-------|
| Critical / High | Error | Red underline |
| Medium | Warning | Yellow underline |
| Low / Info | Information | Blue underline |

## Detection Rules

Severities are rule defaults. A finding or your policy may use a different one.

| ID | Name | Severity |
|----|------|----------|
| SHIELD-001 | Command Injection | Critical |
| SHIELD-002 | Credential Exfiltration | Critical |
| SHIELD-003 | SSRF | High |
| SHIELD-004 | Arbitrary File Access | High |
| SHIELD-005 | Runtime Package Install | High |
| SHIELD-006 | Self-Modification | High |
| SHIELD-007 | Prompt Injection Surface | Medium |
| SHIELD-008 | Excessive Permissions | Medium |
| SHIELD-009 | Unpinned Dependencies | Medium |
| SHIELD-010 | Typosquat Detection | Medium |
| SHIELD-011 | Dynamic Code Execution | Critical |
| SHIELD-012 | No Lockfile | Low |
| SHIELD-013 | Metadata SSRF | Critical |
| SHIELD-014 | Download-Write-Execute Chain | Critical |
| SHIELD-015 | Overbroad Filesystem Scope | High |
| SHIELD-016 | Unsafe Deserialization | Critical |
| SHIELD-017 | Archive Traversal (Zip Slip) | High |
| SHIELD-018 | Secret Leakage | High |
| SHIELD-019 | Capability / Description Mismatch | High |
| SHIELD-020 | Arbitrary Read Exfiltration Chain | High |
| SHIELD-021 | SQL Injection | Critical |
| SHIELD-022 | Local File Exfiltration via Webhook | Critical |
| SHIELD-023 | System Prompt Injection Surface | High |
| SHIELD-024 | Insecure Network Bind | High |
| SHIELD-025 | Insecure Temporary File Creation | Medium |
| SHIELD-026 | Insecure Prompt Template Concatenation | High |
| SHIELD-027 | Hardcoded AI & Cloud Provider Secrets | Critical |
| SHIELD-028 | Untrusted Dynamic Tool Registration / Hot-Loading | High |
| SHIELD-029 | Cross-Session State Bleed in Multi-Tenant Agents | Medium |
| SHIELD-030 | Tool Description Prompt Injection / Shadow Descriptions | High |
| SHIELD-031 | Insecure Inter-Agent Delegation / Unauthenticated Subagent Spawn | High |
| SHIELD-032 | Insecure MCP Resource URI Path Traversal / Resource Tampering | High |
| SHIELD-033 | Unrestricted Tool Schema Reflection / Sensitive Introspection | Medium |
| SHIELD-034 | Insecure Agent Checkpoint / Unsigned State Deserialization | High |
| SHIELD-035 | Unauthenticated MCP SSE Transport / Missing Origin Validation | High |
| SHIELD-036 | Tool Response Prompt Injection / Unsanitized Parameter Reflection | High |
| SHIELD-037 | Agent Memory Poisoning / Unsanitized Vector Store Write | High |

## Links

- [AgentShield on GitHub](https://github.com/aiconnai/agentshield)
- [Detection Rules Documentation](https://github.com/aiconnai/agentshield/blob/main/docs/RULES.md)
- [GitHub Action](https://github.com/marketplace/actions/agentshield-security-scanner)
