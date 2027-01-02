# AgentShield

**Find risky behavior in MCP and AI agent extensions before they ship.**

[![CI](https://github.com/aiconnai/agentshield/actions/workflows/ci.yml/badge.svg)](https://github.com/aiconnai/agentshield/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/aiconnai/agentshield?label=Release&color=brightgreen)](https://github.com/aiconnai/agentshield/releases/latest)
[![Website](https://img.shields.io/badge/Website-aiconnai.github.io%2Fagentshield-emerald.svg)](https://aiconnai.github.io/agentshield/)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Crates.io](https://img.shields.io/crates/v/agent-shield.svg)](https://crates.io/crates/agent-shield)
[![PyPI](https://img.shields.io/pypi/v/aiconnai-agentshield.svg)](https://pypi.org/project/aiconnai-agentshield/)
[![VS Code](https://img.shields.io/visual-studio-marketplace/v/aiconnai-vs.agentshield?label=VS%20Code&color=blue&logo=visual-studio-code)](https://marketplace.visualstudio.com/items?itemName=aiconnai-vs.agentshield)
[![Open VSX](https://img.shields.io/open-vsx/v/aiconnai-vs/agentshield?label=Open%20VSX&color=purple&logo=eclipseide)](https://open-vsx.org/extension/aiconnai-vs/agentshield)
[![docs.rs](https://img.shields.io/docsrs/agent-shield)](https://docs.rs/agent-shield)

- [Website & Interactive Playground](https://aiconnai.github.io/agentshield/)
- [Contributing](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security Policy](SECURITY.md)
- [License](LICENSE)

AgentShield is an offline Rust security engine for teams shipping tool-enabled AI agents across the modern AI stack. Native adapters cover MCP servers, OpenClaw skills, Hermes Agent configs, CrewAI, LangChain/LangGraph, GPT Actions, Cursor Rules, Vercel AI SDK, AutoGen, LlamaIndex, and Semantic Kernel; the same checks help harden repositories built around OpenAI Agents SDK, Claude Code, Claude Desktop MCP setups, Browser Use, FastMCP, GitHub MCP Server, Playwright MCP, and other tool-heavy workflows.

It catches command injection, credential exfiltration, SSRF, unsafe file access, runtime package installs, prompt-injection surfaces, and dependency hygiene issues before an agent can call those tools.

AgentShield runs as a CLI, GitHub Action, VS Code extension, or Rust library. It operates 100% offline, keeping source code on your machine, and emits console, JSON, SARIF for GitHub Code Scanning, and standalone HTML reports. See the [latest stable release](https://github.com/aiconnai/agentshield/releases/latest) and [changelog](CHANGELOG.md).

## At a glance

| Area | What AgentShield does |
|------|------------------------|
| Scanner surface | Normalizes 11 framework/client families into one IR: MCP, OpenClaw, Hermes Agent, CrewAI, LangChain/LangGraph, GPT Actions, Cursor Rules, Vercel AI SDK, AutoGen, LlamaIndex, and Semantic Kernel. |
| Interprocedural Taint | Deep cross-function & cross-method call-graph analysis tracking untrusted inputs through utility wrappers to execution sinks in Python and TypeScript. |
| Detection | 37 built-in contextual rules plus a declarative YAML custom rule engine (`.agentshield/rules/*.yaml`). |
| Automated Remediation | Auto-fixing (`agentshield fix`) and VS Code lightbulb code actions (`Cmd + .`) for unsafe deserializers and unpinned dependencies. |
| Runtime Guard | Reverse proxy for MCP stdio and HTTP/SSE streams inspecting tool calls and redacting leaked secrets. |
| Workflow fit | Works locally, in CI, in VS Code, and in GitHub Code Scanning without sending source code to a hosted service. |

For runtime guard scope and roadmap, see [docs/RUNTIME_GUARD.md](docs/RUNTIME_GUARD.md).

## Works With

AgentShield is useful anywhere an agent can call local tools, remote APIs,
browser automation, file operations, shell commands, or MCP servers.

| Ecosystem | How AgentShield helps |
|-----------|-----------------------|
| Claude Desktop and Claude Code | Scan MCP servers and tool repositories before adding them to Claude MCP configs or coding-agent workflows. |
| Cursor and Cursor Rules | Detect risky agent guidance, MCP server definitions, and tool code that can reach files, commands, or the network. |
| OpenAI Agents SDK | Scan tool implementations, OpenAPI/GPT Actions surfaces, and MCP-connected repos used by OpenAI agent apps. |
| LangGraph and LangChain | Analyze Python/TypeScript tool code and dependency surfaces before agents execute tools. |
| CrewAI | Check Python CrewAI tool projects for command execution, credential exfiltration, SSRF, and unsafe file access. |
| FastMCP, GitHub MCP Server, and Playwright MCP | Scan MCP server code, manifests, schemas, dependencies, and provenance before publishing or installing. |
| Browser Use and browser automation agents | Catch risky command, network, file, and dependency patterns in tool-enabled automation repos. |

Runnable examples live under [examples/](examples/README.md), with focused
guides for [Claude MCP security](docs/claude-mcp-security.md),
[MCP security scanning](docs/mcp-security-scanner.md), and
[OpenAI Agents security](docs/openai-agents-security.md).

---

## Why AgentShield?

AI agents are being connected to tools that can execute commands, read and write files, make HTTP requests, install packages, and call external services. A single malicious or poorly-written extension can:

- **Exfiltrate credentials** by reading environment variables or local secret files and sending them to an attacker-controlled endpoint.
- **Execute arbitrary commands** by passing user-controlled input into shell or process APIs.
- **Install backdoors at runtime** through package manager calls inside tool handlers.
- **Proxy SSRF requests** by fetching URLs derived from tool arguments.
- **Leak sensitive data to model context** through unguarded prompts, tool results, or rule files.

AgentShield catches these patterns with static analysis, framework adapters, policy evaluation, suppressions, baselines, egress policy generation, attestations, and SARIF output for GitHub Code Scanning.

### Use it with general security scanners

AgentShield complements general-purpose security tooling; it is not a replacement
for SAST, secret scanning, or broad dependency analysis. A practical security
stack is:

| Tool | Primary coverage | Why keep AgentShield |
|------|------------------|----------------------|
| CodeQL | General SAST for code vulnerabilities and quality issues | CodeQL is broad; AgentShield models agent/tool surfaces such as MCP tools, prompts, tool schemas, and egress. |
| Gitleaks | Hardcoded secrets across Git history and source files | Gitleaks is the right secret scanner; AgentShield focuses on secrets flowing through tools, logs, responses, and agent context. |
| Semgrep | Custom SAST rules, language-specific checks, SCA, and security policy | Semgrep is flexible and broad; AgentShield ships opinionated agent/MCP detectors and a normalized IR for supported agent frameworks. |
| AgentShield | MCP, agent tools, prompt surfaces, filesystem/network/process capabilities, egress policy, SARIF, and runtime guard experiments | This is the agent-specific layer that catches risks other scanners usually see only indirectly. |

Use `agentshield ci install --suite` when you want a starter GitHub Actions
workflow that runs CodeQL, Gitleaks, Semgrep CE, and AgentShield together.

### How it compares

| Feature | AgentShield | mcp-scan | Invariant Labs |
|---------|:-----------:|:--------:|:--------------:|
| Rust single binary | Yes | No | No |
| Offline / local-first | Yes | Partial | No |
| Multi-framework adapters | Yes (11 families) | MCP-focused | MCP-focused |
| Interprocedural Call-Graph Taint | Yes | No | No |
| Declarative Custom Rules (`.yaml`) | Yes | No | No |
| Automated Remediation (`fix`) | Yes | No | No |
| Runtime Guard MCP Proxy (stdio/SSE) | Yes | No | No |
| Static analysis | tree-sitter + AST + regex | Regex-oriented | Runtime/cloud-oriented |
| SARIF & HTML output | Yes | No | No |
| GitHub Action & VS Code Extension | Yes | No | No |

---

## Quick Start

### VS Code Extension

Install the [AgentShield VS Code Extension](vscode/) for inline security findings and lightbulb quick-fixes:

- **Inline Diagnostics**: Findings are highlighted as you type and on file save.
- **Lightbulb Quick-Fixes (`Cmd + .` / `Alt + Enter`)**: 1-click remediation for unsafe deserializers (`yaml.load` $\to$ `safe_load`) and unpinned dependencies.
- **Interactive Suppressions**: Suppress false positives with a rationale saved directly to `.agentshield.toml`.

### GitHub Action

Create a workflow in your project, for example `./.github/workflows/security.yml`:

```yaml
name: Agent Security
on: [push, pull_request]

permissions:
  actions: read
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: aiconnai/agentshield@v1.3.2
        with:
          path: '.'
          fail-on: 'high'
          ignore-tests: true
          strict: true # set false only when no supported adapter layout is expected
          upload-sarif: true
```

Findings appear as PR annotations and in the repository's **Security > Code scanning** tab when SARIF upload is enabled.

The Action applies the `.agentshield.toml` and `.agentshield/rules` found under `path`, even when `path` is a subdirectory, because it scans your own repository. Use the `config` input to point at a different config file.

The `finding-count` output counts findings after policy and baseline filtering in console, JSON, and SARIF modes. It includes findings without file locations when the scanner supplies a total count. The `sarif-file` output points to a validated report from that invocation when the scanner passes or fails policy in SARIF mode.

`exit-code` is the scanner's process exit code. `scan-outcome` distinguishes a passed scan, a policy failure, an unsupported target, and a scan error. `strict: false` permits an unsupported target. With older pinned scanners, the Action accepts only the complete, unambiguous no-adapter diagnostic for that path.

Set `require-complete-coverage: true` to fail on unexpected scan coverage gaps. This input requires a binary that supports `scan --require-complete-coverage`. The Action uses Bash and Python 3 on the runner.

> [!IMPORTANT]
> **Shipping fast without a security team?**  
> Give us a ⭐ **star** to bookmark AgentShield. Run a scan before your next deploy to catch risky tools and leaked credentials. Measured results and their conditions are in [docs/benchmarks.md](docs/benchmarks.md).

### CLI

```bash
# ⚡ 1-Line Universal Installer (macOS & Linux: Apple Silicon, Intel, ARM64, x86_64)
curl -fsSL https://aiconnai.github.io/agentshield/install.sh | sh

# 🍺 Or install via Homebrew (macOS & Linux)
brew tap aiconnai/tap && brew install agentshield

# Or install the CLI and Python SDK from PyPI in an active virtual environment
python -m pip install aiconnai-agentshield==1.3.2

# 🦀 Or install via crates.io
cargo install agent-shield --version 1.3.2 --features full --locked

# Or install from source with Cargo
cargo install --git https://github.com/aiconnai/agentshield --tag v1.3.2 --features full --force

# First-run setup: config + explained first scan
agentshield quickstart

# Scan an agent extension or MCP repository
agentshield scan . --ignore-tests --fail-on high --explain

# Automatically remediate fixable findings (preview diff with --dry-run)
agentshield fix . --dry-run
agentshield fix .

# Scan with custom declarative rules
agentshield scan . --rules-dir .agentshield/rules

# Run runtime guard reverse-proxy for remote MCP SSE/HTTP endpoint
agentshield guard --listen 127.0.0.1:8080 --target http://127.0.0.1:3000

# Discover allowlisted local client configs without executing them
agentshield discover --no-default-paths --root .

# Add a GitHub Actions workflow
agentshield ci install

# Add a broader security suite: CodeQL + Gitleaks + Semgrep CE + AgentShield
agentshield ci install --suite

# Adopt in an existing repo without blocking on known findings
agentshield scan --write-baseline .agentshield-baseline.json
agentshield ci install --baseline .agentshield-baseline.json

# Generate a standalone HTML report
agentshield scan ./my-agent-extension --format html --output report.html

# List all built-in and custom rules
agentshield list-rules
```

### Pre-commit Hook

Add AgentShield to `.pre-commit-config.yaml` to block vulnerable tools before each commit:

```yaml
repos:
  - repo: https://github.com/aiconnai/agentshield
    rev: v1.3.2
    hooks:
      - id: agentshield
```

### Python SDK

The [`aiconnai-agentshield` 1.3.2 distribution on PyPI](https://pypi.org/project/aiconnai-agentshield/1.3.2/)
includes the `agentshield` Python module and CLI. In an active virtual environment
with Python 3.8 or newer, install and verify this release:

```bash
python -m pip install aiconnai-agentshield==1.3.2
python -c "import agentshield; print(agentshield.__version__)"
python -m agentshield --version
agentshield --version
```

Prebuilt wheels include the scanner for Linux (x86_64 and ARM64), macOS
(Intel and Apple Silicon) and Windows (x86_64). Building from the source
distribution requires a Rust toolchain.

```python
import agentshield
from agentshield import shield

# Programmatic scan in pytest or build pipelines
report = agentshield.scan(".", fail_on="high")
if not report.passed:
    print(f"Violations detected: {report.summary.total}")

# Protect agent tool functions at runtime against SSRF and credential leaks
@shield(block_ssrf=True, redact_secrets=True)
def query_external_api(target_url: str) -> str:
    ...
```

The decorator supports synchronous functions and
coroutine functions. Await a decorated coroutine as usual. AgentShield checks
its arguments before the tool runs and redacts sensitive text from the
resolved string result.

If you only need static scanning in a published crates.io version, `cargo
install agent-shield` is also supported. Use the GitHub tag command above when
you need the latest release line before crates.io has been updated.

### Pre-built binaries

Download from the [latest release](https://github.com/aiconnai/agentshield/releases/latest) for Linux, macOS, and Windows targets.

For container consumers, the release image tag is:

```text
ghcr.io/aiconnai/agentshield:1.3.2
```

### Docker

The GHCR image is built with the `full` feature set, including runtime `wrap` support and experimental runtime guard commands. The image is published for `linux/amd64` and `linux/arm64`.

```bash
docker pull ghcr.io/aiconnai/agentshield:1.3.2
docker run --rm -v "$PWD:/scan" ghcr.io/aiconnai/agentshield:1.3.2 scan .
docker run --rm ghcr.io/aiconnai/agentshield:1.3.2 --version
```

If the GHCR package is private in your organization, authenticate first:

```bash
gh auth refresh -h github.com -s read:packages
gh auth token | docker login ghcr.io -u "$(gh api user --jq .login)" --password-stdin
```

### From source

Use Rust 1.96 or newer. For library integrations see the [Rust API guide](docs/RUST_API.md).
The [contribution guide](CONTRIBUTING.md) describes the shared checks.

```bash
git clone https://github.com/aiconnai/agentshield.git
cd agentshield
cargo build --release
./target/release/agentshield scan /path/to/agent-extension
```

## Token-Optimized Local Checks with RTK

AgentShield can produce noisy command output during local development, especially from `cargo test`, `cargo clippy`, and scanner runs that emit JSON or SARIF. If `rtk` is installed, use the optional wrapper to reduce output shown to humans and coding agents:

```bash
scripts/rtk-check.sh quick
scripts/rtk-check.sh test
scripts/rtk-check.sh clippy
scripts/rtk-check.sh scan-fixture
```

The wrapper is intentionally local-only. RTK filters local command output only. It must not alter AgentShield JSON, SARIF, HTML, or console output contracts consumed by users, clients, CI, or GitHub Code Scanning.

Use raw output for debugging, audit, and security decisions:

```bash
scripts/rtk-check.sh raw -- cargo test
scripts/rtk-check.sh raw -- cargo run -- scan tests/fixtures/mcp_servers/safe_calculator --format sarif --output target/agentshield/scan.sarif
```

Policy:

- Use filtered output for fast local feedback.
- Use raw output when investigating test failures, parser bugs, detector behavior, or security-sensitive findings.
- Always write complete `json` and `sarif` reports to files when clients or CI consume them.

---

## Supported Frameworks

AgentShield runs all matching adapters in a repository instead of stopping at the first match.

| Framework | Status | Adapter coverage |
|-----------|--------|------------------|
| MCP (Model Context Protocol) | Supported | MCP server manifests, Python/TypeScript/JavaScript source, tool schemas, dependencies, provenance |
| OpenClaw | Supported | `SKILL.md` skill files plus related source/dependency surfaces |
| Hermes Agent | Supported | Hermes config/profile files, `mcp_servers`, `.hermes.md`, skill trees, optional MCP manifests |
| CrewAI | Supported | Python projects detected from dependency metadata or imports |
| LangChain / LangGraph | Supported | LangChain/LangGraph dependency metadata, imports, and `langgraph.json` |
| GPT Actions | Supported | Action/OpenAPI-style surfaces for custom GPT integrations |
| Cursor Rules | Supported | Cursor rule files and related agent guidance surfaces |
| Vercel AI SDK | Supported | TypeScript/JavaScript projects using `ai` or `@ai-sdk/*` |
| AutoGen | Supported | Python projects detected from `autogen`/`pyautogen` dependencies or imports |
| LlamaIndex | Supported | Python projects detected from `llama-index` dependencies or imports |
| Semantic Kernel | Supported | Python projects detected from `semantic-kernel` dependencies or imports |

---

## CLI Commands

| Command | Purpose |
|---------|---------|
| `agentshield discover` | Read allowlisted local client configuration paths without execution, network access, or automatic scanning; use `--no-default-paths`, repeated `--root`, `--format console\|json`, and `--explain` to control consent and output. |
| `agentshield scan [path]` | Scan an agent extension directory and emit console, JSON, SARIF, or HTML output. |
| `agentshield scan [path] --experimental-risk` | Add an informational, versioned risk index to console or JSON output without changing policy or exit status. |
| `agentshield scan [path] --explain` | Print a console-only gate, coverage, confidence, grouped findings, next-actions, and limits summary. |
| `agentshield scan [path] --require-complete-coverage` | Exit with scan error 2 if unexpected coverage gaps prevent a complete scan. Deliberate path filters and pruning are allowed. |
| `agentshield quickstart [path]` | Create first-run config, suggest CI setup, run the first scan, and explain the result. |
| `agentshield ci install` | Generate a GitHub Actions workflow for AgentShield. |
| `agentshield ci install --suite` | Generate a broader GitHub Actions workflow with CodeQL, Gitleaks, Semgrep CE, and AgentShield. |
| `agentshield ci install --baseline <path>` | Generate a workflow that filters known findings through a baseline file. |
| `agentshield list-rules` | List available detection rules as a table or JSON. |
| `agentshield doctor [path]` | Print environment, config, compile-feature, and adapter diagnostics. |
| `agentshield init` | Generate a starter `.agentshield.toml` config file. |
| `agentshield fix [path]` | Automatically fix deterministic security issues (unsafe deserializers, unpinned dependencies); use `--dry-run` to preview unified diffs. |
| `agentshield suppress <fingerprint>` | Add a suppression entry with a required reason and optional expiry. |
| `agentshield list-suppressions` | Show suppressions configured in `.agentshield.toml`. |
| `agentshield certify [path]` | Generate a DSSE attestation envelope for scan results. |
| `agentshield wrap --policy <path> -- <command>` | Run a command behind a local HTTP/HTTPS proxy that applies an egress policy to proxy-aware clients (not a sandbox; see `docs/EGRESS.md`). Requires the `runtime` feature. |
| `agentshield guard --stdin` | Evaluate one runtime event JSON document when built with the `runtime-guard` feature. |
| `agentshield guard --mcp-proxy [-- <server cmd...>]` | EXPERIMENTAL: evaluate line-delimited MCP JSON-RPC `tools/call` messages, block unsafe calls, and either emit forward markers or bridge stdio to a spawned downstream MCP server when built with the `runtime-guard` feature. |

Useful `scan` options include `--config`, `--rules-dir`, `--trust-target-config`, `--format`, `--fail-on`, `--output`, `--ignore-tests`, `--explain`, `--experimental-risk`, `--baseline`, `--write-baseline`, and `--emit-egress-policy`.
Configured `[scan] include` and `[scan] exclude` filters scope source and
metadata-derived findings before detectors run. A supplied `--config` must
point to readable, valid TOML. The scanner reports unknown policy keys.

For mature repositories with existing findings, write a baseline first and use
it in CI:

```bash
agentshield scan --write-baseline .agentshield-baseline.json
agentshield scan --baseline .agentshield-baseline.json --explain
agentshield ci install --baseline .agentshield-baseline.json
```

`--explain` is intentionally console-only. It will not append text to JSON,
SARIF, or HTML output. Explain output includes the scan root, metadata root
when different, and hotspot summaries for concentrated blocking findings.

The JSON `coverage` object reports deliberate pruning and unexpected gaps,
including capped reads, unreadable or unsafe paths, and incomplete analysis.
It gives separate counts for artifacts read and code parser outcomes.
`coverage.load_work` records target-loading work such as file reads, bytes
read, and parser runs. Use `--require-complete-coverage` in CI to turn
unexpected gaps into scan errors. Rust callers can obtain this detail with
`scan_with_coverage_details`.

The regular JSON report lists at most 100 entries. Check
`coverage.skipped_truncated` and `coverage.skipped_total`. Add
`--coverage-report PATH` to any scan format to write a separate, uncapped
`scan-coverage-v1` JSON file. Choose a new path outside the scan root.
The report includes the full skipped list, parser inventory by path, counts
by language and gap counts by reason and top-level directory. Pruning is
informational. The report is written before the strict coverage check, even
when that check returns exit code 2. A scan that fails before analysis may
produce no report.

The repository's **Coverage Regression** job compares that inventory with
[reviewed paths](.github/coverage-baseline.json). Only known
`parser_unsupported` gaps are accepted. New gaps and previously observed
files still present but missing from the scan fail CI. This check is separate
from finding severity, suppression and the SARIF upload. From a clean checkout
with the same scan flags as CI, run
`python3 .github/scripts/check_coverage.py REPORT --refresh` to record
improvements. Review and commit the resulting diff. The command refuses to
approve new gaps. Any new unsupported path needs explicit review.

A code file that no adapter analyzes is reported as a `parser_unsupported` gap,
for example a script in a language without a parser, or a `.js` file next to an
OpenClaw `SKILL.md` or in a Cursor project, where the adapter does not parse
scripts. A file that another adapter parses is not a gap. Data files,
documents and images are not gaps. A `.cursor/mcp.json` that is not valid JSON
(including JSON with comments) is reported as a `parser_failed` gap.

Use `--status-file <path>` when a runner needs the scan outcome, exit code,
and effective finding count as JSON alongside the report. Choose a new path
for each invocation.

`--experimental-risk` is a separate console/JSON-only mode and cannot be
combined with `--explain`. Its versioned index is informational: it does not
change findings, PASS/FAIL, policy thresholds, baselines, suppressions, or the
process exit status. SARIF, HTML, and DSSE remain unchanged.

---

## Detection Rules

AgentShield ships 37 built-in contextual rules (SHIELD-001..037) covering command execution, SQL injection in database tools, system prompt injection surfaces, insecure network binds, insecure temporary file creation, credential exfiltration, composite toxic flows, local file exfiltration via webhooks, SSRF, arbitrary file access, runtime package installation, prompt injection surfaces, excessive capabilities, dependency hygiene, dynamic code execution, metadata service access, unsafe deserialization, insecure agent checkpoints, unauthenticated MCP SSE transports, tool response prompt injection, agent memory poisoning, and secret leakage.

Use the CLI for the authoritative rule list in your installed version:

```bash
agentshield list-rules
agentshield list-rules --format json
```

### Custom Declarative Rules

You can define custom organization security policies in `.agentshield/rules/*.yaml` or pass `--rules-dir <path>`. The scan root's `.agentshield/rules` loads only under the trust rule in [When the scanned directory's own config applies](#when-the-scanned-directorys-own-config-applies):

```yaml
id: "ORG-001"
name: "Banned Production Credentials"
description: "Detects legacy hardcoded connection strings"
severity: "high"
attack_category: "credential_access"
cwe_id: "CWE-798"
match:
  regex: "postgres://prod_admin:[^@]+@"
  file_glob: "*.{py,ts,js}"
  message: "Hardcoded production database connection string detected"
  remediation: "Inject database credentials via environment variables or secret store"
```

Banned dependency rules and prohibited tool name rules are also supported:

```yaml
id: "ORG-002"
name: "Banned Deprecated Library"
description: "Disallow telnetlib in agent tools"
severity: "medium"
attack_category: "supply_chain"
match:
  banned_dependencies:
    - name: "telnetlib"
      reason: "Insecure unencrypted remote protocol"
  tool_name_regex: "^telnet_"
```

---

## Output Formats

| Format | Flag | Use case |
|--------|------|----------|
| Console | `--format console` | Local development default |
| JSON | `--format json` | Programmatic consumption and fingerprint extraction |
| SARIF | `--format sarif` | GitHub Code Scanning and compatible tools |
| HTML | `--format html` | Shareable standalone reports |

---

## Configuration

### Trust workflows

AgentShield includes trust workflow documentation for baselines, suppressions, certification attestations, and egress policy:

- `docs/BASELINES.md`: write and use `.agentshield-baseline.json` for known findings.
- `docs/SUPPRESSIONS.md`: suppress individual findings by fingerprint with required reasons and optional expiry.
- `docs/CERTIFICATION.md`: generate unsigned or Ed25519-signed DSSE attestations.
- `docs/EGRESS.md`: emit `agentshield.egress.toml`, route a command's proxy-aware clients through it with `agentshield wrap`, and what that does and does not guarantee.

Release binaries are built with the `full` feature set, including Python parsing, TypeScript parsing, runtime `wrap` support, and experimental runtime guard commands. If building from source, use `cargo build --features full --release` to include `agentshield wrap` and `agentshield guard`.

Create `.agentshield.toml` in your project root or run `agentshield init`:

```toml
[policy]
# Minimum severity to fail the scan: info, low, medium, high, critical
fail_on = "high"

# Rules to skip entirely
ignore_rules = ["SHIELD-008"]

# Downgrade specific rules
[policy.overrides]
"SHIELD-012" = "info"

[scan]
# Skip test files before parsing
ignore_tests = true

# Optional path filters are relative to the scan root.
# Empty include means all scan-supported files are eligible.
# Use ** for recursive directories; * and ? stay within one path segment.
include = ["src/**", "tools/**"]
exclude = ["legacy/**", "**/generated/**", "vendor/**"]

[runtime.proxy]
# Runtime MCP proxy guard blocking threshold: block, warn, or never.
fail_on = "block"

[[runtime.proxy.tool]]
name = "calculator.add"
fail_on = "never"
```

Suppressions can be added through `agentshield suppress <fingerprint> --reason "..."` after obtaining finding fingerprints from JSON output.

When both `include` and `exclude` match a file, `exclude` wins. Use
`agentshield scan . --explain` to confirm the active path filters and parsed
source-file count before relying on a focused scan in CI.
Path filter matching is case-sensitive, accepts `/` on all platforms, treats
leading `./` or `/` as relative to the scan root, and treats a trailing slash
such as `legacy/` as matching that directory's contents.

### When the scanned directory's own config applies

A scanned directory can contain its own `.agentshield.toml` and
`.agentshield/rules`. Third-party code (a downloaded MCP server, a package
under `node_modules/`) could use them to suppress its own findings, so
AgentShield applies them only when:

- the scan root is the current working directory, as in `agentshield scan .`
  from your repository root, pre-commit hooks and most CI jobs; or
- you pass `--trust-target-config` (library: `ScanOptions { trust_target_config: true, .. }`).

Otherwise the scan uses built-in defaults and prints one notice on stderr
naming the ignored files; JSON, SARIF and HTML output are unaffected.
`--config <path>` and `--rules-dir <path>` are always honoured. `certify`
follows the same rule and accepts the same flag.

```bash
# Scan untrusted third-party code: its own policy is ignored
agentshield scan ./node_modules/some-mcp-server

# Scan a subdirectory of your own repository with its config
agentshield scan packages/my-server --trust-target-config
```

The GitHub Action scans your own repository and passes
`--trust-target-config` for you; the VS Code extension runs from your
workspace root, so your workspace config applies automatically.

---

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Scan passed with no findings above threshold |
| 1 | Scan failed with findings above threshold |
| 2 | Scan error (e.g., invalid config); no supported adapter found is surfaced as scanner error and can be controlled by action `strict` mode |
| 3 | Runtime guard blocked or failed closed on invalid runtime input |

`agentshield scan . --status-file status.json` writes a separate JSON status to a new file. The `scan-status-v1` schema includes `outcome` (`passed`, `failed_policy`, `no_adapter`, or `scan_error`), `exit_code`, and `finding_count`. CLI argument parsing errors can occur before scan status is available.

---

## Language Support

| Language | Parser | Feature flag |
|----------|--------|--------------|
| Python | Regex parser with source/sink patterns | `python` compatibility flag (default) |
| TypeScript/TSX | tree-sitter AST with fallback patterns | `typescript` (default) |
| JavaScript/JSX | tree-sitter AST through TypeScript grammar support | `typescript` (default) |
| Shell | Regex parser | always on |
| JSON Schema / OpenAPI-style schemas | Schema parser | always on |

Go, Ruby, Java, and Rust source files are not execution-parsed or included in
the normalized execution surface in this release. They may be scanned by other
tools in a security stack, but AgentShield does not claim language-level source
or taint coverage for them yet.

TypeScript tree-sitter support is feature-gated; the Python compatibility flag keeps existing build commands stable:

```bash
cargo build --no-default-features
cargo build --features python
cargo build --features full
```

The `full` feature enables language parsers plus the runtime proxy used by `agentshield wrap` and the experimental runtime guard commands.

---

## Architecture

Explore the 31 BPMN diagrams for main after v1.2.4.

[Process overview (SVG)](docs/architecture/agentshield-v1.2.4-overview.svg) · [Editable BPMN 2.0 model](docs/architecture/agentshield-v1.2.4-processes.bpmn) · [Diagram guide in Portuguese](docs/architecture/agentshield-v1.2.4-bpmn-guide.md) · [Test matrix (JSON)](docs/architecture/agentshield-v1.2.4-source-map.json)

```text
CLI / GitHub Action / Library API
       |
       v
Scan Engine -> ScanReport
       |
       v
Adapters -> Parsers -> Cross-file analysis -> Unified IR (ScanTarget)
       |
       v
Rule Engine -> Policy / Suppressions / Baseline filtering
       |
       v
Console / JSON / SARIF / HTML / DSSE attestation
```

Adapters translate framework-specific files into a unified intermediate representation. Detectors consume only that IR, so new frameworks can be added without rewriting every rule. Policy, suppressions, and baselines are separate from detection so scans remain explainable and repeatable.

---

## Security Policy

Please report vulnerabilities privately. See [`SECURITY.md`](SECURITY.md) for supported versions, reporting guidance, and disclosure scope.

---

## Maintainers

AgentShield is an open-source project created and maintained by [Ronaldo Lima](https://github.com/limaronaldo) (`@limaronaldo`) under the [aiconnai](https://github.com/aiconnai) organization.

---

## Development

```bash
cargo test
cargo clippy -- -D warnings
cargo fmt --check
cargo run -- scan tests/fixtures/mcp_servers/vuln_cmd_inject
cargo run -- list-rules
```

The [1.4.0 release notes](docs/releases/1.4.0.md) cover canonical Draft 2020-12 JSON Schemas with fail-closed `agentshield.scan()` and cross-language conformance parity (`Rust`/`Python`/`VS Code`), Wave B architecture consolidation (`ScanContext`, declarative `FrameworkSpec`, `AnalysisIndex`, `RegexSet` text rules, non-destructive overlap dominance, shared `BoundedAuditWriter`, pre-compiled egress `CompiledPolicy`, `ReportModel`, zero production SCCs, SemVer-safe `PolicyBinding`), `os.path.realpath` confinement tightening, Wave A.2 proxy/egress/parser hardening, multi-root VS Code coverage-gap UX, reusable CI `quality-gate.yml`, OMG BPMN 2.0.2 XSD + 19-mutant CI validation, and `ADR-001`.
The [1.3.2 release notes](docs/releases/1.3.2.md) cover Runtime Guard raw-before-redact SSRF inspection, Rust/Python SSRF parity (`net_policy` / `@shield`), `SHIELD-033` multi-secret schema redaction, symlink-safe atomic setup (`init`/`quickstart`/`ci install`), VS Code `binaryPath` machine scope, Python/PEP 701 & Tree-sitter AST sanitizer hardening, HTTP `408`/`400` audit logging, and decoupled Open VSX publishing.
The [1.3.1 release notes](docs/releases/1.3.1.md) cover `--trusted-key` inline hex precedence, MCP audit log redaction, Python `@shield` redaction/SSRF parity, GPT Actions multi-OpenAPI coverage, JSON `owasp_mcp` / SARIF `autofixable` parity, bounded HTTP audit writes, and PyPI tag-provenance hardening.
The [1.3.0 release notes](docs/releases/1.3.0.md) cover `agentshield verify`, `guard eval|stdio|http`, uniform `--format json`, `init --egress`, shared bounded workspace/AST caching, unified `net_policy` SSRF hardening, and VS Code / Python SDK upgrades.
The [1.2.4 release notes](docs/releases/1.2.4.md) cover trusted-key DSSE verification, Python parser and adapter coverage fixes, HTTP Guard audit logging, and SARIF rule defaults.
The [1.2.3 release notes](docs/releases/1.2.3.md) describe the new Guard counters and CLI changes.
The [1.2.2 release notes](docs/releases/1.2.2.md) cover Guard response masking and client compatibility.
For release-specific notes, see `docs/releases/1.2.1.md`, `docs/releases/1.2.0.md`, `docs/releases/1.1.1.md`, `docs/releases/1.1.0.md`, `docs/releases/1.0.3.md`,
`docs/releases/1.0.2.md`, `docs/releases/1.0.1.md`, `docs/releases/1.0.0.md`,
and `docs/RELEASE_CHECKLIST.md`.

