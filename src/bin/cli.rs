use std::path::PathBuf;
use std::process;

#[path = "cli/discover.rs"]
mod discover;
#[path = "../discovery/mod.rs"]
mod discovery;
#[path = "cli/fix.rs"]
mod fix;
#[path = "cli/reporting.rs"]
mod reporting;
#[path = "cli/rules.rs"]
mod rules;
#[path = "cli/runtime.rs"]
mod runtime;
#[path = "cli/scan.rs"]
mod scan;
#[path = "cli/setup.rs"]
mod setup;

use clap::{Args, Parser, Subcommand, ValueEnum};

use discover::cmd_discover;
use reporting::{
    CertifyArgs, VerifyArgs, cmd_certify, cmd_list_suppressions, cmd_suppress, cmd_verify,
};
use rules::cmd_list_rules;
#[cfg(all(feature = "runtime-guard", feature = "runtime"))]
use runtime::cmd_guard_http_sse;
#[cfg(feature = "runtime")]
use runtime::cmd_wrap;
#[cfg(feature = "runtime-guard")]
use runtime::{cmd_guard, cmd_mcp_proxy, cmd_mcp_proxy_transport};
use scan::{ScanArgs, cmd_scan};
use setup::{CiInstallRequest, cmd_ci_install, cmd_doctor, cmd_init, cmd_quickstart};

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ConsoleJsonFormat {
    #[default]
    Console,
    Json,
}

/// Shared scan policy flags used across `scan`, `fix`, and `certify`.
#[derive(Args, Debug, Clone, Default)]
struct ScanPolicyArgs {
    /// Config file path
    #[arg(long, short = 'c')]
    config: Option<PathBuf>,

    /// Skip test files (test/, tests/, __tests__/, *.test.ts, *.spec.ts, etc.)
    #[arg(long)]
    ignore_tests: bool,

    /// Directory containing custom declarative rules (*.yaml, *.yml, *.json)
    #[arg(long, value_name = "PATH")]
    rules_dir: Option<PathBuf>,

    /// Apply the target's own .agentshield.toml and .agentshield/rules even
    /// when PATH is not the current directory. Use only for code you own.
    #[arg(long)]
    trust_target_config: bool,
}

impl ScanPolicyArgs {
    fn into_scan_options(
        self,
        format: agentshield::output::OutputFormat,
        fail_on_override: Option<agentshield::rules::Severity>,
    ) -> agentshield::ScanOptions {
        agentshield::ScanOptions {
            config_path: self.config,
            format,
            fail_on_override,
            ignore_tests: self.ignore_tests,
            custom_rules_dir: self.rules_dir,
            trust_target_config: self.trust_target_config,
        }
    }
}

/// Source re-scan policy flags for `verify`, all gated on `--source`.
#[derive(Args, Debug, Clone, Default)]
struct VerifySourcePolicyArgs {
    /// Config file path used when re-scanning --source
    #[arg(long, short = 'c', requires = "source")]
    config: Option<PathBuf>,

    /// Skip test files when re-scanning --source
    #[arg(long, requires = "source")]
    ignore_tests: bool,

    /// Directory containing custom rules used when re-scanning --source
    #[arg(long, value_name = "PATH", requires = "source")]
    rules_dir: Option<PathBuf>,

    /// Apply the --source target's own .agentshield.toml and .agentshield/rules even
    /// when DIR is not the current directory. Use only for code you own.
    #[arg(long, requires = "source")]
    trust_target_config: bool,
}

impl VerifySourcePolicyArgs {
    fn into_policy_args(self) -> ScanPolicyArgs {
        ScanPolicyArgs {
            config: self.config,
            ignore_tests: self.ignore_tests,
            rules_dir: self.rules_dir,
            trust_target_config: self.trust_target_config,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "agentshield",
    about = "Security scanner for AI agent extensions (MCP, OpenClaw, Hermes Agent, CrewAI, LangChain, GPT Actions, Cursor Rules)",
    long_about = "AgentShield scans AI agent extensions for security vulnerabilities.\n\n\
                  It detects command injection, credential exfiltration, SSRF, arbitrary \
                  file access, supply chain issues, and more. Results can be output as \
                  console text, JSON, SARIF (GitHub Code Scanning), or HTML reports.",
    version,
    author
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Discover allowlisted local client configurations without scanning them
    Discover {
        /// Do not inspect known configuration paths under the effective profile
        #[arg(long)]
        no_default_paths: bool,

        /// Inspect allowlisted configuration layouts under this explicit root
        #[arg(long, value_name = "PATH")]
        root: Vec<PathBuf>,

        /// Output format (console, json)
        #[arg(long, short = 'f', default_value = "console")]
        format: String,

        /// Explain paths, limits, and symlink policy before reading
        #[arg(long)]
        explain: bool,
    },

    /// Scan an agent extension for security issues
    Scan {
        /// Path to the extension directory
        #[arg(default_value = ".")]
        path: PathBuf,

        #[command(flatten)]
        policy: ScanPolicyArgs,

        /// Output format (console, json, sarif, html)
        #[arg(long, short = 'f', default_value = "console")]
        format: String,

        /// Minimum severity to fail (info, low, medium, high, critical)
        #[arg(long)]
        fail_on: Option<String>,

        /// Write output to file instead of stdout
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,

        /// Write versioned scan status to a new JSON file
        #[arg(long, value_name = "PATH")]
        status_file: Option<PathBuf>,

        /// Filter out findings that match a previously written baseline file
        #[arg(long, value_name = "PATH")]
        baseline: Option<PathBuf>,

        /// Extra include patterns for scan path filtering (repeatable).
        #[arg(long, value_name = "PATTERN")]
        include: Vec<String>,

        /// Extra exclude patterns for scan path filtering (repeatable).
        #[arg(long, value_name = "PATTERN")]
        exclude: Vec<String>,

        /// Write all current findings as a baseline file
        #[arg(long, value_name = "PATH")]
        write_baseline: Option<PathBuf>,

        /// Analyze scan results and emit a starter egress policy to the given path
        #[arg(long, value_name = "PATH")]
        emit_egress_policy: Option<PathBuf>,

        /// Explain the gate, coverage, confidence, grouped findings, and next actions.
        ///
        /// This is console-only so JSON, SARIF, and HTML output contracts stay stable.
        #[arg(long)]
        explain: bool,

        /// Write full parser inventory and coverage gaps to a new JSON file
        #[arg(long, value_name = "PATH")]
        coverage_report: Option<PathBuf>,

        /// Fail the scan when unexpected gaps prevent complete coverage
        #[arg(long)]
        require_complete_coverage: bool,

        /// Add an experimental informational risk index (console or JSON only)
        #[arg(long)]
        experimental_risk: bool,
    },

    /// First-run setup: create config, inspect coverage, and run an explained scan
    Quickstart {
        /// Project directory to initialize and scan
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Overwrite an existing .agentshield.toml
        #[arg(long)]
        force: bool,

        /// Minimum severity to fail (info, low, medium, high, critical)
        #[arg(long, default_value = "high")]
        fail_on: String,

        /// Include test files in the first scan and generated config
        #[arg(long)]
        include_tests: bool,

        /// Trust an existing .agentshield.toml and .agentshield/rules inside the target directory
        #[arg(long)]
        trust_target_config: bool,
    },

    /// Install CI integration helpers
    Ci {
        #[command(subcommand)]
        command: CiCommand,
    },

    /// List all available detection rules
    ListRules {
        /// Output format (table, json)
        #[arg(long, short = 'f', default_value = "table")]
        format: String,

        /// Optional directory containing custom declarative rules (*.yaml, *.yml, *.json)
        #[arg(long, value_name = "PATH")]
        rules_dir: Option<PathBuf>,
    },

    /// Generate a starter .agentshield.toml (or agentshield.egress.toml with --egress)
    Init {
        /// Overwrite existing config file
        #[arg(long)]
        force: bool,

        /// Generate a starter agentshield.egress.toml egress policy file
        #[arg(long)]
        egress: bool,
    },

    /// Add a suppression entry to .agentshield.toml for a specific finding
    Suppress {
        /// SHA-256 fingerprint of the finding to suppress (from --format json output)
        fingerprint: String,

        /// Mandatory reason explaining why this finding is suppressed
        #[arg(long, short = 'r')]
        reason: String,

        /// Optional expiry date in YYYY-MM-DD format
        #[arg(long, short = 'e')]
        expires: Option<String>,

        /// Config file path (defaults to .agentshield.toml in the current directory)
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,

        /// Project root used to validate the fingerprint, independent of --config
        #[arg(long, value_name = "PATH")]
        scan_root: Option<PathBuf>,
        /// Load the same custom rules used for the original scan
        #[arg(long, value_name = "DIR")]
        rules_dir: Option<PathBuf>,
        /// Exclude test files when validating the fingerprint
        #[arg(long)]
        ignore_tests: bool,
    },

    /// List all suppressions in .agentshield.toml
    ListSuppressions {
        /// Config file path (defaults to .agentshield.toml in the current directory)
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,

        /// Output format (console, json)
        #[arg(long, short = 'f', value_enum, default_value_t = ConsoleJsonFormat::Console)]
        format: ConsoleJsonFormat,
    },

    /// Print environment and configuration diagnostics
    Doctor {
        /// Path to inspect
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Config file path
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,

        /// Output format (console, json)
        #[arg(long, short = 'f', value_enum, default_value_t = ConsoleJsonFormat::Console)]
        format: ConsoleJsonFormat,

        /// Hidden legacy alias for `--format json`
        #[arg(long, hide = true)]
        json: bool,

        /// Skip test files in effective scan settings
        #[arg(long)]
        ignore_tests: bool,
    },

    /// Runtime guard and MCP proxy (`guard eval`, `guard stdio`, `guard http`)
    #[cfg(feature = "runtime-guard")]
    #[command(subcommand_negates_reqs = true)]
    Guard {
        #[command(subcommand)]
        mode: Option<GuardSubcommand>,

        /// Legacy alias for `guard eval`: read a RuntimeEvent JSON document from stdin
        #[arg(long, hide = true)]
        stdin: bool,

        /// Legacy flag for `guard --stdin`: reject unknown top-level fields
        #[arg(long, requires = "stdin", hide = true)]
        strict_schema: bool,

        /// Legacy alias for `guard stdio`: run an MCP JSON-RPC stdio proxy guard
        #[arg(long, hide = true)]
        mcp_proxy: bool,

        /// Legacy flag for `guard http`: listen address (e.g. 127.0.0.1:8080)
        #[arg(long, hide = true)]
        listen: Option<String>,

        /// Legacy flag for `guard http`: upstream target URL (e.g. http://127.0.0.1:3000)
        #[arg(long, hide = true)]
        target: Option<String>,

        /// Legacy flag for `guard stdio`/`guard http`: optional audit log path
        #[arg(long, hide = true)]
        audit_log: Option<std::path::PathBuf>,

        /// Legacy flag for `guard http`: allowed Origin header value(s)
        #[arg(long = "allowed-origin", hide = true)]
        allowed_origins: Vec<String>,

        /// Legacy flag for `guard stdio`/`guard http`: path to .agentshield.toml
        #[arg(long, hide = true)]
        config: Option<std::path::PathBuf>,

        /// Legacy downstream MCP server command for `guard --mcp-proxy -- <server>`
        #[arg(last = true, hide = true)]
        server: Vec<String>,
    },

    /// Automatically fix deterministic security issues (unsafe deserializers, unpinned dependencies)
    Fix {
        /// Path to the extension directory or to the only file to modify
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Preview proposed fixes as a unified diff without writing to disk
        #[arg(long)]
        dry_run: bool,

        /// Output format (console, json)
        #[arg(long, short = 'f', value_enum, default_value_t = ConsoleJsonFormat::Console)]
        format: ConsoleJsonFormat,

        /// Limit fixes to specific rule IDs (e.g., SHIELD-016, SHIELD-009)
        #[arg(long, value_name = "RULE")]
        rules: Vec<String>,

        /// Fix the finding with this fingerprint in the selected file
        #[arg(long, value_name = "SHA256", value_parser = fix::parse_fingerprint)]
        fingerprint: Option<String>,

        /// Require the selected finding to still be on this 1-based line
        #[arg(long, value_name = "LINE", requires = "fingerprint")]
        line: Option<std::num::NonZeroUsize>,

        /// Directory used for the original scan (defaults to the file's parent)
        #[arg(long, value_name = "DIR")]
        scan_root: Option<PathBuf>,

        #[command(flatten)]
        policy: ScanPolicyArgs,

        /// Omit findings recorded in the given baseline file
        #[arg(long, value_name = "PATH")]
        baseline: Option<PathBuf>,
    },

    /// Generate a DSSE attestation envelope for scan results
    Certify {
        /// Path to the extension directory
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Path to Ed25519 private key file (32 bytes raw or 64 hex chars), or '-' for stdin
        #[arg(long)]
        sign_key: Option<PathBuf>,

        /// Write output to file instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,

        #[command(flatten)]
        policy: ScanPolicyArgs,
    },

    /// Verify a DSSE attestation envelope against trusted Ed25519 public keys
    Verify {
        /// Path to DSSE attestation envelope JSON file, or '-' for stdin
        envelope: PathBuf,

        /// Trusted Ed25519 public key (inline 64-char hex, or path to a 32-byte raw or 64-hex file; prefix 64-hex filenames with './'); may be repeated
        #[arg(long = "trusted-key", value_name = "FILE|HEX", required = true)]
        trusted_keys: Vec<String>,

        /// Re-scan this source directory and verify its content-bound manifest digest (v2 attestations only)
        #[arg(long, value_name = "DIR")]
        source: Option<PathBuf>,

        /// Output format (console, json)
        #[arg(long, short = 'f', value_enum, default_value_t = ConsoleJsonFormat::Console)]
        format: ConsoleJsonFormat,

        #[command(flatten)]
        policy: VerifySourcePolicyArgs,
    },

    /// Enforce egress policy on a command via a local HTTP proxy
    #[cfg(feature = "runtime")]
    Wrap {
        /// Path to egress policy file (agentshield.egress.toml)
        #[arg(long, value_name = "PATH")]
        policy: PathBuf,

        /// Path to an operator override policy (same format). Can only restrict, never expand.
        #[arg(long = "override-policy", value_name = "PATH")]
        override_policy: Option<PathBuf>,

        /// Audit log output path (overrides policy config)
        #[arg(long, value_name = "PATH")]
        audit_log: Option<PathBuf>,

        /// The command to wrap (use -- before the command)
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

#[cfg(feature = "runtime-guard")]
#[derive(Subcommand, Debug)]
enum GuardSubcommand {
    /// Evaluate one RuntimeEvent JSON document from stdin
    Eval {
        /// Reject unknown top-level fields in the runtime event
        #[arg(long)]
        strict_schema: bool,
    },

    /// Run an MCP JSON-RPC stdio proxy guard (line mode, or bridge `-- <server>...`)
    Stdio {
        /// Path to .agentshield.toml for the `[runtime.proxy]` policy
        /// (defaults to ./.agentshield.toml)
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,

        /// Optional JSONL audit log path for stdio proxy decisions
        #[arg(long)]
        audit_log: Option<PathBuf>,

        /// Downstream MCP server command to spawn and bridge over stdio
        #[arg(last = true)]
        server: Vec<String>,
    },

    /// Run an HTTP/SSE & Streamable HTTP MCP proxy guard
    Http {
        /// Listen address for HTTP/SSE & Streamable HTTP MCP proxy guard (e.g. 127.0.0.1:8080)
        #[arg(long)]
        listen: String,

        /// Target URL of the upstream HTTP/SSE or Streamable HTTP MCP server (e.g. http://127.0.0.1:3000)
        #[arg(long)]
        target: String,

        /// Path to .agentshield.toml for the `[runtime.proxy]` policy
        /// (defaults to ./.agentshield.toml)
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,

        /// Optional JSONL audit log path for HTTP/SSE proxy requests
        #[arg(long)]
        audit_log: Option<PathBuf>,

        /// Allowed Origin header value(s) for MCP Streamable HTTP DNS-rebinding checks
        /// (loopback origins http://localhost, 127.0.0.1, [::1] are permitted by default)
        #[arg(long = "allowed-origin")]
        allowed_origins: Vec<String>,
    },
}

#[derive(Subcommand)]
enum CiCommand {
    /// Generate a GitHub Actions workflow for AgentShield
    Install {
        /// Workflow output path
        #[arg(long, short = 'o', default_value = ".github/workflows/agentshield.yml")]
        output: PathBuf,

        /// Overwrite an existing workflow file
        #[arg(long)]
        force: bool,

        /// Repository path to scan in CI
        #[arg(long, default_value = ".")]
        scan_path: String,

        /// Minimum severity to fail (info, low, medium, high, critical)
        #[arg(long, default_value = "high")]
        fail_on: String,

        /// Include test files in CI scans
        #[arg(long)]
        include_tests: bool,

        /// Baseline file to filter existing findings in CI
        #[arg(long, value_name = "PATH")]
        baseline: Option<String>,

        /// Disable AgentShield SARIF upload in the generated workflow
        #[arg(long)]
        no_sarif: bool,

        /// Generate a broader security suite with CodeQL, Gitleaks, Semgrep CE, and AgentShield
        #[arg(long)]
        suite: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Discover {
            no_default_paths,
            root,
            format,
            explain,
        } => cmd_discover(!no_default_paths, root, format, explain),
        Commands::Scan {
            path,
            policy,
            format,
            fail_on,
            output,
            status_file,
            baseline,
            include: include_patterns,
            exclude: exclude_patterns,
            write_baseline,
            emit_egress_policy,
            explain,
            coverage_report,
            require_complete_coverage,
            experimental_risk,
        } => cmd_scan(ScanArgs {
            path,
            config: policy.config,
            format_str: format,
            fail_on_str: fail_on,
            output_path: output,
            status_path: status_file,
            ignore_tests: policy.ignore_tests,
            baseline_path: baseline,
            include_patterns,
            exclude_patterns,
            write_baseline_path: write_baseline,
            emit_egress_policy_path: emit_egress_policy,
            explain,
            coverage_report,
            require_complete_coverage,
            experimental_risk,
            rules_dir: policy.rules_dir,
            trust_target_config: policy.trust_target_config,
        }),
        Commands::Quickstart {
            path,
            force,
            fail_on,
            include_tests,
            trust_target_config,
        } => cmd_quickstart(path, force, fail_on, include_tests, trust_target_config),
        Commands::Ci { command } => match command {
            CiCommand::Install {
                output,
                force,
                scan_path,
                fail_on,
                include_tests,
                baseline,
                no_sarif,
                suite,
            } => cmd_ci_install(CiInstallRequest {
                output,
                force,
                scan_path,
                fail_on,
                include_tests,
                baseline,
                upload_sarif: !no_sarif,
                suite,
            }),
        },
        Commands::ListRules { format, rules_dir } => cmd_list_rules(format, rules_dir),
        Commands::Init { force, egress } => cmd_init(force, egress),
        Commands::Suppress {
            fingerprint,
            reason,
            expires,
            config,
            scan_root,
            rules_dir,
            ignore_tests,
        } => cmd_suppress(
            fingerprint,
            reason,
            expires,
            config,
            scan_root,
            rules_dir,
            ignore_tests,
        ),
        Commands::ListSuppressions { config, format } => cmd_list_suppressions(config, format),
        Commands::Doctor {
            path,
            config,
            format,
            json,
            ignore_tests,
        } => cmd_doctor(
            path,
            config,
            json || format == ConsoleJsonFormat::Json,
            ignore_tests,
        ),
        Commands::Fix {
            path,
            dry_run,
            format,
            rules,
            fingerprint,
            line,
            scan_root,
            policy,
            baseline,
        } => fix::cmd_fix(fix::FixArgs {
            path,
            dry_run,
            format,
            rules,
            fingerprint,
            expected_line: line.map(std::num::NonZeroUsize::get),
            scan_root,
            baseline_path: baseline,
            scan_options: policy
                .into_scan_options(agentshield::output::OutputFormat::Console, None),
        }),
        #[cfg(feature = "runtime-guard")]
        Commands::Guard {
            mode,
            stdin,
            strict_schema,
            mcp_proxy,
            listen,
            target,
            audit_log,
            allowed_origins,
            config,
            server,
        } => match resolve_guard_dispatch(
            mode,
            stdin,
            strict_schema,
            mcp_proxy,
            listen,
            target,
            audit_log,
            allowed_origins,
            config,
            server,
        ) {
            Err(err) => Err(err),
            Ok(GuardDispatch {
                mode:
                    GuardMode::HttpSse {
                        listen,
                        target,
                        audit_log,
                        allowed_origins,
                    },
                config,
                ..
            }) => {
                #[cfg(feature = "runtime")]
                {
                    cmd_guard_http_sse(listen, target, config, audit_log, allowed_origins)
                }
                #[cfg(not(feature = "runtime"))]
                {
                    let _ = (listen, target, config, audit_log, allowed_origins);
                    Err(agentshield::error::ShieldError::Config(
                        "HTTP/SSE proxy requires compiling with feature 'runtime' or 'full'".into(),
                    ))
                }
            }
            Ok(GuardDispatch {
                mode: GuardMode::McpProxyLine { audit_log },
                config,
                ..
            }) => cmd_mcp_proxy(config, audit_log),
            Ok(GuardDispatch {
                mode: GuardMode::McpProxyTransport { server, audit_log },
                config,
                ..
            }) => cmd_mcp_proxy_transport(config, server, audit_log),
            Ok(GuardDispatch {
                mode: GuardMode::Stdin { explicit },
                strict_schema,
                ..
            }) => cmd_guard(explicit, strict_schema),
        },
        Commands::Certify {
            path,
            sign_key,
            output,
            policy,
        } => cmd_certify(CertifyArgs {
            path,
            sign_key,
            output,
            config: policy.config,
            rules_dir: policy.rules_dir,
            ignore_tests: policy.ignore_tests,
            trust_target_config: policy.trust_target_config,
        }),
        Commands::Verify {
            envelope,
            trusted_keys,
            source,
            format,
            policy,
        } => {
            let policy = policy.into_policy_args();
            cmd_verify(VerifyArgs {
                envelope,
                trusted_keys,
                source,
                format,
                config: policy.config,
                rules_dir: policy.rules_dir,
                ignore_tests: policy.ignore_tests,
                trust_target_config: policy.trust_target_config,
            })
        }
        #[cfg(feature = "runtime")]
        Commands::Wrap {
            policy,
            override_policy,
            audit_log,
            command,
        } => cmd_wrap(policy, override_policy, audit_log, command),
    };

    match result {
        Ok(exit_code) => process::exit(exit_code),
        Err(e) => {
            eprintln!("Error: {}", e);
            process::exit(e.exit_code());
        }
    }
}

#[cfg(feature = "runtime-guard")]
#[derive(Debug, PartialEq, Eq)]
struct GuardDispatch {
    mode: GuardMode,
    config: Option<PathBuf>,
    strict_schema: bool,
}

#[cfg(feature = "runtime-guard")]
#[allow(clippy::too_many_arguments)]
fn resolve_guard_dispatch(
    subcommand: Option<GuardSubcommand>,
    stdin: bool,
    strict_schema: bool,
    mcp_proxy: bool,
    listen: Option<String>,
    target: Option<String>,
    audit_log: Option<PathBuf>,
    allowed_origins: Vec<String>,
    config: Option<PathBuf>,
    server: Vec<String>,
) -> Result<GuardDispatch, agentshield::error::ShieldError> {
    if let Some(sub) = subcommand {
        let has_legacy = stdin
            || strict_schema
            || mcp_proxy
            || listen.is_some()
            || target.is_some()
            || audit_log.is_some()
            || !allowed_origins.is_empty()
            || config.is_some()
            || !server.is_empty();
        if has_legacy {
            return Err(agentshield::error::ShieldError::Config(
                "cannot combine `guard` subcommands (`eval`, `stdio`, `http`) with legacy top-level flags"
                    .into(),
            ));
        }
        return Ok(match sub {
            GuardSubcommand::Eval { strict_schema } => GuardDispatch {
                mode: GuardMode::Stdin { explicit: true },
                config: None,
                strict_schema,
            },
            GuardSubcommand::Stdio {
                config,
                audit_log,
                server,
            } => GuardDispatch {
                mode: if server.is_empty() {
                    GuardMode::McpProxyLine { audit_log }
                } else {
                    GuardMode::McpProxyTransport { server, audit_log }
                },
                config,
                strict_schema: false,
            },
            GuardSubcommand::Http {
                listen,
                target,
                config,
                audit_log,
                allowed_origins,
            } => GuardDispatch {
                mode: GuardMode::HttpSse {
                    listen,
                    target,
                    audit_log,
                    allowed_origins,
                },
                config,
                strict_schema: false,
            },
        });
    }

    let mode = validate_guard_mode(
        stdin,
        mcp_proxy,
        listen,
        target,
        audit_log,
        allowed_origins,
        server,
    )?;
    Ok(GuardDispatch {
        mode,
        config,
        strict_schema,
    })
}

#[cfg(feature = "runtime-guard")]
#[derive(Debug, PartialEq, Eq)]
enum GuardMode {
    HttpSse {
        listen: String,
        target: String,
        audit_log: Option<PathBuf>,
        allowed_origins: Vec<String>,
    },
    McpProxyLine {
        audit_log: Option<PathBuf>,
    },
    McpProxyTransport {
        server: Vec<String>,
        audit_log: Option<PathBuf>,
    },
    Stdin {
        explicit: bool,
    },
}

#[cfg(feature = "runtime-guard")]
fn validate_guard_mode(
    stdin: bool,
    mcp_proxy: bool,
    listen: Option<String>,
    target: Option<String>,
    audit_log: Option<PathBuf>,
    allowed_origins: Vec<String>,
    server: Vec<String>,
) -> Result<GuardMode, agentshield::error::ShieldError> {
    use agentshield::error::ShieldError;

    let has_listen = listen.is_some();
    let has_target = target.is_some();

    if has_listen != has_target {
        return Err(ShieldError::Config(
            "`guard` requires both `--listen` and `--target` together for HTTP/SSE proxy mode"
                .into(),
        ));
    }

    if let (Some(listen), Some(target)) = (listen, target) {
        if mcp_proxy || stdin || !server.is_empty() {
            return Err(ShieldError::Config(
                "`--listen`/`--target` cannot be combined with `--mcp-proxy`, `--stdin`, or `-- <server>`"
                    .into(),
            ));
        }
        return Ok(GuardMode::HttpSse {
            listen,
            target,
            audit_log,
            allowed_origins,
        });
    }

    if !allowed_origins.is_empty() {
        return Err(ShieldError::Config(
            "`--allowed-origin` requires `--listen` and `--target`".into(),
        ));
    }

    if mcp_proxy {
        if stdin {
            return Err(ShieldError::Config(
                "`--mcp-proxy` cannot be combined with `--stdin`".into(),
            ));
        }
        return if server.is_empty() {
            Ok(GuardMode::McpProxyLine { audit_log })
        } else {
            Ok(GuardMode::McpProxyTransport { server, audit_log })
        };
    }

    if audit_log.is_some() {
        return Err(ShieldError::Config(
            "`--audit-log` requires `--listen`/`--target` or `--mcp-proxy`".into(),
        ));
    }

    if !server.is_empty() {
        return Err(ShieldError::Config(
            "`-- <server>` requires `--mcp-proxy`".into(),
        ));
    }

    Ok(GuardMode::Stdin { explicit: stdin })
}

#[cfg(all(test, feature = "runtime-guard"))]
mod guard_cli_tests {
    use super::*;

    #[test]
    fn reject_lone_listen_or_target() {
        let err = validate_guard_mode(
            false,
            false,
            Some("127.0.0.1:8080".into()),
            None,
            None,
            vec![],
            vec![],
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);

        let err = validate_guard_mode(
            false,
            false,
            None,
            Some("http://127.0.0.1:3000".into()),
            None,
            vec![],
            vec![],
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn reject_conflicting_guard_flags() {
        assert!(validate_guard_mode(true, true, None, None, None, vec![], vec![],).is_err());
        assert!(
            validate_guard_mode(
                false,
                true,
                Some("127.0.0.1:8080".into()),
                Some("http://127.0.0.1:3000".into()),
                None,
                vec![],
                vec![],
            )
            .is_err()
        );
        assert!(
            validate_guard_mode(
                false,
                false,
                None,
                None,
                None,
                vec![],
                vec!["node".into(), "server.js".into()],
            )
            .is_err()
        );
        assert!(
            validate_guard_mode(
                false,
                false,
                None,
                None,
                Some(PathBuf::from("audit.jsonl")),
                vec![],
                vec![],
            )
            .is_err()
        );
    }

    #[test]
    fn accept_valid_guard_modes() {
        assert_eq!(
            validate_guard_mode(true, false, None, None, None, vec![], vec![]).unwrap(),
            GuardMode::Stdin { explicit: true }
        );
        assert_eq!(
            validate_guard_mode(false, true, None, None, None, vec![], vec![]).unwrap(),
            GuardMode::McpProxyLine { audit_log: None }
        );
        assert_eq!(
            validate_guard_mode(
                false,
                true,
                None,
                None,
                Some(PathBuf::from("stdio-audit.jsonl")),
                vec![],
                vec!["node".into()],
            )
            .unwrap(),
            GuardMode::McpProxyTransport {
                server: vec!["node".into()],
                audit_log: Some(PathBuf::from("stdio-audit.jsonl")),
            }
        );
        assert_eq!(
            validate_guard_mode(
                false,
                false,
                Some("127.0.0.1:8080".into()),
                Some("http://127.0.0.1:3000".into()),
                None,
                vec!["http://localhost:5173".into()],
                vec![],
            )
            .unwrap(),
            GuardMode::HttpSse {
                listen: "127.0.0.1:8080".into(),
                target: "http://127.0.0.1:3000".into(),
                audit_log: None,
                allowed_origins: vec!["http://localhost:5173".into()],
            }
        );
    }

    #[test]
    fn guard_subcommands_parse_and_resolve_cleanly() {
        let parse_dispatch = |argv: &[&str]| {
            let cli = Cli::try_parse_from(argv).expect("cli parse");
            match cli.command {
                Commands::Guard {
                    mode,
                    stdin,
                    strict_schema,
                    mcp_proxy,
                    listen,
                    target,
                    audit_log,
                    allowed_origins,
                    config,
                    server,
                } => resolve_guard_dispatch(
                    mode,
                    stdin,
                    strict_schema,
                    mcp_proxy,
                    listen,
                    target,
                    audit_log,
                    allowed_origins,
                    config,
                    server,
                ),
                _ => panic!("expected Guard command"),
            }
        };

        assert_eq!(
            parse_dispatch(&["agentshield", "guard", "eval", "--strict-schema"]).unwrap(),
            GuardDispatch {
                mode: GuardMode::Stdin { explicit: true },
                config: None,
                strict_schema: true,
            }
        );

        assert_eq!(
            parse_dispatch(&[
                "agentshield",
                "guard",
                "stdio",
                "--config",
                "p.toml",
                "--audit-log",
                "a.jsonl",
            ])
            .unwrap(),
            GuardDispatch {
                mode: GuardMode::McpProxyLine {
                    audit_log: Some(PathBuf::from("a.jsonl")),
                },
                config: Some(PathBuf::from("p.toml")),
                strict_schema: false,
            }
        );

        assert_eq!(
            parse_dispatch(&[
                "agentshield",
                "guard",
                "stdio",
                "--audit-log",
                "a.jsonl",
                "--",
                "node",
                "server.js",
            ])
            .unwrap(),
            GuardDispatch {
                mode: GuardMode::McpProxyTransport {
                    server: vec!["node".into(), "server.js".into()],
                    audit_log: Some(PathBuf::from("a.jsonl")),
                },
                config: None,
                strict_schema: false,
            }
        );

        assert_eq!(
            parse_dispatch(&[
                "agentshield",
                "guard",
                "http",
                "--listen",
                "127.0.0.1:8080",
                "--target",
                "http://127.0.0.1:3000",
                "-c",
                "p.toml",
                "--audit-log",
                "h.jsonl",
                "--allowed-origin",
                "http://localhost:5173",
            ])
            .unwrap(),
            GuardDispatch {
                mode: GuardMode::HttpSse {
                    listen: "127.0.0.1:8080".into(),
                    target: "http://127.0.0.1:3000".into(),
                    audit_log: Some(PathBuf::from("h.jsonl")),
                    allowed_origins: vec!["http://localhost:5173".into()],
                },
                config: Some(PathBuf::from("p.toml")),
                strict_schema: false,
            }
        );

        // Legacy bare guard still resolves to Stdin { explicit: false } (exit 3)
        assert_eq!(
            parse_dispatch(&["agentshield", "guard"]).unwrap(),
            GuardDispatch {
                mode: GuardMode::Stdin { explicit: false },
                config: None,
                strict_schema: false,
            }
        );

        // Combining legacy top-level flags with a subcommand is rejected (exit 2)
        let mixed = parse_dispatch(&["agentshield", "guard", "--stdin", "eval"]).unwrap_err();
        assert_eq!(mixed.exit_code(), 2);
    }
}
