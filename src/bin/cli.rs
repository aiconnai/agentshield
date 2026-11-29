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

use clap::{Parser, Subcommand};

use discover::cmd_discover;
use reporting::{CertifyArgs, cmd_certify, cmd_list_suppressions, cmd_suppress};
use rules::cmd_list_rules;
#[cfg(all(feature = "runtime-guard", feature = "runtime"))]
use runtime::cmd_guard_http_sse;
#[cfg(feature = "runtime")]
use runtime::cmd_wrap;
#[cfg(feature = "runtime-guard")]
use runtime::{cmd_guard, cmd_mcp_proxy, cmd_mcp_proxy_transport};
use scan::{ScanArgs, cmd_scan};
use setup::{CiInstallRequest, cmd_ci_install, cmd_doctor, cmd_init, cmd_quickstart};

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

        /// Config file path
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,

        /// Output format (console, json, sarif, html)
        #[arg(long, short = 'f', default_value = "console")]
        format: String,

        /// Minimum severity to fail (info, low, medium, high, critical)
        #[arg(long)]
        fail_on: Option<String>,

        /// Write output to file instead of stdout
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,

        /// Skip test files (test/, tests/, __tests__/, *.test.ts, *.spec.ts, etc.)
        #[arg(long)]
        ignore_tests: bool,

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

        /// Add an experimental informational risk index (console or JSON only)
        #[arg(long)]
        experimental_risk: bool,

        /// Directory containing custom declarative rules (*.yaml, *.yml, *.json)
        #[arg(long, value_name = "PATH")]
        rules_dir: Option<PathBuf>,

        /// Apply the target's own .agentshield.toml and .agentshield/rules even
        /// when PATH is not the current directory. Use only for code you own.
        #[arg(long)]
        trust_target_config: bool,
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

    /// Generate a starter .agentshield.toml config file
    Init {
        /// Overwrite existing config file
        #[arg(long)]
        force: bool,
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
    },

    /// List all suppressions in .agentshield.toml
    ListSuppressions {
        /// Config file path (defaults to .agentshield.toml in the current directory)
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,
    },

    /// Print environment and configuration diagnostics
    Doctor {
        /// Path to inspect
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Config file path
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,

        /// Emit diagnostics as JSON
        #[arg(long)]
        json: bool,

        /// Skip test files in effective scan settings
        #[arg(long)]
        ignore_tests: bool,
    },

    /// Evaluate one runtime event from stdin as JSON or start an MCP proxy guard
    #[cfg(feature = "runtime-guard")]
    Guard {
        /// Read a RuntimeEvent JSON document from stdin
        #[arg(long)]
        stdin: bool,

        /// EXPERIMENTAL: run an MCP JSON-RPC proxy guard. Reads JSON-RPC
        /// messages (one per line) on stdin, evaluates `tools/call` against
        /// runtime policy, and emits a forward marker or a block error.
        #[arg(long)]
        mcp_proxy: bool,

        /// Listen address for HTTP/SSE & Streamable HTTP MCP proxy guard (e.g. 127.0.0.1:8080)
        #[arg(long)]
        listen: Option<String>,

        /// Target URL of the upstream HTTP/SSE or Streamable HTTP MCP server (e.g. http://127.0.0.1:3000)
        #[arg(long)]
        target: Option<String>,

        /// Optional audit log path for HTTP/SSE proxy requests
        #[arg(long)]
        audit_log: Option<std::path::PathBuf>,

        /// Allowed Origin header value(s) for MCP Streamable HTTP DNS-rebinding checks
        /// (loopback origins http://localhost, 127.0.0.1, [::1] are permitted by default)
        #[arg(long = "allowed-origin")]
        allowed_origins: Vec<String>,

        /// Path to .agentshield.toml for the `[runtime.proxy]` policy
        /// (defaults to ./.agentshield.toml).
        #[arg(long)]
        config: Option<std::path::PathBuf>,

        /// EXPERIMENTAL: with --mcp-proxy, the command after `--` is spawned as
        /// the downstream MCP server and stdio is bridged both ways. Forwarded
        /// `tools/call` requests reach the server and its real response is
        /// returned; blocked ones are not forwarded. With no command, the proxy
        /// runs in line mode (emits `{"forward": ...}` envelopes).
        #[arg(last = true)]
        server: Vec<String>,
    },

    /// Automatically fix deterministic security issues (unsafe deserializers, unpinned dependencies)
    Fix {
        /// Path to the extension directory or file
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Preview proposed fixes as a unified diff without writing to disk
        #[arg(long)]
        dry_run: bool,

        /// Limit fixes to specific rule IDs (e.g., SHIELD-016, SHIELD-009)
        #[arg(long, value_name = "RULE")]
        rules: Vec<String>,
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

        /// Config file path
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,

        /// Skip test files
        #[arg(long)]
        ignore_tests: bool,

        /// Apply the target's own .agentshield.toml and .agentshield/rules even
        /// when PATH is not the current directory. Use only for code you own.
        #[arg(long)]
        trust_target_config: bool,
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
            config,
            format,
            fail_on,
            output,
            ignore_tests,
            baseline,
            include: include_patterns,
            exclude: exclude_patterns,
            write_baseline,
            emit_egress_policy,
            explain,
            experimental_risk,
            rules_dir,
            trust_target_config,
        } => cmd_scan(ScanArgs {
            path,
            config,
            format_str: format,
            fail_on_str: fail_on,
            output_path: output,
            ignore_tests,
            baseline_path: baseline,
            include_patterns,
            exclude_patterns,
            write_baseline_path: write_baseline,
            emit_egress_policy_path: emit_egress_policy,
            explain,
            experimental_risk,
            rules_dir,
            trust_target_config,
        }),
        Commands::Quickstart {
            path,
            force,
            fail_on,
            include_tests,
        } => cmd_quickstart(path, force, fail_on, include_tests),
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
        Commands::Init { force } => cmd_init(force),
        Commands::Suppress {
            fingerprint,
            reason,
            expires,
            config,
        } => cmd_suppress(fingerprint, reason, expires, config),
        Commands::ListSuppressions { config } => cmd_list_suppressions(config),
        Commands::Doctor {
            path,
            config,
            json,
            ignore_tests,
        } => cmd_doctor(path, config, json, ignore_tests),
        Commands::Fix {
            path,
            dry_run,
            rules,
        } => fix::cmd_fix(fix::FixArgs {
            path,
            dry_run,
            rules,
        }),
        #[cfg(feature = "runtime-guard")]
        Commands::Guard {
            stdin,
            mcp_proxy,
            listen,
            target,
            audit_log,
            allowed_origins,
            config,
            server,
        } => {
            if let (Some(listen_addr), Some(target_url)) = (listen, target) {
                #[cfg(feature = "runtime")]
                {
                    cmd_guard_http_sse(listen_addr, target_url, config, audit_log, allowed_origins)
                }
                #[cfg(not(feature = "runtime"))]
                {
                    let _ = (listen_addr, target_url, config, audit_log, allowed_origins);
                    Err(agentshield::error::ShieldError::Config(
                        "HTTP/SSE proxy requires compiling with feature 'runtime' or 'full'".into(),
                    ))
                }
            } else if mcp_proxy {
                if server.is_empty() {
                    cmd_mcp_proxy(config)
                } else {
                    cmd_mcp_proxy_transport(config, server)
                }
            } else {
                cmd_guard(stdin)
            }
        }
        Commands::Certify {
            path,
            sign_key,
            output,
            config,
            ignore_tests,
            trust_target_config,
        } => cmd_certify(CertifyArgs {
            path,
            sign_key,
            output,
            config,
            ignore_tests,
            trust_target_config,
        }),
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
