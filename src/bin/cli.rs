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

        /// Write versioned scan status to a new JSON file
        #[arg(long, value_name = "PATH")]
        status_file: Option<PathBuf>,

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

        /// Write full parser inventory and coverage gaps to a new JSON file
        #[arg(long, value_name = "PATH")]
        coverage_report: Option<PathBuf>,

        /// Fail the scan when unexpected gaps prevent complete coverage
        #[arg(long)]
        require_complete_coverage: bool,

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

        /// Reject unknown top-level fields in the runtime event
        #[arg(long, requires = "stdin")]
        strict_schema: bool,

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
        /// Path to the extension directory or to the only file to modify
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Preview proposed fixes as a unified diff without writing to disk
        #[arg(long)]
        dry_run: bool,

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
        #[arg(long, value_name = "DIR", requires = "fingerprint")]
        scan_root: Option<PathBuf>,

        /// Configuration file used for the original scan
        #[arg(long, value_name = "PATH", requires = "fingerprint")]
        config: Option<PathBuf>,

        /// Directory containing custom rules used for the original scan
        #[arg(long, value_name = "DIR", requires = "fingerprint")]
        rules_dir: Option<PathBuf>,

        /// Exclude test files when revalidating the selected finding
        #[arg(long, requires = "fingerprint")]
        ignore_tests: bool,

        /// Omit findings recorded in the original scan's baseline
        #[arg(long, value_name = "PATH", requires = "fingerprint")]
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

    /// Verify a DSSE attestation envelope against trusted Ed25519 public keys
    Verify {
        /// Path to DSSE attestation envelope JSON file, or '-' for stdin
        envelope: PathBuf,

        /// Trusted Ed25519 public key (path to 32-byte raw or 64-hex file, or inline 64-char hex); may be repeated
        #[arg(long = "trusted-key", value_name = "FILE|HEX", required = true)]
        trusted_keys: Vec<String>,

        /// Re-scan this source directory and verify its content-bound manifest digest (v2 attestations only)
        #[arg(long, value_name = "DIR")]
        source: Option<PathBuf>,

        /// Config file path used when re-scanning --source
        #[arg(long, short = 'c', requires = "source")]
        config: Option<PathBuf>,

        /// Skip test files when re-scanning --source
        #[arg(long, requires = "source")]
        ignore_tests: bool,

        /// Apply the --source target's own .agentshield.toml and .agentshield/rules even
        /// when DIR is not the current directory. Use only for code you own.
        #[arg(long, requires = "source")]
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
            status_file,
            ignore_tests,
            baseline,
            include: include_patterns,
            exclude: exclude_patterns,
            write_baseline,
            emit_egress_policy,
            explain,
            coverage_report,
            require_complete_coverage,
            experimental_risk,
            rules_dir,
            trust_target_config,
        } => cmd_scan(ScanArgs {
            path,
            config,
            format_str: format,
            fail_on_str: fail_on,
            output_path: output,
            status_path: status_file,
            ignore_tests,
            baseline_path: baseline,
            include_patterns,
            exclude_patterns,
            write_baseline_path: write_baseline,
            emit_egress_policy_path: emit_egress_policy,
            explain,
            coverage_report,
            require_complete_coverage,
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
            fingerprint,
            line,
            scan_root,
            config,
            rules_dir,
            ignore_tests,
            baseline,
        } => fix::cmd_fix(fix::FixArgs {
            path,
            dry_run,
            rules,
            fingerprint,
            expected_line: line.map(std::num::NonZeroUsize::get),
            scan_root,
            baseline_path: baseline,
            scan_options: agentshield::ScanOptions {
                config_path: config,
                custom_rules_dir: rules_dir,
                ignore_tests,
                ..Default::default()
            },
        }),
        #[cfg(feature = "runtime-guard")]
        Commands::Guard {
            stdin,
            strict_schema,
            mcp_proxy,
            listen,
            target,
            audit_log,
            allowed_origins,
            config,
            server,
        } => match validate_guard_mode(
            stdin,
            mcp_proxy,
            listen,
            target,
            audit_log,
            allowed_origins,
            server,
        ) {
            Err(err) => Err(err),
            Ok(GuardMode::HttpSse {
                listen,
                target,
                audit_log,
                allowed_origins,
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
            Ok(GuardMode::McpProxyLine) => cmd_mcp_proxy(config),
            Ok(GuardMode::McpProxyTransport { server }) => cmd_mcp_proxy_transport(config, server),
            Ok(GuardMode::Stdin { explicit }) => cmd_guard(explicit, strict_schema),
        },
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
        Commands::Verify {
            envelope,
            trusted_keys,
            source,
            config,
            ignore_tests,
            trust_target_config,
        } => cmd_verify(VerifyArgs {
            envelope,
            trusted_keys,
            source,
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

#[cfg(feature = "runtime-guard")]
#[derive(Debug, PartialEq, Eq)]
enum GuardMode {
    HttpSse {
        listen: String,
        target: String,
        audit_log: Option<PathBuf>,
        allowed_origins: Vec<String>,
    },
    McpProxyLine,
    McpProxyTransport {
        server: Vec<String>,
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

    if audit_log.is_some() || !allowed_origins.is_empty() {
        return Err(ShieldError::Config(
            "`--audit-log` and `--allowed-origin` require `--listen` and `--target`".into(),
        ));
    }

    if mcp_proxy {
        if stdin {
            return Err(ShieldError::Config(
                "`--mcp-proxy` cannot be combined with `--stdin`".into(),
            ));
        }
        return if server.is_empty() {
            Ok(GuardMode::McpProxyLine)
        } else {
            Ok(GuardMode::McpProxyTransport { server })
        };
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
            GuardMode::McpProxyLine
        );
        assert_eq!(
            validate_guard_mode(false, true, None, None, None, vec![], vec!["node".into()],)
                .unwrap(),
            GuardMode::McpProxyTransport {
                server: vec!["node".into()],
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
}
