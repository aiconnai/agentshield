use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use agentshield::config::Config;
use agentshield::config::trust::TARGET_CONFIG_FILE;
use agentshield::output::OutputFormat;
use agentshield::{ScanOptions, ScanRequest};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::ConsoleJsonFormat;

pub(super) fn cmd_suppress(
    fingerprint: String,
    reason: String,
    expires: Option<String>,
    config: Option<PathBuf>,
    scan_root: Option<PathBuf>,
    rules_dir: Option<PathBuf>,
    ignore_tests: bool,
) -> Result<i32, agentshield::error::ShieldError> {
    if reason.trim().is_empty() {
        eprintln!("Error: --reason must be a non-empty string");
        return Ok(2);
    }

    if let Some(ref date_str) = expires {
        if jiff::civil::Date::strptime("%Y-%m-%d", date_str).is_err() {
            eprintln!(
                "Error: --expires '{}' is not a valid date (expected YYYY-MM-DD)",
                date_str
            );
            return Ok(2);
        }
    }

    let explicit_config = config.is_some();
    let config_path = config.unwrap_or_else(|| PathBuf::from(TARGET_CONFIG_FILE));
    let legacy_root = scan_root.is_none();
    let workspace = scan_root.unwrap_or_else(|| config_workspace(&config_path));
    let toml_content = match std::fs::read_to_string(&config_path) {
        Ok(content) => Some(content),
        Err(error) if !explicit_config && error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(agentshield::error::ShieldError::Config(format!(
                "Failed to read config file '{}': {error}",
                config_path.display()
            )));
        }
    };
    let options = ScanOptions {
        config_path: explicit_config.then(|| config_path.clone()),
        format: OutputFormat::Console,
        fail_on_override: None,
        ignore_tests,
        custom_rules_dir: rules_dir,
        // An explicit scan root need not belong to the configuration being edited.
        trust_target_config: legacy_root,
    };
    let policy = agentshield::resolve_scan_policy(&workspace, &options)?;
    if policy
        .config
        .policy
        .suppressions
        .iter()
        .any(|s| s.fingerprint == fingerprint)
    {
        println!("Fingerprint {fingerprint} already exists in suppressions; no update needed.");
        return Ok(0);
    }

    let outcome = run_with_resolved_policy(&workspace, options, policy, &[], &[])?;
    let matches = outcome
        .report
        .finding_fingerprints()
        .iter()
        .any(|candidate| candidate == &fingerprint);
    if !matches {
        eprintln!("Error: fingerprint '{fingerprint}' was not found in scan results.");
        return Ok(2);
    }

    let mut doc = toml_content
        .as_deref()
        .unwrap_or_default()
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| {
            agentshield::error::ShieldError::Config(format!("Failed to parse config file: {}", e))
        })?;

    // Ensure "policy" table exists
    if !doc.contains_key("policy") {
        doc["policy"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    let policy = doc["policy"].as_table_mut().ok_or_else(|| {
        agentshield::error::ShieldError::Config("Expected 'policy' to be a table".into())
    })?;

    // Ensure "suppressions" array of tables exists under "policy"
    if !policy.contains_key("suppressions") {
        policy["suppressions"] = toml_edit::Item::ArrayOfTables(toml_edit::ArrayOfTables::new());
    }
    let suppressions = policy["suppressions"]
        .as_array_of_tables_mut()
        .ok_or_else(|| {
            agentshield::error::ShieldError::Config(
                "Expected 'policy.suppressions' to be an array of tables".into(),
            )
        })?;

    if suppressions.iter().any(|entry| {
        entry.get("fingerprint").and_then(|value| value.as_str()) == Some(fingerprint.as_str())
    }) {
        println!("Fingerprint {fingerprint} already exists in suppressions; no update needed.");
        return Ok(0);
    }

    let mut new_entry = toml_edit::Table::new();
    new_entry.insert("fingerprint", toml_edit::value(fingerprint.clone()));
    new_entry.insert("reason", toml_edit::value(reason.clone()));
    if let Some(ref exp) = expires {
        new_entry.insert("expires", toml_edit::value(exp.clone()));
    }
    let created_at = jiff::Timestamp::now()
        .to_zoned(jiff::tz::TimeZone::UTC)
        .date()
        .to_string();
    new_entry.insert("created_at", toml_edit::value(created_at));

    suppressions.push(new_entry);

    let new_toml = doc.to_string();
    save_suppression_config(&config_path, toml_content.as_deref(), &new_toml)?;

    let expires_display = expires
        .as_deref()
        .map(|d| format!(" (expires: {})", d))
        .unwrap_or_default();
    println!(
        "Suppressed finding {} : {}{}",
        display_prefix(&fingerprint, 12),
        reason,
        expires_display
    );

    Ok(0)
}

fn config_workspace(config_path: &std::path::Path) -> PathBuf {
    config_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn save_suppression_config(path: &Path, original: Option<&str>, contents: &str) -> io::Result<()> {
    let destination = if original.is_some() {
        path.canonicalize()?
    } else {
        let filename = path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "config path must name a file")
        })?;
        config_workspace(path).canonicalize()?.join(filename)
    };
    let directory = config_workspace(&destination);
    let lock_id = hex::encode(Sha256::digest(destination.as_os_str().as_encoded_bytes()));
    let lock_path = directory.join(format!(".agentshield-config-{lock_id}.lock"));
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)?;
    // Keep the advisory lock file's identity stable across atomic replacements.
    lock.lock()?;

    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    file.write_all(contents.as_bytes())?;
    if let Some(original) = original {
        let permissions = std::fs::metadata(&destination)?.permissions();
        if permissions.readonly() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "config file is read-only",
            ));
        }
        OpenOptions::new().write(true).open(&destination)?;
        file.as_file().set_permissions(permissions)?;
        file.as_file().sync_all()?;
        if path.canonicalize()? != destination || std::fs::read_to_string(&destination)? != original
        {
            return Err(io::Error::other(
                "config file changed during scan; retry the suppression",
            ));
        }
        file.persist(destination).map_err(|error| error.error)?;
    } else {
        file.as_file().sync_all()?;
        file.persist_noclobber(destination)
            .map_err(|error| error.error)?;
    }
    Ok(())
}

fn display_prefix(value: &str, chars: usize) -> &str {
    value
        .char_indices()
        .nth(chars)
        .map_or(value, |(end, _)| &value[..end])
}

#[derive(Serialize)]
struct SuppressionsJsonReport<'a> {
    schema_version: &'static str,
    total: usize,
    active: usize,
    expired: usize,
    suppressions: Vec<SuppressionJsonEntry<'a>>,
}

#[derive(Serialize)]
struct SuppressionJsonEntry<'a> {
    fingerprint: &'a str,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<&'a str>,
    status: &'static str,
}

pub(super) fn cmd_list_suppressions(
    config: Option<PathBuf>,
    format: ConsoleJsonFormat,
) -> Result<i32, agentshield::error::ShieldError> {
    let cfg = match config {
        Some(path) => Config::load_required(&path)?,
        None => Config::load(Path::new(TARGET_CONFIG_FILE))?,
    };
    let suppressions = &cfg.policy.suppressions;

    if format == ConsoleJsonFormat::Json {
        let mut active = 0usize;
        let mut expired = 0usize;
        let entries: Vec<SuppressionJsonEntry<'_>> = suppressions
            .iter()
            .map(|s| {
                let is_expired = s.is_expired();
                if is_expired {
                    expired += 1;
                } else {
                    active += 1;
                }
                SuppressionJsonEntry {
                    fingerprint: s.fingerprint.as_str(),
                    reason: s.reason.as_str(),
                    expires: s.expires.as_deref(),
                    created_at: s.created_at.as_deref(),
                    status: if is_expired { "expired" } else { "active" },
                }
            })
            .collect();
        let report = SuppressionsJsonReport {
            schema_version: "suppressions-v1",
            total: entries.len(),
            active,
            expired,
            suppressions: entries,
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(0);
    }

    if suppressions.is_empty() {
        println!("No suppressions configured.");
        return Ok(0);
    }

    println!(
        "{:<16}  {:<40}  {:<10}  STATUS",
        "FINGERPRINT", "REASON", "EXPIRES"
    );
    println!("{}", "-".repeat(80));

    for s in suppressions {
        let fp_short = display_prefix(&s.fingerprint, 16);
        let reason_truncated = if s.reason.chars().nth(40).is_some() {
            format!("{}...", display_prefix(&s.reason, 37))
        } else {
            s.reason.clone()
        };
        let expires_display = s.expires.as_deref().unwrap_or("-");
        let status = if s.is_expired() { "expired" } else { "active" };

        println!(
            "{:<16}  {:<40}  {:<10}  {}",
            fp_short, reason_truncated, expires_display, status
        );
    }

    Ok(0)
}

pub(super) struct CertifyArgs {
    pub(super) path: PathBuf,
    pub(super) sign_key: Option<PathBuf>,
    pub(super) output: Option<PathBuf>,
    pub(super) config: Option<PathBuf>,
    pub(super) rules_dir: Option<PathBuf>,
    pub(super) ignore_tests: bool,
    pub(super) trust_target_config: bool,
}

pub(super) struct VerifyArgs {
    pub(super) envelope: PathBuf,
    pub(super) trusted_keys: Vec<String>,
    pub(super) source: Option<PathBuf>,
    pub(super) format: ConsoleJsonFormat,
    pub(super) config: Option<PathBuf>,
    pub(super) rules_dir: Option<PathBuf>,
    pub(super) ignore_tests: bool,
    pub(super) trust_target_config: bool,
}

#[derive(Serialize)]
struct VerifyJsonSubject<'a> {
    name: &'a str,
    sha256: String,
}

#[derive(Serialize)]
struct VerifyJsonScanner<'a> {
    name: &'a str,
    version: &'a str,
}

#[derive(Serialize)]
struct VerifyJsonSuccess<'a> {
    schema_version: &'static str,
    verified: bool,
    version: &'static str,
    legacy: bool,
    subject: VerifyJsonSubject<'a>,
    source_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    scanner: VerifyJsonScanner<'a>,
    finding_count: usize,
    suppression_count: usize,
    scanned_at: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_binding: Option<&'a agentshield::certify::envelope::PolicyBinding>,
}

#[derive(Serialize)]
struct VerifyJsonFailure<'a> {
    schema_version: &'static str,
    verified: bool,
    error: &'a str,
}

pub(super) fn run_with_resolved_policy(
    workspace: &Path,
    options: ScanOptions,
    policy: agentshield::config::trust::ResolvedPolicy,
    include: &[String],
    exclude: &[String],
) -> Result<agentshield::ScanOutcome, agentshield::error::ShieldError> {
    ScanRequest::new(workspace)
        .options(options)
        .resolved_policy(policy)
        .path_filters(include, exclude)
        .run()
}

pub(super) fn run_resolved_scan(
    workspace: &Path,
    options: ScanOptions,
    include: &[String],
    exclude: &[String],
    emit_notice: bool,
) -> Result<
    (
        agentshield::ScanOutcome,
        agentshield::config::trust::ResolvedPolicy,
    ),
    agentshield::error::ShieldError,
> {
    let policy = agentshield::resolve_scan_policy(workspace, &options)?;
    if emit_notice && let Some(notice) = policy.ignored_notice() {
        eprintln!("{notice}");
    }
    let outcome = run_with_resolved_policy(workspace, options, policy.clone(), include, exclude)?;
    Ok((outcome, policy))
}

fn scan_for_attestation(
    path: &Path,
    config: Option<PathBuf>,
    rules_dir: Option<PathBuf>,
    ignore_tests: bool,
    trust_target_config: bool,
    action: &str,
) -> Result<
    (
        agentshield::ScanReport,
        Vec<agentshield::rules::policy::Suppression>,
        agentshield::certify::envelope::PolicyBinding,
    ),
    agentshield::error::ShieldError,
> {
    let options = ScanOptions {
        config_path: config,
        format: OutputFormat::Console,
        fail_on_override: None,
        ignore_tests,
        custom_rules_dir: rules_dir,
        trust_target_config,
    };

    // Resolve once so the attested suppressions and policy binding come from
    // exactly the policy the scan applied, never from an untrusted target's own config.
    let (outcome, policy) = run_resolved_scan(path, options, &[], &[], true)?;
    let suppressions = policy.config.policy.suppressions.clone();
    let policy_binding = agentshield::certify::envelope::PolicyBinding::from_scan(
        &policy,
        ignore_tests,
        outcome.rule_metadata(),
    );
    let (report, coverage) = outcome.into_parts();
    let mut gaps = coverage.gaps();
    if let Some(first) = gaps.next() {
        return Err(agentshield::error::ShieldError::Output(format!(
            "cannot {action} incomplete scan coverage ({} gap(s), including {:?} [{}])",
            1 + gaps.count(),
            first.path,
            first.reason.as_str()
        )));
    }

    Ok((report, suppressions, policy_binding))
}

pub(super) fn cmd_certify(args: CertifyArgs) -> Result<i32, agentshield::error::ShieldError> {
    use agentshield::certify::envelope::{DsseEnvelope, build_attestation_with_fingerprints};

    let CertifyArgs {
        path,
        sign_key,
        output,
        config,
        rules_dir,
        ignore_tests,
        trust_target_config,
    } = args;

    let (report, suppressions, policy_binding) = scan_for_attestation(
        &path,
        config,
        rules_dir,
        ignore_tests,
        trust_target_config,
        "certify",
    )?;

    let payload = build_attestation_with_fingerprints(
        &report.scan_root,
        &report.findings,
        &report.finding_fingerprints(),
        &suppressions,
        &report.targets,
        None,
    );

    let mut envelope = DsseEnvelope::new_with_policy_binding(&payload, &policy_binding)?;

    if let Some(key_path) = sign_key {
        let key_bytes = read_and_parse_signing_key(&key_path)?;
        envelope.sign(&key_bytes)?;
        let display_name = if key_path.as_os_str() == "-" {
            "stdin".to_string()
        } else {
            key_path.display().to_string()
        };
        eprintln!("Signed attestation with key: {}", display_name);
        if let Some(sig) = envelope.signatures.last() {
            eprintln!("Public key (hex): {}", sig.keyid);
        }
    }

    let json = serde_json::to_string_pretty(&envelope)?;

    match output {
        Some(out) => {
            std::fs::write(&out, &json)?;
            eprintln!(
                "Wrote attestation to: {} ({} findings)",
                out.display(),
                report.findings.len()
            );
        }
        None => print!("{}", json),
    }

    Ok(0)
}

pub(super) fn cmd_verify(args: VerifyArgs) -> Result<i32, agentshield::error::ShieldError> {
    let format = args.format;
    match verify_attestation(args) {
        Ok(code) => Ok(code),
        Err(error) => {
            if format == ConsoleJsonFormat::Json
                && matches!(error, agentshield::error::VerificationError::Failed(_))
            {
                let message = error.to_string();
                let failure = VerifyJsonFailure {
                    schema_version: "verify-v1",
                    verified: false,
                    error: &message,
                };
                println!("{}", serde_json::to_string_pretty(&failure)?);
            }
            eprintln!("Error: {error}");
            Ok(error.exit_code())
        }
    }
}

fn verify_attestation(args: VerifyArgs) -> Result<i32, agentshield::error::VerificationError> {
    use agentshield::certify::envelope::{
        DsseEnvelope, DsseVerification, LEGACY_PREDICATE_TYPE, PAYLOAD_TYPE, PREDICATE_TYPE,
        STATEMENT_TYPE,
    };
    use agentshield::error::{ShieldError, VerificationError};
    use std::io::Read;

    let VerifyArgs {
        envelope: envelope_path,
        trusted_keys,
        source,
        format,
        config,
        rules_dir,
        ignore_tests,
        trust_target_config,
    } = args;

    // Step 1: Parse caller inputs (config / IO / JSON errors exit 2).
    let parsed_keys: Vec<[u8; 32]> = trusted_keys
        .iter()
        .map(|raw| parse_trusted_key_arg(raw))
        .collect::<Result<_, _>>()?;

    let raw_envelope = if envelope_path.as_os_str() == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(ShieldError::from)?;
        buf
    } else {
        std::fs::read_to_string(&envelope_path).map_err(ShieldError::from)?
    };
    let envelope: DsseEnvelope = serde_json::from_str(&raw_envelope).map_err(ShieldError::from)?;

    // Step 2: Verify signatures and in-toto statement metadata.
    let verification = envelope.verify_with_keys_detailed(&parsed_keys)?;

    if envelope.payload_type != PAYLOAD_TYPE {
        return Err(VerificationError::Failed(format!(
            "Unexpected DSSE payloadType '{}'; expected '{}'",
            envelope.payload_type, PAYLOAD_TYPE
        )));
    }

    let payload = envelope
        .decode_payload()
        .map_err(|e| VerificationError::Failed(format!("Invalid attestation payload: {e}")))?;
    let attested_policy_binding = envelope.decode_policy_binding().map_err(|e| {
        VerificationError::Failed(format!("Invalid attestation policy_binding: {e}"))
    })?;

    if payload.attestation_type != STATEMENT_TYPE {
        return Err(VerificationError::Failed(format!(
            "Unexpected attestation _type '{}'; expected '{}'",
            payload.attestation_type, STATEMENT_TYPE
        )));
    }

    let predicate_is_legacy = match payload.predicate_type.as_str() {
        PREDICATE_TYPE => false,
        LEGACY_PREDICATE_TYPE => true,
        other => {
            return Err(VerificationError::Failed(format!(
                "Unsupported attestation predicateType '{other}'"
            )));
        }
    };
    let is_legacy = predicate_is_legacy || verification == DsseVerification::VerifiedLegacy;

    let attested_subject = match payload.subject.as_slice() {
        [single] => single,
        other => {
            return Err(VerificationError::Failed(format!(
                "Expected exactly 1 attestation subject, found {}",
                other.len()
            )));
        }
    };
    let attested_digest = attested_subject
        .digest
        .get("sha256")
        .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| {
            VerificationError::Failed(
                "Attestation subject is missing a valid 64-character hex sha256 digest".to_string(),
            )
        })?;

    // Step 3: Optionally re-scan --source and verify content-bound digest (v2 only).
    if let Some(ref source_dir) = source {
        if is_legacy {
            return Err(VerificationError::Failed(
                "Cannot verify --source against a legacy v1 attestation (predicateType v1 does not bind source content); re-run 'agentshield certify' to produce a v2 attestation"
                    .to_string(),
            ));
        }

        let (report, _, actual_policy_binding) = scan_for_attestation(
            source_dir,
            config,
            rules_dir,
            ignore_tests,
            trust_target_config,
            "verify",
        )?;
        let actual_digest = agentshield::certify::subject::source_manifest_digest(
            &report.scan_root,
            &report.targets,
        );
        if !attested_digest.eq_ignore_ascii_case(&actual_digest) {
            return Err(VerificationError::Failed(format!(
                "Source manifest digest mismatch: attested {attested_digest}, actual {actual_digest}"
            )));
        }
        if let Some(ref attested_binding) = attested_policy_binding
            && attested_binding != &actual_policy_binding
        {
            return Err(VerificationError::Failed(format!(
                "Policy binding mismatch: attested sha256:{}, actual sha256:{}",
                attested_binding.policy_sha256, actual_policy_binding.policy_sha256
            )));
        }
    }

    // Step 4: Report verification outcome.
    if is_legacy {
        eprintln!(
            "Warning: verified legacy v1 attestation (non-standard PAE / non-content-bound subject); re-run 'agentshield certify' to produce a v2 attestation."
        );
    }

    if format == ConsoleJsonFormat::Json {
        let report = VerifyJsonSuccess {
            schema_version: "verify-v1",
            verified: true,
            version: if is_legacy { "v1_legacy" } else { "v2" },
            legacy: is_legacy,
            subject: VerifyJsonSubject {
                name: &attested_subject.name,
                sha256: attested_digest.to_ascii_lowercase(),
            },
            source_verified: source.is_some(),
            source: source.as_ref().map(|dir| dir.display().to_string()),
            scanner: VerifyJsonScanner {
                name: &payload.predicate.scanner.name,
                version: &payload.predicate.scanner.version,
            },
            finding_count: payload.predicate.findings.len(),
            suppression_count: payload.predicate.suppressions.len(),
            scanned_at: &payload.predicate.scanned_at,
            policy_binding: attested_policy_binding.as_ref(),
        };
        let rendered = serde_json::to_string_pretty(&report).map_err(ShieldError::from)?;
        println!("{rendered}");
        return Ok(0);
    }

    if is_legacy {
        println!("Verified DSSE attestation (legacy v1 — signature only)");
    } else {
        println!("Verified DSSE attestation (v2)");
    }
    println!(
        "  Subject: {} (sha256:{})",
        escape_inline_text(&attested_subject.name),
        attested_digest.to_ascii_lowercase()
    );
    if let Some(ref source_dir) = source {
        println!(
            "  Source: {} (content digest matched)",
            source_dir.display()
        );
    }
    println!(
        "  Scanner: {} {} ({} findings, {} suppressions)",
        escape_inline_text(&payload.predicate.scanner.name),
        escape_inline_text(&payload.predicate.scanner.version),
        payload.predicate.findings.len(),
        payload.predicate.suppressions.len()
    );
    println!(
        "  Scanned at: {}",
        escape_inline_text(&payload.predicate.scanned_at)
    );

    Ok(0)
}

fn escape_inline_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parse raw key bytes into an Ed25519 32-byte key.
///
/// Implements defensive transport normalization (Standard v5 R-5.1.2):
/// - Accepts exact 32-byte raw binary keys as-is (never trimmed).
/// - Safely strips single terminal `\n` or `\r\n` delimiters appended by CLI secret providers (Infisical, Vault).
/// - Decodes 64-character hexadecimal strings into 32-byte keys.
/// - Fails closed on malformed hex, invalid lengths, or unexpected control characters.
fn parse_ed25519_key_bytes(bytes: &[u8], kind: &str) -> Result<[u8; 32], String> {
    // Exact 32-byte raw binary key: accept as-is (never trim even if byte 31 is 0x0A)
    if let Ok(key) = bytes.try_into() {
        return Ok(key);
    }

    // Raw binary key with single trailing terminal newline (e.g. 33 bytes ending in \n)
    if bytes.len() == 33 && bytes.ends_with(b"\n") {
        if let Ok(key) = bytes[..32].try_into() {
            return Ok(key);
        }
    }
    // Raw binary key with single trailing CRLF (34 bytes ending in \r\n)
    if bytes.len() == 34 && bytes.ends_with(b"\r\n") {
        if let Ok(key) = bytes[..32].try_into() {
            return Ok(key);
        }
    }

    // Hexadecimal string representation (64 hex characters, optionally ending with single terminal delimiter)
    let mut trimmed = bytes;
    if trimmed.ends_with(b"\r\n") {
        trimmed = &trimmed[..trimmed.len() - 2];
    } else if trimmed.ends_with(b"\n") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }

    if trimmed.len() == 64 {
        let s = std::str::from_utf8(trimmed).map_err(|_| {
            format!("Invalid Ed25519 {kind} key: 64-byte sequence is not valid UTF-8 hex")
        })?;
        let decoded =
            hex::decode(s).map_err(|e| format!("Invalid Ed25519 {kind} key hex encoding: {e}"))?;
        return decoded
            .as_slice()
            .try_into()
            .map_err(|_| "Invalid decoded Ed25519 key length; expected 32 bytes".to_string());
    }

    Err(format!(
        "Invalid Ed25519 {kind} key length ({} bytes); expected 32 bytes raw binary or 64 hex characters",
        bytes.len()
    ))
}

fn parse_signing_key(bytes: &[u8]) -> Result<[u8; 32], agentshield::error::ShieldError> {
    parse_ed25519_key_bytes(bytes, "signing").map_err(agentshield::error::ShieldError::Internal)
}

/// Parse a `--trusted-key` CLI argument as an inline 64-char hex key or key file path.
///
/// Exact 64-character ASCII hexadecimal strings are always decoded inline before
/// consulting the filesystem so an untrusted file in the working directory can
/// never shadow a pinned public key. Prefix a 64-hex filename with `./` to load
/// it from disk.
///
/// Unlike private signing keys, public keys may be world-readable, so no Unix
/// permission warning is emitted.
fn parse_trusted_key_arg(raw: &str) -> Result<[u8; 32], agentshield::error::ShieldError> {
    use agentshield::error::ShieldError;

    if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        let decoded = hex::decode(raw).map_err(|e| {
            ShieldError::Config(format!("Invalid Ed25519 public key hex encoding: {e}"))
        })?;
        return decoded.as_slice().try_into().map_err(|_| {
            ShieldError::Config("Invalid decoded Ed25519 key length; expected 32 bytes".to_string())
        });
    }

    let path = Path::new(raw);
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => {
            let bytes = std::fs::read(path).map_err(|e| {
                ShieldError::Config(format!("Failed to read trusted key '{raw}': {e}"))
            })?;
            parse_ed25519_key_bytes(&bytes, "public").map_err(|e| {
                ShieldError::Config(format!("Failed to load trusted key '{raw}': {e}"))
            })
        }
        Ok(meta) if meta.is_dir() => Err(ShieldError::Config(format!(
            "Trusted key '{raw}' is a directory; expected a key file or 64-character hex string"
        ))),
        Ok(_) => Err(ShieldError::Config(format!(
            "Trusted key '{raw}' is not a regular file"
        ))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Err(ShieldError::Config(format!(
            "Trusted key '{raw}' is neither an existing file nor a 64-character hex Ed25519 public key"
        ))),
        Err(err) => Err(ShieldError::Config(format!(
            "Failed to access trusted key '{raw}': {err}"
        ))),
    }
}

/// Read and parse an Ed25519 signing key from standard input (`-`) or a file path.
///
/// If reading from a file path on Unix, warns if file permissions allow group or others access.
fn read_and_parse_signing_key(
    key_path: &Path,
) -> Result<[u8; 32], agentshield::error::ShieldError> {
    let (key_bytes, source_desc) = if key_path.as_os_str() == "-" {
        use std::io::Read;
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf).map_err(|e| {
            agentshield::error::ShieldError::Internal(format!(
                "Failed to read signing key from stdin: {e}"
            ))
        })?;
        (buf, "stdin".to_string())
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(key_path) {
                let mode = meta.permissions().mode();
                if mode & 0o077 != 0 {
                    eprintln!(
                        "Warning: signing key file '{}' is accessible by others (mode {:04o}). Permissions should be restricted (0600 or 0400).",
                        key_path.display(),
                        mode & 0o7777
                    );
                }
            }
        }
        let bytes = std::fs::read(key_path).map_err(|e| {
            agentshield::error::ShieldError::Internal(format!(
                "Failed to read signing key '{}': {}",
                key_path.display(),
                e
            ))
        })?;
        (bytes, format!("'{}'", key_path.display()))
    };

    parse_signing_key(&key_bytes).map_err(|e| {
        agentshield::error::ShieldError::Internal(format!(
            "Failed to load signing key from {source_desc}: {e}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::{config_workspace, save_suppression_config};
    use std::path::{Path, PathBuf};

    #[test]
    fn concurrent_suppression_saves_preserve_the_first_update() {
        let workspace = tempfile::tempdir().unwrap();
        let config = workspace.path().join(".agentshield.toml");
        let original = "[policy]\nfail_on = 'high'\n";
        std::fs::write(&config, original).unwrap();
        let choices = [
            "[policy]\nfail_on = 'high'\nignore_rules = ['SAMPLE-A']\n",
            "[policy]\nfail_on = 'high'\nignore_rules = ['SAMPLE-B']\n",
        ];
        let barrier = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let config = &config;
            let barrier = &barrier;
            choices
                .map(|contents| {
                    scope.spawn(move || {
                        barrier.wait();
                        save_suppression_config(config, Some(original), contents)
                    })
                })
                .map(|thread| thread.join().unwrap())
        });
        let winner = results.iter().position(Result::is_ok).unwrap();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(std::fs::read_to_string(config).unwrap(), choices[winner]);
    }

    #[test]
    fn default_config_path_scans_current_workspace() {
        assert_eq!(
            config_workspace(Path::new(".agentshield.toml")),
            PathBuf::from(".")
        );
    }

    #[test]
    fn explicit_config_path_scans_its_parent_workspace() {
        assert_eq!(
            config_workspace(Path::new("project/.agentshield.toml")),
            PathBuf::from("project")
        );
    }

    #[test]
    fn test_parse_signing_key_raw_32_bytes() {
        let raw = [42u8; 32];
        let parsed = super::parse_signing_key(&raw).expect("valid raw key");
        assert_eq!(parsed, raw);
    }

    #[test]
    fn test_parse_signing_key_raw_with_newline() {
        let mut with_nl = vec![42u8; 32];
        with_nl.push(b'\n');
        let parsed = super::parse_signing_key(&with_nl).expect("valid raw key with newline");
        assert_eq!(parsed, [42u8; 32]);
    }

    #[test]
    fn test_parse_signing_key_raw_with_crlf() {
        let mut with_crlf = vec![42u8; 32];
        with_crlf.extend_from_slice(b"\r\n");
        let parsed = super::parse_signing_key(&with_crlf).expect("valid raw key with crlf");
        assert_eq!(parsed, [42u8; 32]);
    }

    #[test]
    fn test_parse_signing_key_raw_ending_in_0x0a_not_trimmed() {
        let mut raw = [42u8; 32];
        raw[31] = b'\n'; // Byte 31 happens to be 0x0A
        let parsed = super::parse_signing_key(&raw).expect("valid raw key ending in newline byte");
        assert_eq!(parsed, raw);
    }

    #[test]
    fn test_parse_signing_key_hex_64_chars() {
        let raw = [7u8; 32];
        let hex_str = hex::encode(raw);
        let parsed = super::parse_signing_key(hex_str.as_bytes()).expect("valid hex key");
        assert_eq!(parsed, raw);
    }

    #[test]
    fn test_parse_signing_key_hex_with_terminal_newline() {
        let raw = [7u8; 32];
        let hex_str = format!("{}\n", hex::encode(raw));
        let parsed =
            super::parse_signing_key(hex_str.as_bytes()).expect("valid hex key with newline");
        assert_eq!(parsed, raw);
    }

    #[test]
    fn test_parse_signing_key_rejects_invalid_inputs() {
        assert!(super::parse_signing_key(b"too-short").is_err());
        assert!(super::parse_signing_key(&[1u8; 35]).is_err());
        let invalid_hex = "g".repeat(64);
        assert!(super::parse_signing_key(invalid_hex.as_bytes()).is_err());
    }

    #[test]
    fn test_parse_trusted_key_arg_inline_hex_lowercase_and_uppercase() {
        let raw = [0xabu8; 32];
        let lower = hex::encode(raw);
        let upper = lower.to_ascii_uppercase();
        assert_eq!(super::parse_trusted_key_arg(&lower).unwrap(), raw);
        assert_eq!(super::parse_trusted_key_arg(&upper).unwrap(), raw);
    }

    #[test]
    fn test_parse_trusted_key_arg_files_raw_and_hex() {
        let dir = tempfile::tempdir().unwrap();

        let mut raw = [0x11u8; 32];
        raw[31] = b'\n';
        let raw_path = dir.path().join("pub.bin");
        std::fs::write(&raw_path, raw).unwrap();
        assert_eq!(
            super::parse_trusted_key_arg(raw_path.to_str().unwrap()).unwrap(),
            raw
        );

        let hex_nl_path = dir.path().join("pub.hex");
        std::fs::write(&hex_nl_path, format!("{}\n", hex::encode(raw))).unwrap();
        assert_eq!(
            super::parse_trusted_key_arg(hex_nl_path.to_str().unwrap()).unwrap(),
            raw
        );

        let hex_crlf_path = dir.path().join("pub-crlf.hex");
        std::fs::write(&hex_crlf_path, format!("{}\r\n", hex::encode(raw))).unwrap();
        assert_eq!(
            super::parse_trusted_key_arg(hex_crlf_path.to_str().unwrap()).unwrap(),
            raw
        );
    }

    #[test]
    fn test_parse_trusted_key_arg_rejects_invalid_sources_as_config_errors() {
        let dir = tempfile::tempdir().unwrap();

        let err = super::parse_trusted_key_arg(dir.path().to_str().unwrap()).unwrap_err();
        assert!(matches!(err, agentshield::error::ShieldError::Config(_)));
        assert_eq!(err.exit_code(), 2);

        let missing = dir.path().join("missing.key");
        let err = super::parse_trusted_key_arg(missing.to_str().unwrap()).unwrap_err();
        assert!(matches!(err, agentshield::error::ShieldError::Config(_)));
        assert_eq!(err.exit_code(), 2);

        let bad_hex = "z".repeat(64);
        let err = super::parse_trusted_key_arg(&bad_hex).unwrap_err();
        assert!(matches!(err, agentshield::error::ShieldError::Config(_)));
        assert_eq!(err.exit_code(), 2);

        let bad_file = dir.path().join("short.key");
        std::fs::write(&bad_file, b"too-short").unwrap();
        let err = super::parse_trusted_key_arg(bad_file.to_str().unwrap()).unwrap_err();
        assert!(matches!(err, agentshield::error::ShieldError::Config(_)));
        assert_eq!(err.exit_code(), 2);
    }
}
