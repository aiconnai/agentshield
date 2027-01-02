//! End-to-end CLI tests for `agentshield verify` and `certify` public key output.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use agentshield::certify::envelope::{
    AttestationPayload, DsseEnvelope, DsseSignature, LEGACY_PREDICATE_TYPE, PREDICATE_TYPE,
    build_attestation,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde_json::Value;

/// RFC 8032 §7.1 Test Vector 1 secret seed (32 bytes, hex).
const RFC8032_TV1_SECRET_HEX: &str =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

/// RFC 8032 §7.1 Test Vector 1 public key (32 bytes, hex).
const RFC8032_TV1_PUBLIC_HEX: &str =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

const OTHER_SECRET: [u8; 32] = [8u8; 32];

const PACKAGE_JSON: &str = r#"{"name":"verify-cli-mcp","version":"1.0.0","dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}"#;

const SAFE_SERVER_PY: &str = r#"from mcp import Server

server = Server("verify-cli-mcp")

@server.tool("add")
def add(a: int, b: int) -> int:
    return a + b
"#;

const TEST_EXTRA_PY: &str = r#"def test_add():
    assert 1 + 1 == 2
"#;

fn write_file(root: &Path, rel: &str, content: impl AsRef<[u8]>) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).expect("create parent directory");
    }
    std::fs::write(&full, content).expect("write fixture file");
}

fn write_secret_key(path: &Path, secret: &[u8; 32]) {
    std::fs::write(path, secret).expect("write signing key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 signing key");
    }
}

fn tv1_secret() -> [u8; 32] {
    hex::decode(RFC8032_TV1_SECRET_HEX)
        .expect("hex secret")
        .try_into()
        .expect("32 bytes")
}

fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret).verifying_key().to_bytes()
}

fn sample_payload(predicate_type: &str) -> AttestationPayload {
    let root = tempfile::tempdir().expect("tempdir");
    let mut payload = build_attestation(root.path(), &[], &[], &[], None);
    payload.predicate_type = predicate_type.to_string();
    payload
}

fn signed_v2_envelope(secret: &[u8; 32]) -> DsseEnvelope {
    let mut envelope = DsseEnvelope::new(&sample_payload(PREDICATE_TYPE)).expect("envelope");
    envelope.sign(secret).expect("sign");
    envelope
}

fn legacy_pae_signed_envelope(secret: &[u8; 32], predicate_type: &str) -> DsseEnvelope {
    let mut envelope = DsseEnvelope::new(&sample_payload(predicate_type)).expect("envelope");
    let signing_key = SigningKey::from_bytes(secret);
    let legacy = format!(
        "DSSEv1 {} {} {} {}",
        envelope.payload_type.len(),
        envelope.payload_type,
        envelope.payload.len(),
        envelope.payload
    );
    envelope.signatures.push(DsseSignature {
        keyid: hex::encode(signing_key.verifying_key().as_bytes()),
        sig: BASE64.encode(signing_key.sign(legacy.as_bytes()).to_bytes()),
    });
    envelope
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .args(args)
        .output()
        .expect("run agentshield")
}

fn run_cli_with_stdin(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentshield");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input)
        .expect("write stdin");
    child.wait_with_output().expect("wait for agentshield")
}

fn extract_public_key_hex(stderr: &str) -> &str {
    stderr
        .lines()
        .find_map(|line| line.strip_prefix("Public key (hex): "))
        .expect("certify stderr must include 'Public key (hex): <hex>'")
        .trim()
}

fn write_minimal_mcp(dir: &Path) {
    write_file(dir, "package.json", PACKAGE_JSON);
    write_file(dir, "src/server.py", SAFE_SERVER_PY);
}

#[test]
fn certify_prints_public_key_to_stderr_and_roundtrips_with_verify() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let pkg = workspace.path().join("pkg");
    write_minimal_mcp(&pkg);

    let key_path = workspace.path().join("ed25519.key");
    write_secret_key(&key_path, &tv1_secret());

    let certify = run_cli(&[
        "certify",
        pkg.to_str().unwrap(),
        "--sign-key",
        key_path.to_str().unwrap(),
    ]);
    assert_eq!(
        certify.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&certify.stderr)
    );
    let stderr = String::from_utf8(certify.stderr).expect("utf8 stderr");
    let pub_hex = extract_public_key_hex(&stderr);
    assert_eq!(pub_hex, RFC8032_TV1_PUBLIC_HEX);

    // Stdout must remain clean, parseable JSON envelope.
    let envelope_json = String::from_utf8(certify.stdout).expect("utf8 stdout");
    let _: Value = serde_json::from_str(&envelope_json).expect("certify stdout must be valid JSON");

    let env_path = workspace.path().join("attestation.dsse.json");
    std::fs::write(&env_path, &envelope_json).expect("write envelope");

    let verify = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        pub_hex,
        "--source",
        pkg.to_str().unwrap(),
    ]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let stdout = String::from_utf8_lossy(&verify.stdout);
    assert!(
        stdout.contains("Verified DSSE attestation (v2)"),
        "{stdout}"
    );
    assert!(stdout.contains("content digest matched"), "{stdout}");
}

#[test]
fn verify_accepts_raw_and_hex_key_files_multiple_keys_and_stdin() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let envelope = signed_v2_envelope(&tv1_secret());
    let json = serde_json::to_string_pretty(&envelope).expect("serialize");
    let env_path = workspace.path().join("att.json");
    std::fs::write(&env_path, &json).expect("write envelope");

    let tv1_pub = public_key(&tv1_secret());
    let raw_key_file = workspace.path().join("pub.bin");
    std::fs::write(&raw_key_file, tv1_pub).expect("write raw pubkey");

    let hex_key_file = workspace.path().join("pub.hex");
    std::fs::write(&hex_key_file, format!("{RFC8032_TV1_PUBLIC_HEX}\n")).expect("write hex pubkey");

    let other_hex = hex::encode(public_key(&OTHER_SECRET));

    for args in [
        vec![
            "verify",
            env_path.to_str().unwrap(),
            "--trusted-key",
            raw_key_file.to_str().unwrap(),
        ],
        vec![
            "verify",
            env_path.to_str().unwrap(),
            "--trusted-key",
            hex_key_file.to_str().unwrap(),
        ],
        vec![
            "verify",
            env_path.to_str().unwrap(),
            "--trusted-key",
            &other_hex,
            "--trusted-key",
            RFC8032_TV1_PUBLIC_HEX,
        ],
    ] {
        let out = run_cli(&args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let stdin_out = run_cli_with_stdin(
        &["verify", "-", "--trusted-key", RFC8032_TV1_PUBLIC_HEX],
        json.as_bytes(),
    );
    assert_eq!(
        stdin_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&stdin_out.stderr)
    );
}

#[test]
fn verify_source_handles_renamed_root_and_rejects_mutated_content() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let original = workspace.path().join("alpha");
    let renamed = workspace.path().join("completely-different-name");
    write_minimal_mcp(&original);
    write_minimal_mcp(&renamed);

    let key_path = workspace.path().join("ed25519.key");
    write_secret_key(&key_path, &tv1_secret());
    let env_path = workspace.path().join("att.json");

    let certify = run_cli(&[
        "certify",
        original.to_str().unwrap(),
        "--sign-key",
        key_path.to_str().unwrap(),
        "--output",
        env_path.to_str().unwrap(),
    ]);
    assert_eq!(certify.status.code(), Some(0));

    let verify_renamed = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        renamed.to_str().unwrap(),
    ]);
    assert_eq!(
        verify_renamed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&verify_renamed.stderr)
    );

    write_file(
        &renamed,
        "src/server.py",
        format!("{SAFE_SERVER_PY}\n# edit\n"),
    );
    let verify_mutated = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        renamed.to_str().unwrap(),
    ]);
    assert_eq!(verify_mutated.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&verify_mutated.stderr);
    assert!(
        stderr.contains("Source manifest digest mismatch"),
        "{stderr}"
    );
}

#[test]
fn verify_source_enforces_ignore_tests_and_trust_target_config_parity() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let pkg = workspace.path().join("pkg");
    write_minimal_mcp(&pkg);
    write_file(&pkg, "tests/test_extra.py", TEST_EXTRA_PY);
    write_file(
        &pkg,
        ".agentshield.toml",
        "[scan]\nexclude = [\"src/**\"]\n",
    );

    let key_path = workspace.path().join("ed25519.key");
    write_secret_key(&key_path, &tv1_secret());
    let env_path = workspace.path().join("att.json");

    let certify = run_cli(&[
        "certify",
        pkg.to_str().unwrap(),
        "--ignore-tests",
        "--sign-key",
        key_path.to_str().unwrap(),
        "--output",
        env_path.to_str().unwrap(),
    ]);
    assert_eq!(
        certify.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&certify.stderr)
    );

    // Matching flags pass.
    let ok = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        pkg.to_str().unwrap(),
        "--ignore-tests",
    ]);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    // Omitting --ignore-tests changes the scanned file set and fails verification.
    let missing_ignore = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        pkg.to_str().unwrap(),
    ]);
    assert_eq!(missing_ignore.status.code(), Some(1));

    // Trusting the target config excludes src/** and diverges from the attestation.
    let trusted_cfg = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        pkg.to_str().unwrap(),
        "--ignore-tests",
        "--trust-target-config",
    ]);
    assert_eq!(trusted_cfg.status.code(), Some(1));
}

#[test]
fn verify_source_fails_closed_on_incomplete_coverage_with_exit_2() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let pkg = workspace.path().join("pkg");
    write_minimal_mcp(&pkg);

    let key_path = workspace.path().join("ed25519.key");
    write_secret_key(&key_path, &tv1_secret());
    let env_path = workspace.path().join("att.json");

    let certify = run_cli(&[
        "certify",
        pkg.to_str().unwrap(),
        "--sign-key",
        key_path.to_str().unwrap(),
        "--output",
        env_path.to_str().unwrap(),
    ]);
    assert_eq!(certify.status.code(), Some(0));

    let large = format!("#{}\n", " ".repeat(9 * 1024 * 1024));
    write_file(&pkg, "large.py", large);

    let verify = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        pkg.to_str().unwrap(),
    ]);
    assert_eq!(verify.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&verify.stderr);
    assert!(stderr.contains("incomplete scan coverage"), "{stderr}");
}

#[test]
fn verify_rejects_unverified_envelopes_with_exit_1() {
    let workspace = tempfile::tempdir().expect("tempdir");

    let check_exit_1 = |name: &str, envelope: &DsseEnvelope| {
        let path = workspace.path().join(format!("{name}.json"));
        std::fs::write(&path, serde_json::to_string(envelope).unwrap()).unwrap();
        let out = run_cli(&[
            "verify",
            path.to_str().unwrap(),
            "--trusted-key",
            RFC8032_TV1_PUBLIC_HEX,
        ]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{name}: expected exit 1, got {:?}, stderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // Unsigned
    let unsigned = DsseEnvelope::new(&sample_payload(PREDICATE_TYPE)).expect("unsigned");
    check_exit_1("unsigned", &unsigned);

    // Re-signed with untrusted key
    let untrusted = signed_v2_envelope(&OTHER_SECRET);
    check_exit_1("untrusted", &untrusted);

    // Tampered payload
    let mut tampered = signed_v2_envelope(&tv1_secret());
    let mut payload = sample_payload(PREDICATE_TYPE);
    payload.predicate.scanner.version = "tampered".into();
    tampered.payload = BASE64.encode(serde_json::to_vec(&payload).unwrap());
    check_exit_1("tampered", &tampered);

    // Malformed signature entry alongside valid trusted signature (fail-closed)
    let mut malformed = signed_v2_envelope(&tv1_secret());
    malformed.signatures.push(DsseSignature {
        keyid: hex::encode(public_key(&OTHER_SECRET)),
        sig: "not-valid-base64!!!".to_string(),
    });
    check_exit_1("malformed_sig", &malformed);

    // Wrong payloadType (even when validly signed by trusted key)
    let mut wrong_payload_type = DsseEnvelope {
        payload_type: "application/vnd.example+json".to_string(),
        payload: BASE64.encode(serde_json::to_vec(&sample_payload(PREDICATE_TYPE)).unwrap()),
        signatures: vec![],
    };
    wrong_payload_type.sign(&tv1_secret()).unwrap();
    check_exit_1("wrong_payload_type", &wrong_payload_type);

    // Unknown predicateType (even when validly signed by trusted key)
    let mut wrong_predicate =
        DsseEnvelope::new(&sample_payload("https://agentshield.dev/attestation/v99")).unwrap();
    wrong_predicate.sign(&tv1_secret()).unwrap();
    check_exit_1("wrong_predicate", &wrong_predicate);
}

#[test]
fn verify_handles_legacy_v1_signature_only_and_rejects_source() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let pkg = workspace.path().join("pkg");
    write_minimal_mcp(&pkg);

    let legacy_pae_env = legacy_pae_signed_envelope(&tv1_secret(), LEGACY_PREDICATE_TYPE);
    let legacy_pae_path = workspace.path().join("legacy-pae.json");
    std::fs::write(
        &legacy_pae_path,
        serde_json::to_string(&legacy_pae_env).unwrap(),
    )
    .unwrap();

    let sig_only = run_cli(&[
        "verify",
        legacy_pae_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
    ]);
    assert_eq!(sig_only.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&sig_only.stderr);
    assert!(stderr.contains("legacy v1"), "{stderr}");
    let stdout = String::from_utf8_lossy(&sig_only.stdout);
    assert!(stdout.contains("legacy v1"), "{stdout}");

    let with_source = run_cli(&[
        "verify",
        legacy_pae_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        pkg.to_str().unwrap(),
    ]);
    assert_eq!(with_source.status.code(), Some(1));

    // A v1 predicate signed with standard DSSE PAE must still be rejected with --source.
    let mut std_pae_v1 = DsseEnvelope::new(&sample_payload(LEGACY_PREDICATE_TYPE)).unwrap();
    std_pae_v1.sign(&tv1_secret()).unwrap();
    let std_pae_v1_path = workspace.path().join("std-pae-v1.json");
    std::fs::write(
        &std_pae_v1_path,
        serde_json::to_string(&std_pae_v1).unwrap(),
    )
    .unwrap();

    let std_v1_with_source = run_cli(&[
        "verify",
        std_pae_v1_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        pkg.to_str().unwrap(),
    ]);
    assert_eq!(std_v1_with_source.status.code(), Some(1));
}

#[test]
fn verify_returns_exit_2_on_input_and_config_errors() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let valid_env_path = workspace.path().join("valid.json");
    std::fs::write(
        &valid_env_path,
        serde_json::to_string(&signed_v2_envelope(&tv1_secret())).unwrap(),
    )
    .unwrap();

    let bad_json_path = workspace.path().join("bad.json");
    std::fs::write(&bad_json_path, "{ not json").unwrap();

    // Missing --trusted-key (clap usage error)
    assert_eq!(
        run_cli(&["verify", valid_env_path.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );

    // --ignore-tests without --source (clap usage error)
    assert_eq!(
        run_cli(&[
            "verify",
            valid_env_path.to_str().unwrap(),
            "--trusted-key",
            RFC8032_TV1_PUBLIC_HEX,
            "--ignore-tests",
        ])
        .status
        .code(),
        Some(2)
    );

    // Invalid hex / nonexistent key file
    assert_eq!(
        run_cli(&[
            "verify",
            valid_env_path.to_str().unwrap(),
            "--trusted-key",
            "not-a-key-or-file",
        ])
        .status
        .code(),
        Some(2)
    );

    // 64 hex chars that are not a valid Ed25519 curve point
    let invalid_point = (0u8..=255)
        .map(|b| {
            let mut candidate = [0u8; 32];
            candidate[0] = b;
            candidate
        })
        .find(|candidate| VerifyingKey::from_bytes(candidate).is_err())
        .expect("must find an invalid Ed25519 public key encoding");
    let invalid_point_hex = hex::encode(invalid_point);
    assert_eq!(
        run_cli(&[
            "verify",
            valid_env_path.to_str().unwrap(),
            "--trusted-key",
            &invalid_point_hex,
        ])
        .status
        .code(),
        Some(2)
    );

    // Nonexistent envelope file
    assert_eq!(
        run_cli(&[
            "verify",
            workspace.path().join("missing.json").to_str().unwrap(),
            "--trusted-key",
            RFC8032_TV1_PUBLIC_HEX,
        ])
        .status
        .code(),
        Some(2)
    );

    // Malformed envelope JSON
    assert_eq!(
        run_cli(&[
            "verify",
            bad_json_path.to_str().unwrap(),
            "--trusted-key",
            RFC8032_TV1_PUBLIC_HEX,
        ])
        .status
        .code(),
        Some(2)
    );
}

#[test]
fn verify_format_json_emits_structured_success_and_failure() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let pkg = workspace.path().join("pkg");
    write_minimal_mcp(&pkg);

    let key_path = workspace.path().join("ed25519.key");
    write_secret_key(&key_path, &tv1_secret());
    let env_path = workspace.path().join("attestation.dsse.json");

    let certify = run_cli(&[
        "certify",
        pkg.to_str().unwrap(),
        "--sign-key",
        key_path.to_str().unwrap(),
        "--output",
        env_path.to_str().unwrap(),
    ]);
    assert_eq!(certify.status.code(), Some(0));

    let ok = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        pkg.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(ok.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&ok.stdout).expect("verify success JSON");
    assert_eq!(parsed["schema_version"], "verify-v1");
    assert_eq!(parsed["verified"], true);
    assert_eq!(parsed["version"], "v2");
    assert_eq!(parsed["legacy"], false);
    assert_eq!(parsed["source_verified"], true);
    assert_eq!(parsed["subject"]["sha256"].as_str().unwrap().len(), 64);

    let other_hex = hex::encode(public_key(&OTHER_SECRET));
    let failed = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        &other_hex,
        "--format",
        "json",
    ]);
    assert_eq!(failed.status.code(), Some(1));
    let failure: Value = serde_json::from_slice(&failed.stdout).expect("verify failure JSON");
    assert_eq!(failure["schema_version"], "verify-v1");
    assert_eq!(failure["verified"], false);
    assert!(failure["error"].is_string());
}

#[test]
fn verify_inline_hex_key_is_never_shadowed_by_cwd_file() {
    let workspace = tempfile::tempdir().expect("tempdir");
    // Attacker plants a file named after the legitimate 64-hex public key in
    // the working directory containing the attacker's own public key.
    let attacker_pub_hex = hex::encode(public_key(&OTHER_SECRET));
    std::fs::write(
        workspace.path().join(RFC8032_TV1_PUBLIC_HEX),
        &attacker_pub_hex,
    )
    .unwrap();

    let forged_env_path = workspace.path().join("forged.dsse.json");
    std::fs::write(
        &forged_env_path,
        serde_json::to_string(&signed_v2_envelope(&OTHER_SECRET)).unwrap(),
    )
    .unwrap();
    let genuine_env_path = workspace.path().join("genuine.dsse.json");
    std::fs::write(
        &genuine_env_path,
        serde_json::to_string(&signed_v2_envelope(&tv1_secret())).unwrap(),
    )
    .unwrap();

    // Bare 64-hex --trusted-key must decode inline and REJECT the forged envelope.
    let forged = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .current_dir(workspace.path())
        .args([
            "verify",
            forged_env_path.to_str().unwrap(),
            "--trusted-key",
            RFC8032_TV1_PUBLIC_HEX,
        ])
        .output()
        .expect("run verify against forged envelope");
    assert_eq!(
        forged.status.code(),
        Some(1),
        "inline 64-hex key must not be shadowed by CWD file; stderr: {}",
        String::from_utf8_lossy(&forged.stderr)
    );

    // The same inline 64-hex key must still verify the genuine envelope.
    let genuine = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .current_dir(workspace.path())
        .args([
            "verify",
            genuine_env_path.to_str().unwrap(),
            "--trusted-key",
            RFC8032_TV1_PUBLIC_HEX,
        ])
        .output()
        .expect("run verify against genuine envelope");
    assert_eq!(
        genuine.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&genuine.stderr)
    );

    // Explicit relative path `./<64-hex>` still loads the file intentionally.
    let explicit_file = format!("./{RFC8032_TV1_PUBLIC_HEX}");
    let explicit = Command::new(env!("CARGO_BIN_EXE_agentshield"))
        .current_dir(workspace.path())
        .args([
            "verify",
            forged_env_path.to_str().unwrap(),
            "--trusted-key",
            &explicit_file,
        ])
        .output()
        .expect("run verify with explicit relative file path");
    assert_eq!(explicit.status.code(), Some(0));
}

#[test]
fn verify_source_enforces_signed_policy_binding_and_accepts_unbound_v2_envelopes() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let pkg = workspace.path().join("pkg");
    write_minimal_mcp(&pkg);

    let key_path = workspace.path().join("ed25519.key");
    write_secret_key(&key_path, &tv1_secret());
    let env_path = workspace.path().join("att.json");

    let certify = run_cli(&[
        "certify",
        pkg.to_str().unwrap(),
        "--sign-key",
        key_path.to_str().unwrap(),
        "--output",
        env_path.to_str().unwrap(),
    ]);
    assert_eq!(
        certify.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&certify.stderr)
    );

    // Matching policy verifies and exposes policy_binding in JSON output.
    let ok = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        pkg.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok.stdout).expect("verify JSON");
    assert_eq!(
        parsed["policy_binding"]["policy_sha256"]
            .as_str()
            .map(str::len),
        Some(64)
    );

    // Re-verifying with a different config (ignore_rules) must fail even when
    // the source files and manifest digest are byte-identical.
    let alt_config = workspace.path().join("weaker.toml");
    std::fs::write(&alt_config, "[policy]\nignore_rules = [\"SHIELD-001\"]\n")
        .expect("write alt config");
    let mismatch = run_cli(&[
        "verify",
        env_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        pkg.to_str().unwrap(),
        "--config",
        alt_config.to_str().unwrap(),
    ]);
    assert_eq!(mismatch.status.code(), Some(1));
    let mismatch_stderr = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        mismatch_stderr.contains("Policy binding mismatch"),
        "{mismatch_stderr}"
    );

    // Pre-v1.4.0 v2 envelopes without `predicate.policy_binding` remain accepted.
    let report = agentshield::scan(&pkg, &agentshield::ScanOptions::default()).expect("scan");
    let unbound_payload = agentshield::certify::envelope::build_attestation_with_fingerprints(
        &report.scan_root,
        &report.findings,
        &report.finding_fingerprints(),
        &[],
        &report.targets,
        None,
    );
    let mut unbound_env = DsseEnvelope::new(&unbound_payload).expect("unbound envelope");
    unbound_env.sign(&tv1_secret()).expect("sign unbound");
    let unbound_path = workspace.path().join("unbound-v2.json");
    std::fs::write(&unbound_path, serde_json::to_string(&unbound_env).unwrap())
        .expect("write unbound envelope");
    let legacy_v2_ok = run_cli(&[
        "verify",
        unbound_path.to_str().unwrap(),
        "--trusted-key",
        RFC8032_TV1_PUBLIC_HEX,
        "--source",
        pkg.to_str().unwrap(),
    ]);
    assert_eq!(
        legacy_v2_ok.status.code(),
        Some(0),
        "v2 envelopes without policy_binding must stay backward compatible: {}",
        String::from_utf8_lossy(&legacy_v2_ok.stderr)
    );
}
