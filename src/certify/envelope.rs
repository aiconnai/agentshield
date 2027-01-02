//! DSSE envelope and in-toto attestation payload types.
//!
//! Implements the DSSE specification (<https://github.com/secure-systems-lab/dsse>)
//! wrapping an in-toto Statement v1 (<https://in-toto.io/Statement/v1>) with an
//! AgentShield-specific predicate.
//!
//! # Predicate versions
//!
//! - [`PREDICATE_TYPE`] (`.../attestation/v2`, written by this release): the
//!   subject digest is the content-bound source manifest digest of
//!   [`crate::certify::subject`], and signatures cover the DSSE PAE of the raw
//!   payload bytes, as the DSSE protocol specifies.
//! - [`LEGACY_PREDICATE_TYPE`] (`.../attestation/v1`, AgentShield 1.0.2 and
//!   earlier): the subject digest is the SHA-256 of the scan directory name,
//!   and signatures cover a non-standard PAE computed over the base64 payload
//!   text. [`DsseEnvelope::verify_detailed`] still verifies these, and reports
//!   them as [`DsseVerification::VerifiedLegacy`]; the legacy encoding is
//!   never accepted for a v2 predicate.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::trust::ResolvedPolicy;
use crate::ir::ScanTarget;
use crate::rules::RuleMetadata;
use crate::rules::finding::Finding;
use crate::rules::policy::Suppression;

/// DSSE payload type of the in-toto statement.
pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// In-toto Statement v1 `_type` URI written and accepted by AgentShield.
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// Predicate type written by this release (content-bound subject digest,
/// standard DSSE PAE).
pub const PREDICATE_TYPE: &str = "https://agentshield.dev/attestation/v2";

/// Predicate type written by AgentShield 1.0.2 and earlier.
pub const LEGACY_PREDICATE_TYPE: &str = "https://agentshield.dev/attestation/v1";

/// Outcome of [`DsseEnvelope::verify_detailed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsseVerification {
    /// The envelope carries no signatures.
    Unsigned,
    /// Every signature verifies over the standard DSSE PAE of the payload.
    Verified,
    /// Every signature verifies, and at least one only over the legacy
    /// (pre-v2, non-standard) PAE of a [`LEGACY_PREDICATE_TYPE`] payload.
    /// Standard DSSE verifiers reject such envelopes.
    VerifiedLegacy,
}

// ---------------------------------------------------------------------------
// DSSE envelope
// ---------------------------------------------------------------------------

/// DSSE envelope per <https://github.com/secure-systems-lab/dsse>.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// Base64-encoded JSON payload.
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    /// Base64-encoded Ed25519 signature.
    pub sig: String,
}

// ---------------------------------------------------------------------------
// In-toto attestation payload
// ---------------------------------------------------------------------------

/// In-toto Statement v1 with an AgentShield predicate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationPayload {
    #[serde(rename = "_type")]
    pub attestation_type: String,
    pub subject: Vec<AttestationSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: ScanAttestation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationSubject {
    pub name: String,
    pub digest: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanAttestation {
    pub scanner: ScannerInfo,
    pub findings: Vec<FindingSummary>,
    pub suppressions: Vec<SuppressionSummary>,
    pub capabilities: CapabilitySummary,
    pub provenance: Option<ProvenanceSummary>,
    pub egress_policy_hash: Option<String>,
    pub scanned_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerInfo {
    pub name: String,
    pub version: String,
    pub rule_count: usize,
    /// Version of the built-in rule set. Built-in rules ship with the
    /// binary, so this equals `version`. Releases up to 1.2.3 wrote a fixed
    /// `"v0.5"` here.
    pub rules_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingSummary {
    pub fingerprint: String,
    pub rule_id: String,
    pub severity: String,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressionSummary {
    pub fingerprint: String,
    pub reason: String,
    pub expires: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitySummary {
    pub declared: Vec<String>,
    pub observed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceSummary {
    pub author: Option<String>,
    pub repository: Option<String>,
    pub license: Option<String>,
}

/// Cryptographically signed binding of the effective scan policy and rule set
/// that produced an attestation.
///
/// Carried as the additive optional `predicate.policy_binding` JSON field on
/// DSSE v2 envelopes created via [`DsseEnvelope::new_with_policy_binding`] and
/// read back via [`DsseEnvelope::decode_policy_binding`], preserving full Rust
/// SemVer compatibility on [`ScanAttestation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PolicyBinding {
    /// Canonical SHA-256 hex digest of all effective policy parameters
    /// (`fail_on`, `ignore_rules`, `overrides`, `suppressions`, `include_paths`,
    /// `exclude_paths`, `ignore_tests`, and active/custom rule set).
    pub policy_sha256: String,
    /// Effective `fail_on` severity threshold.
    pub fail_on: String,
    /// Sorted rule IDs ignored via `[policy].ignore_rules`.
    #[serde(default)]
    pub ignore_rules: Vec<String>,
    /// Effective scan include globs.
    #[serde(default)]
    pub include_paths: Vec<String>,
    /// Effective scan exclude globs.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Whether test files and directories were excluded.
    pub ignore_tests: bool,
    /// Total active scanner rule count (built-in + custom).
    pub active_rule_count: usize,
    /// Number of custom rules loaded for the scan.
    pub custom_rule_count: usize,
}

impl PolicyBinding {
    /// Compute a canonical, workspace-path-independent [`PolicyBinding`] from
    /// the resolved policy, effective `ignore_tests` flag, and active rule
    /// metadata of a scan.
    pub fn from_scan(
        policy: &ResolvedPolicy,
        ignore_tests: bool,
        rule_metadata: &[RuleMetadata],
    ) -> Self {
        let effective_ignore_tests = ignore_tests || policy.config.scan.ignore_tests;
        let fail_on = policy.config.policy.fail_on.to_string();

        let mut ignore_rules: Vec<String> =
            policy.config.policy.ignore_rules.iter().cloned().collect();
        ignore_rules.sort();

        let mut overrides: Vec<(&str, String)> = policy
            .config
            .policy
            .overrides
            .iter()
            .map(|(k, v)| (k.as_str(), v.to_string()))
            .collect();
        overrides.sort();

        let mut suppressions: Vec<(&str, &str, &str)> = policy
            .config
            .policy
            .suppressions
            .iter()
            .map(|s| {
                (
                    s.fingerprint.as_str(),
                    s.reason.as_str(),
                    s.expires.as_deref().unwrap_or(""),
                )
            })
            .collect();
        suppressions.sort();

        let include_paths = policy.config.scan.include.clone();
        let exclude_paths = policy.config.scan.exclude.clone();

        let builtin_ids: BTreeSet<&str> = crate::rules::builtin_scanner_rules()
            .iter()
            .map(|m| m.id.as_str())
            .collect();
        let mut custom_rules: Vec<(&str, String)> = rule_metadata
            .iter()
            .filter(|m| !builtin_ids.contains(m.id.as_str()))
            .map(|m| (m.id.as_str(), m.default_severity.to_string()))
            .collect();
        custom_rules.sort();

        let active_rule_count = rule_metadata.len();
        let custom_rule_count = custom_rules.len();

        let mut hasher = Sha256::new();
        let hash_field = |h: &mut Sha256, label: &str, value: &str| {
            h.update((label.len() as u64).to_be_bytes());
            h.update(label.as_bytes());
            h.update((value.len() as u64).to_be_bytes());
            h.update(value.as_bytes());
        };
        hash_field(&mut hasher, "scheme", "agentshield-policy-binding-v1");
        hash_field(&mut hasher, "fail_on", &fail_on);
        hash_field(
            &mut hasher,
            "ignore_tests",
            if effective_ignore_tests { "1" } else { "0" },
        );
        hash_field(
            &mut hasher,
            "active_rule_count",
            &active_rule_count.to_string(),
        );
        for rule in &ignore_rules {
            hash_field(&mut hasher, "ignore_rule", rule);
        }
        for (rule, sev) in &overrides {
            hash_field(&mut hasher, "override_rule", rule);
            hash_field(&mut hasher, "override_sev", sev);
        }
        for (fp, reason, expires) in &suppressions {
            hash_field(&mut hasher, "suppression_fp", fp);
            hash_field(&mut hasher, "suppression_reason", reason);
            hash_field(&mut hasher, "suppression_expires", expires);
        }
        for pattern in &include_paths {
            hash_field(&mut hasher, "include_path", pattern);
        }
        for pattern in &exclude_paths {
            hash_field(&mut hasher, "exclude_path", pattern);
        }
        for (id, sev) in &custom_rules {
            hash_field(&mut hasher, "custom_rule_id", id);
            hash_field(&mut hasher, "custom_rule_sev", sev);
        }

        Self {
            policy_sha256: hex::encode(hasher.finalize()),
            fail_on,
            ignore_rules,
            include_paths,
            exclude_paths,
            ignore_tests: effective_ignore_tests,
            active_rule_count,
            custom_rule_count,
        }
    }
}

// ---------------------------------------------------------------------------
// DSSE PAE (Pre-Authentication Encoding)
// ---------------------------------------------------------------------------

/// DSSE v1 Pre-Authentication Encoding over the raw payload bytes:
///
/// ```text
/// "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
/// ```
///
/// where `LEN` is the ASCII decimal byte length. This is what is signed; the
/// envelope's `payload` field carries `base64(body)`.
pub fn pae(payload_type: &str, body: &[u8]) -> Vec<u8> {
    let mut encoded = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        body.len()
    )
    .into_bytes();
    encoded.extend_from_slice(body);
    encoded
}

/// The non-standard PAE used by AgentShield 1.0.2 and earlier, computed over
/// the base64 payload text. Only used to verify legacy envelopes.
fn legacy_pae(payload_type: &str, payload_b64: &str) -> Vec<u8> {
    format!(
        "DSSEv1 {} {} {} {}",
        payload_type.len(),
        payload_type,
        payload_b64.len(),
        payload_b64
    )
    .into_bytes()
}

// ---------------------------------------------------------------------------
// Signature verification helpers
// ---------------------------------------------------------------------------

/// Which encoding a valid signature covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureEncoding {
    Standard,
    Legacy,
}

impl DsseVerification {
    fn from_legacy_flag(used_legacy: bool) -> Self {
        if used_legacy {
            Self::VerifiedLegacy
        } else {
            Self::Verified
        }
    }
}

/// The byte strings a signature over this envelope may cover.
struct SignedMessages {
    standard: Vec<u8>,
    /// Present only for [`LEGACY_PREDICATE_TYPE`] payloads.
    legacy: Option<Vec<u8>>,
}

impl SignedMessages {
    /// Which encoding `signature` covers under `key`, if any.
    fn check(
        &self,
        key: &ed25519_dalek::VerifyingKey,
        signature: &ed25519_dalek::Signature,
    ) -> Option<SignatureEncoding> {
        use ed25519_dalek::Verifier;

        if key.verify(&self.standard, signature).is_ok() {
            return Some(SignatureEncoding::Standard);
        }
        self.legacy
            .as_deref()
            .filter(|legacy| key.verify(legacy, signature).is_ok())
            .map(|_| SignatureEncoding::Legacy)
    }
}

fn parse_verifying_key(
    key_bytes: &[u8; 32],
) -> Result<ed25519_dalek::VerifyingKey, ed25519_dalek::SignatureError> {
    ed25519_dalek::VerifyingKey::from_bytes(key_bytes)
}

fn decode_signature(
    sig: &DsseSignature,
) -> Result<ed25519_dalek::Signature, crate::error::VerificationError> {
    use crate::error::VerificationError;

    let sig_bytes = BASE64
        .decode(&sig.sig)
        .map_err(|e| VerificationError::Failed(format!("Invalid signature base64: {}", e)))?;
    let sig_array: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| VerificationError::Failed("Invalid signature length".to_string()))?;
    Ok(ed25519_dalek::Signature::from_bytes(&sig_array))
}

/// Whether `keyid` is the hex encoding of one of `trusted_keys`.
fn names_trusted_key(keyid: &str, trusted_keys: &[[u8; 32]]) -> bool {
    hex::decode(keyid).is_ok_and(|bytes| trusted_keys.iter().any(|key| bytes == key))
}

// ---------------------------------------------------------------------------
// DsseEnvelope implementation
// ---------------------------------------------------------------------------

impl DsseEnvelope {
    /// Create an unsigned envelope from an attestation payload.
    pub fn new(payload: &AttestationPayload) -> Result<Self, crate::error::ShieldError> {
        let payload_json = serde_json::to_string(payload)?;
        let payload_b64 = BASE64.encode(payload_json.as_bytes());

        Ok(Self {
            payload_type: PAYLOAD_TYPE.to_string(),
            payload: payload_b64,
            signatures: vec![],
        })
    }

    /// Create an unsigned envelope from an attestation payload with an additive
    /// signed `predicate.policy_binding` object.
    ///
    /// Legacy callers calling [`DsseEnvelope::decode_payload`] continue to
    /// deserialize [`AttestationPayload`] cleanly, while policy-aware verifiers
    /// extract the signed binding with [`DsseEnvelope::decode_policy_binding`].
    pub fn new_with_policy_binding(
        payload: &AttestationPayload,
        policy_binding: &PolicyBinding,
    ) -> Result<Self, crate::error::ShieldError> {
        let mut value = serde_json::to_value(payload)?;
        let predicate = value
            .get_mut("predicate")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(|| {
                crate::error::ShieldError::Internal(
                    "Attestation payload predicate must serialize as a JSON object".into(),
                )
            })?;
        predicate.insert(
            "policy_binding".to_string(),
            serde_json::to_value(policy_binding)?,
        );
        let payload_json = serde_json::to_string(&value)?;
        let payload_b64 = BASE64.encode(payload_json.as_bytes());

        Ok(Self {
            payload_type: PAYLOAD_TYPE.to_string(),
            payload: payload_b64,
            signatures: vec![],
        })
    }

    /// Sign the envelope with a 32-byte Ed25519 private key.
    ///
    /// Appends a new signature entry; can be called multiple times for
    /// multi-party signing.
    pub fn sign(&mut self, private_key_bytes: &[u8]) -> Result<(), crate::error::ShieldError> {
        use ed25519_dalek::{Signer, SigningKey};

        let key_array: [u8; 32] = private_key_bytes.try_into().map_err(|_| {
            crate::error::ShieldError::Internal("Invalid key length: expected 32 bytes".to_string())
        })?;
        let signing_key = SigningKey::from_bytes(&key_array);

        let body = self.payload_bytes()?;
        let signature = signing_key.sign(&pae(&self.payload_type, &body));
        let public_key = signing_key.verifying_key();

        self.signatures.push(DsseSignature {
            keyid: hex::encode(public_key.as_bytes()),
            sig: BASE64.encode(signature.to_bytes()),
        });

        Ok(())
    }

    /// Check that every signature matches the key named by its own `keyid`.
    ///
    /// Returns `Ok(false)` if the envelope is unsigned and `Ok(true)` if every
    /// signature verifies (including legacy envelopes, see
    /// [`DsseEnvelope::verify_detailed`]). Returns `Err` if any signature is
    /// invalid.
    ///
    /// This is a self-consistency check, not proof of who signed: the
    /// `keyid` travels inside the envelope, so anyone can re-sign an edited
    /// payload with their own key and pass. Use
    /// [`DsseEnvelope::verify_with_keys`] to require a trusted signer.
    pub fn verify(&self) -> Result<bool, crate::error::ShieldError> {
        Ok(self.verify_detailed()? != DsseVerification::Unsigned)
    }

    /// Check every signature against the key named by its own `keyid` and
    /// report which PAE encoding they used.
    ///
    /// Signatures are checked over the standard DSSE PAE of the raw payload.
    /// Only when the payload's `predicateType` is [`LEGACY_PREDICATE_TYPE`] is
    /// the legacy encoding accepted as a fallback.
    ///
    /// Like [`DsseEnvelope::verify`], this does not authenticate the signer.
    /// Use [`DsseEnvelope::verify_with_keys`] for that.
    pub fn verify_detailed(&self) -> Result<DsseVerification, crate::error::ShieldError> {
        use crate::error::ShieldError;

        if self.signatures.is_empty() {
            return Ok(DsseVerification::Unsigned);
        }

        let messages = self.signed_messages()?;
        let mut used_legacy = false;

        for sig in &self.signatures {
            let key_bytes = hex::decode(&sig.keyid)
                .map_err(|e| ShieldError::Internal(format!("Invalid keyid hex: {}", e)))?;
            let key_array: [u8; 32] = key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| ShieldError::Internal("Invalid key length".to_string()))?;
            let verifying_key = parse_verifying_key(&key_array)
                .map_err(|e| ShieldError::Internal(format!("Invalid verifying key: {}", e)))?;

            match messages.check(&verifying_key, &decode_signature(sig)?) {
                Some(SignatureEncoding::Standard) => {}
                Some(SignatureEncoding::Legacy) => used_legacy = true,
                None => {
                    return Err(ShieldError::Internal(format!(
                        "Signature verification failed for keyid {}",
                        sig.keyid
                    )));
                }
            }
        }

        Ok(DsseVerification::from_legacy_flag(used_legacy))
    }

    /// Verify the envelope against trusted Ed25519 public keys.
    ///
    /// Each entry of `trusted_keys` is a raw 32-byte Ed25519 public key. A
    /// signature counts only if it verifies under one of them. As the DSSE
    /// protocol specifies, `keyid` is an unauthenticated hint: every
    /// signature is tried against every trusted key, and signatures from
    /// other keys are ignored.
    ///
    /// For compatibility, invalid caller inputs return [`crate::error::ShieldError::Config`]
    /// and rejected envelopes return [`crate::error::ShieldError::Internal`].
    /// Use [`Self::verify_with_keys_detailed`] to distinguish the two explicitly.
    pub fn verify_with_keys(
        &self,
        trusted_keys: &[[u8; 32]],
    ) -> Result<DsseVerification, crate::error::ShieldError> {
        self.verify_with_keys_detailed(trusted_keys)
            .map_err(Into::into)
    }

    /// Same verification as [`Self::verify_with_keys`], with typed failure reasons.
    /// Invalid keys are input errors. Unsigned, malformed or untrusted envelopes
    /// produce [`crate::error::VerificationError::Failed`].
    pub fn verify_with_keys_detailed(
        &self,
        trusted_keys: &[[u8; 32]],
    ) -> Result<DsseVerification, crate::error::VerificationError> {
        use crate::error::{ShieldError, VerificationError};

        if trusted_keys.is_empty() {
            return Err(ShieldError::Config(
                "At least one trusted key is required to verify an envelope".to_string(),
            )
            .into());
        }

        let keys = trusted_keys
            .iter()
            .map(|key| {
                parse_verifying_key(key).map_err(|e| {
                    ShieldError::Config(format!("Invalid trusted verifying key: {}", e))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        if self.signatures.is_empty() {
            return Err(VerificationError::Failed(
                "Envelope is unsigned; expected a signature from a trusted key".to_string(),
            ));
        }

        let messages = self.signed_messages()?;
        let mut accepted: Option<SignatureEncoding> = None;

        for sig in &self.signatures {
            let signature = decode_signature(sig)?;
            match keys.iter().find_map(|key| messages.check(key, &signature)) {
                Some(encoding) => {
                    if accepted != Some(SignatureEncoding::Legacy) {
                        accepted = Some(encoding);
                    }
                }
                None if names_trusted_key(&sig.keyid, trusted_keys) => {
                    return Err(VerificationError::Failed(format!(
                        "Signature verification failed for trusted keyid {}",
                        sig.keyid
                    )));
                }
                None => {}
            }
        }

        match accepted {
            Some(encoding) => Ok(DsseVerification::from_legacy_flag(
                encoding == SignatureEncoding::Legacy,
            )),
            None => Err(VerificationError::Failed(
                "No signature verifies under a trusted key".to_string(),
            )),
        }
    }

    /// Messages a valid signature may cover: the standard DSSE PAE and, for
    /// [`LEGACY_PREDICATE_TYPE`] payloads only, the legacy encoding.
    fn signed_messages(&self) -> Result<SignedMessages, crate::error::VerificationError> {
        let body = self.payload_bytes_raw().map_err(|e| {
            crate::error::VerificationError::Failed(format!("Invalid payload base64: {}", e))
        })?;
        let legacy_allowed = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| value.get("predicateType")?.as_str().map(str::to_owned))
            .is_some_and(|predicate| predicate == LEGACY_PREDICATE_TYPE);
        Ok(SignedMessages {
            standard: pae(&self.payload_type, &body),
            legacy: legacy_allowed.then(|| legacy_pae(&self.payload_type, &self.payload)),
        })
    }

    fn payload_bytes_raw(&self) -> Result<Vec<u8>, base64::DecodeError> {
        BASE64.decode(&self.payload)
    }

    fn payload_bytes(&self) -> Result<Vec<u8>, crate::error::ShieldError> {
        self.payload_bytes_raw().map_err(|e| {
            crate::error::ShieldError::Internal(format!("Invalid payload base64: {}", e))
        })
    }

    /// Decode and deserialize the payload from the envelope.
    pub fn decode_payload(&self) -> Result<AttestationPayload, crate::error::ShieldError> {
        let payload_bytes = self.payload_bytes()?;
        let payload: AttestationPayload = serde_json::from_slice(&payload_bytes)?;
        Ok(payload)
    }

    /// Decode the optional `predicate.policy_binding` field from the envelope.
    ///
    /// Returns `Ok(None)` for older v2/v1 envelopes that did not carry a policy
    /// binding, and `Err` if a present `policy_binding` is malformed.
    pub fn decode_policy_binding(
        &self,
    ) -> Result<Option<PolicyBinding>, crate::error::ShieldError> {
        let payload_bytes = self.payload_bytes()?;
        let value: serde_json::Value = serde_json::from_slice(&payload_bytes)?;
        let Some(binding) = value
            .get("predicate")
            .and_then(|predicate| predicate.get("policy_binding"))
            .filter(|binding| !binding.is_null())
        else {
            return Ok(None);
        };
        let parsed: PolicyBinding = serde_json::from_value(binding.clone())?;
        Ok(Some(parsed))
    }
}

// ---------------------------------------------------------------------------
// Attestation builder
// ---------------------------------------------------------------------------

/// Build an in-toto attestation payload from scan results.
///
/// Finding fingerprints are computed over `findings`; to attest a filtered
/// report, use [`build_attestation_with_fingerprints`] with the report's
/// fingerprints.
pub fn build_attestation(
    scan_root: &Path,
    findings: &[Finding],
    suppressions: &[Suppression],
    targets: &[ScanTarget],
    egress_policy_hash: Option<String>,
) -> AttestationPayload {
    let fingerprints = crate::rules::fingerprint::compute_fingerprints(findings, scan_root);
    build_attestation_with_fingerprints(
        scan_root,
        findings,
        &fingerprints,
        suppressions,
        targets,
        egress_policy_hash,
    )
}

/// Build an in-toto attestation payload with precomputed finding fingerprints
/// aligned with `findings` (for example [`crate::ScanReport::fingerprints`]).
///
/// The subject is named after the scan directory; its `sha256` digest is the
/// content-bound source manifest digest (see [`crate::certify::subject`]).
pub fn build_attestation_with_fingerprints(
    scan_root: &Path,
    findings: &[Finding],
    fingerprints: &[String],
    suppressions: &[Suppression],
    targets: &[ScanTarget],
    egress_policy_hash: Option<String>,
) -> AttestationPayload {
    let dir_name = scan_root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string());

    let subject = AttestationSubject {
        name: dir_name,
        digest: [(
            "sha256".to_string(),
            crate::certify::subject::source_manifest_digest(scan_root, targets),
        )]
        .into_iter()
        .collect(),
    };

    // Summarize findings
    let recomputed;
    let fingerprints = if fingerprints.len() == findings.len() {
        fingerprints
    } else {
        recomputed = crate::rules::fingerprint::compute_fingerprints(findings, scan_root);
        &recomputed
    };
    let finding_summaries: Vec<FindingSummary> = findings
        .iter()
        .zip(fingerprints)
        .map(|(f, fingerprint)| FindingSummary {
            fingerprint: fingerprint.clone(),
            rule_id: f.rule_id.clone(),
            severity: format!("{:?}", f.severity),
            confidence: format!("{:?}", f.confidence),
        })
        .collect();

    // Summarize suppressions
    let suppression_summaries: Vec<SuppressionSummary> = suppressions
        .iter()
        .map(|s| SuppressionSummary {
            fingerprint: s.fingerprint.clone(),
            reason: s.reason.clone(),
            expires: s.expires.clone(),
        })
        .collect();

    // Build capability summary from all targets
    let mut declared = Vec::new();
    let mut observed = Vec::new();
    for target in targets {
        for tool in &target.tools {
            for perm in &tool.declared_permissions {
                declared.push(format!("{:?}", perm.permission_type));
            }
        }
        if !target.execution.commands.is_empty() {
            observed.push("ProcessExec".to_string());
        }
        if !target.execution.network_operations.is_empty() {
            observed.push("NetworkAccess".to_string());
        }
        if !target.execution.file_operations.is_empty() {
            observed.push("FileAccess".to_string());
        }
        if !target.execution.dynamic_exec.is_empty() {
            observed.push("DynamicExec".to_string());
        }
    }
    declared.sort();
    declared.dedup();
    observed.sort();
    observed.dedup();

    // Provenance from first target
    let provenance = targets.first().map(|t| ProvenanceSummary {
        author: t.provenance.author.clone(),
        repository: t.provenance.repository.clone(),
        license: t.provenance.license.clone(),
    });

    // Scanner info
    let rule_count = crate::rules::builtin_scanner_rules().len();
    let scanner = ScannerInfo {
        name: "agentshield".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        rule_count,
        // Built-in rules ship with the binary, so the rule set version is the
        // scanner version.
        rules_version: env!("CARGO_PKG_VERSION").to_string(),
    };

    AttestationPayload {
        attestation_type: STATEMENT_TYPE.to_string(),
        subject: vec![subject],
        predicate_type: PREDICATE_TYPE.to_string(),
        predicate: ScanAttestation {
            scanner,
            findings: finding_summaries,
            suppressions: suppression_summaries,
            capabilities: CapabilitySummary { declared, observed },
            provenance,
            egress_policy_hash,
            scanned_at: jiff::Timestamp::now().to_string(),
        },
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::SourceLocation;
    use crate::rules::finding::{AttackCategory, Confidence, Evidence, Severity};
    use std::path::PathBuf;

    /// Helper: build a minimal finding for tests.
    fn make_test_finding(rule_id: &str, file: &str, evidence_desc: &str) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            rule_name: "Test Rule".to_string(),
            severity: Severity::High,
            confidence: Confidence::High,
            attack_category: AttackCategory::CommandInjection,
            message: "test finding".to_string(),
            location: Some(SourceLocation {
                file: PathBuf::from(file),
                line: 10,
                column: 0,
                end_line: None,
                end_column: None,
            }),
            evidence: vec![Evidence {
                description: evidence_desc.to_string(),
                location: None,
                snippet: None,
            }],
            taint_path: None,
            remediation: Some("Fix it".to_string()),
            cwe_id: Some("CWE-78".to_string()),
        }
    }

    #[test]
    fn test_attestation_payload_serialization() {
        let scan_root = Path::new("/project");
        let findings = vec![make_test_finding(
            "SHIELD-001",
            "/project/src/main.py",
            "subprocess.run receives parameter",
        )];
        let suppressions = vec![Suppression {
            fingerprint: "abc123".to_string(),
            reason: "False positive".to_string(),
            expires: Some("2099-12-31".to_string()),
            created_at: None,
        }];

        let payload = build_attestation(scan_root, &findings, &suppressions, &[], None);

        let json = serde_json::to_string_pretty(&payload).expect("serialize payload");

        // Verify structure
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse JSON");
        assert_eq!(
            parsed["_type"].as_str().unwrap(),
            "https://in-toto.io/Statement/v1"
        );
        assert_eq!(
            parsed["predicateType"].as_str().unwrap(),
            "https://agentshield.dev/attestation/v2"
        );
        assert_eq!(parsed["subject"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["predicate"]["findings"].as_array().unwrap().len(), 1);
        assert_eq!(
            parsed["predicate"]["suppressions"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            parsed["predicate"]["scanner"]["name"].as_str().unwrap(),
            "agentshield"
        );
        assert!(parsed["predicate"]["scanned_at"].as_str().is_some());

        // Finding summary has expected fields
        let fs = &parsed["predicate"]["findings"][0];
        assert_eq!(fs["rule_id"].as_str().unwrap(), "SHIELD-001");
        assert!(fs["fingerprint"].as_str().is_some());
    }

    #[test]
    fn test_unsigned_envelope() {
        let scan_root = Path::new("/project");
        let payload = build_attestation(scan_root, &[], &[], &[], None);
        let envelope = DsseEnvelope::new(&payload).expect("create envelope");

        assert_eq!(envelope.payload_type, "application/vnd.in-toto+json");
        assert!(envelope.signatures.is_empty());

        // Should serialize to valid JSON
        let json = serde_json::to_string(&envelope).expect("serialize envelope");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse JSON");
        assert_eq!(
            parsed["payloadType"].as_str().unwrap(),
            "application/vnd.in-toto+json"
        );
        assert!(parsed["signatures"].as_array().unwrap().is_empty());

        // Verify returns false for unsigned
        assert!(!envelope.verify().expect("verify unsigned"));
    }

    #[test]
    fn test_sign_and_verify() {
        let scan_root = Path::new("/project");
        let findings = vec![make_test_finding(
            "SHIELD-001",
            "/project/src/main.py",
            "subprocess.run receives parameter",
        )];
        let payload = build_attestation(scan_root, &findings, &[], &[], None);
        let mut envelope = DsseEnvelope::new(&payload).expect("create envelope");

        // Generate a deterministic test key
        let private_key: [u8; 32] = [42u8; 32];
        envelope.sign(&private_key).expect("sign envelope");

        assert_eq!(envelope.signatures.len(), 1);
        assert!(!envelope.signatures[0].keyid.is_empty());
        assert!(!envelope.signatures[0].sig.is_empty());

        // Verification should pass
        assert!(envelope.verify().expect("verify signed"));

        // Decoded payload should match original
        let decoded = envelope.decode_payload().expect("decode payload");
        assert_eq!(decoded.attestation_type, payload.attestation_type);
        assert_eq!(decoded.predicate.findings.len(), 1);
    }

    #[test]
    fn test_tampered_envelope_fails_verify() {
        let scan_root = Path::new("/project");
        let payload = build_attestation(scan_root, &[], &[], &[], None);
        let mut envelope = DsseEnvelope::new(&payload).expect("create envelope");

        let private_key: [u8; 32] = [42u8; 32];
        envelope.sign(&private_key).expect("sign envelope");

        // Tamper with the payload
        let tampered_payload = build_attestation(scan_root, &[], &[], &[], Some("tampered".into()));
        let tampered_json = serde_json::to_string(&tampered_payload).expect("serialize");
        envelope.payload = BASE64.encode(tampered_json.as_bytes());

        // Verification should fail
        let result = envelope.verify();
        assert!(
            result.is_err(),
            "Tampered envelope should fail verification"
        );
    }

    #[test]
    fn test_build_attestation_from_scan() {
        let fixture = Path::new("tests/fixtures/mcp_servers/vuln_cmd_inject");
        let opts = crate::ScanOptions::default();

        let report = crate::scan(fixture, &opts).expect("scan fixture");

        let payload = build_attestation(
            &report.scan_root,
            &report.findings,
            &[],
            &report.targets,
            None,
        );

        // Should contain at least one finding (SHIELD-001)
        assert!(
            !payload.predicate.findings.is_empty(),
            "Attestation should include findings from vuln_cmd_inject"
        );

        // At least one finding should be SHIELD-001
        assert!(
            payload
                .predicate
                .findings
                .iter()
                .any(|f| f.rule_id == "SHIELD-001"),
            "Expected SHIELD-001 in attestation findings"
        );

        // Scanner info should be populated
        assert_eq!(payload.predicate.scanner.name, "agentshield");
        assert!(payload.predicate.scanner.rule_count > 0);
    }

    #[test]
    fn rules_version_names_the_built_in_rule_set_of_this_release() {
        let payload = build_attestation(Path::new("/project"), &[], &[], &[], None);
        assert_eq!(
            payload.predicate.scanner.rules_version,
            env!("CARGO_PKG_VERSION")
        );
    }

    fn fixed_payload() -> AttestationPayload {
        let mut payload = build_attestation(Path::new("/project"), &[], &[], &[], None);
        payload.predicate.scanned_at = "2026-01-01T00:00:00Z".into();
        payload.predicate.scanner.version = "test".into();
        payload
    }

    #[test]
    fn pae_matches_the_dsse_spec_example() {
        // From the DSSE protocol specification.
        assert_eq!(
            pae("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec()
        );
    }

    #[test]
    fn envelope_carries_base64_of_raw_payload_and_signs_its_pae() {
        use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};

        let payload = fixed_payload();
        let raw = serde_json::to_vec(&payload).expect("serialize");
        let mut envelope = DsseEnvelope::new(&payload).expect("envelope");
        assert_eq!(BASE64.decode(&envelope.payload).expect("b64"), raw);

        let key = [7u8; 32];
        envelope.sign(&key).expect("sign");
        let signing_key = SigningKey::from_bytes(&key);

        // PAE byte layout over the raw payload bytes, not the base64 text.
        let mut expected_pae = format!(
            "DSSEv1 {} {} {} ",
            PAYLOAD_TYPE.len(),
            PAYLOAD_TYPE,
            raw.len()
        )
        .into_bytes();
        expected_pae.extend_from_slice(&raw);
        assert_eq!(pae(&envelope.payload_type, &raw), expected_pae);

        let expected_sig = signing_key.sign(&expected_pae);
        assert_eq!(
            envelope.signatures[0].sig,
            BASE64.encode(expected_sig.to_bytes())
        );
        let sig_bytes: [u8; 64] = BASE64
            .decode(&envelope.signatures[0].sig)
            .expect("b64")
            .try_into()
            .expect("64 bytes");
        signing_key
            .verifying_key()
            .verify(&expected_pae, &Signature::from_bytes(&sig_bytes))
            .expect("standard DSSE verifier accepts the signature");
        assert_eq!(
            envelope.verify_detailed().expect("verify"),
            DsseVerification::Verified
        );
    }

    fn legacy_signed_envelope(predicate_type: &str) -> DsseEnvelope {
        use ed25519_dalek::{Signer, SigningKey};

        let mut payload = fixed_payload();
        payload.predicate_type = predicate_type.into();
        let mut envelope = DsseEnvelope::new(&payload).expect("envelope");
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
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

    #[test]
    fn legacy_v1_envelopes_still_verify_and_are_reported_as_legacy() {
        let envelope = legacy_signed_envelope(LEGACY_PREDICATE_TYPE);
        assert_eq!(
            envelope.verify_detailed().expect("legacy verifies"),
            DsseVerification::VerifiedLegacy
        );
        assert!(envelope.verify().expect("verify"));
    }

    #[test]
    fn legacy_encoding_is_rejected_for_v2_predicates() {
        let envelope = legacy_signed_envelope(PREDICATE_TYPE);
        let error = envelope.verify().expect_err("must not verify");
        assert!(error.to_string().contains("verification failed"), "{error}");
    }

    fn public_key(private_key: &[u8; 32]) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(private_key)
            .verifying_key()
            .to_bytes()
    }

    fn signed_envelope(private_key: &[u8; 32]) -> DsseEnvelope {
        let mut envelope = DsseEnvelope::new(&fixed_payload()).expect("envelope");
        envelope.sign(private_key).expect("sign");
        envelope
    }

    const TRUSTED_KEY: [u8; 32] = [7u8; 32];
    const OTHER_KEY: [u8; 32] = [8u8; 32];

    #[test]
    fn verify_with_keys_accepts_a_signature_from_the_expected_key() {
        let envelope = signed_envelope(&TRUSTED_KEY);
        assert_eq!(
            envelope
                .verify_with_keys(&[public_key(&TRUSTED_KEY)])
                .expect("trusted signature verifies"),
            DsseVerification::Verified
        );
    }

    #[test]
    fn verify_with_keys_rejects_an_envelope_re_signed_with_another_key() {
        // An attacker edits the payload and re-signs it with their own key.
        // The self-describing keyid makes the self-consistency check pass,
        // which is why callers need verify_with_keys.
        let mut payload = fixed_payload();
        payload.predicate.scanner.version = "forged".into();
        let mut forged = DsseEnvelope::new(&payload).expect("envelope");
        forged.sign(&OTHER_KEY).expect("sign");
        assert_eq!(
            forged.verify_detailed().expect("self-consistent"),
            DsseVerification::Verified
        );

        let error = forged
            .verify_with_keys(&[public_key(&TRUSTED_KEY)])
            .expect_err("untrusted signer must be rejected");
        assert!(error.to_string().contains("trusted key"), "{error}");
    }

    #[test]
    fn verify_with_keys_rejects_a_tampered_payload_signed_by_the_expected_key() {
        let mut envelope = signed_envelope(&TRUSTED_KEY);
        let mut payload = fixed_payload();
        payload.predicate.scanner.version = "tampered".into();
        envelope.payload = BASE64.encode(serde_json::to_vec(&payload).expect("serialize"));

        let error = envelope
            .verify_with_keys(&[public_key(&TRUSTED_KEY)])
            .expect_err("tampered payload must be rejected");
        assert!(error.to_string().contains("verification failed"), "{error}");
    }

    #[test]
    fn verify_with_keys_rejects_an_unsigned_envelope() {
        let envelope = DsseEnvelope::new(&fixed_payload()).expect("envelope");
        let error = envelope
            .verify_with_keys(&[public_key(&TRUSTED_KEY)])
            .expect_err("unsigned envelope must be rejected");
        assert!(error.to_string().contains("unsigned"), "{error}");
    }

    #[test]
    fn verify_with_keys_requires_at_least_one_trusted_key() {
        let envelope = signed_envelope(&TRUSTED_KEY);
        let error = envelope
            .verify_with_keys(&[])
            .expect_err("no trusted keys must be rejected");
        assert!(error.to_string().contains("trusted key"), "{error}");
        assert!(matches!(error, crate::error::ShieldError::Config(_)));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn verify_with_keys_rejects_invalid_trusted_point_as_config_error() {
        // Select a 32-byte value whose compressed Edwards y-coordinate does not
        // decompress to a valid curve point in ed25519_dalek.
        let invalid_point = (0u8..=255)
            .map(|b| {
                let mut candidate = [0u8; 32];
                candidate[0] = b;
                candidate
            })
            .find(|candidate| ed25519_dalek::VerifyingKey::from_bytes(candidate).is_err())
            .expect("must find an invalid Ed25519 public key encoding");

        let unsigned = DsseEnvelope::new(&fixed_payload()).expect("envelope");
        let error = unsigned
            .verify_with_keys(&[invalid_point])
            .expect_err("invalid trusted key must be rejected before envelope checks");
        assert!(matches!(error, crate::error::ShieldError::Config(_)));
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn verify_with_keys_classifies_envelope_failures_as_verification_failed() {
        let unsigned = DsseEnvelope::new(&fixed_payload()).expect("envelope");
        let err = unsigned
            .verify_with_keys_detailed(&[public_key(&TRUSTED_KEY)])
            .expect_err("unsigned");
        assert!(matches!(err, crate::error::VerificationError::Failed(_)));
        assert_eq!(err.exit_code(), 1);

        let mut bad_payload = signed_envelope(&TRUSTED_KEY);
        bad_payload.payload = "not-valid-base64!!!".to_string();
        let err = bad_payload
            .verify_with_keys_detailed(&[public_key(&TRUSTED_KEY)])
            .expect_err("bad payload base64");
        assert!(matches!(err, crate::error::VerificationError::Failed(_)));
        assert_eq!(err.exit_code(), 1);

        let forged = signed_envelope(&OTHER_KEY);
        let err = forged
            .verify_with_keys_detailed(&[public_key(&TRUSTED_KEY)])
            .expect_err("untrusted signer");
        assert!(matches!(err, crate::error::VerificationError::Failed(_)));
        assert_eq!(err.exit_code(), 1);

        let mut tampered = signed_envelope(&TRUSTED_KEY);
        let mut payload = fixed_payload();
        payload.predicate.scanner.version = "tampered".into();
        tampered.payload = BASE64.encode(serde_json::to_vec(&payload).expect("serialize"));
        let err = tampered
            .verify_with_keys_detailed(&[public_key(&TRUSTED_KEY)])
            .expect_err("tampered");
        assert!(matches!(err, crate::error::VerificationError::Failed(_)));
        assert_eq!(err.exit_code(), 1);

        let mut malformed_sig = signed_envelope(&TRUSTED_KEY);
        malformed_sig.signatures.push(DsseSignature {
            keyid: hex::encode(public_key(&OTHER_KEY)),
            sig: "not-valid-base64!!!".to_string(),
        });
        let err = malformed_sig
            .verify_with_keys_detailed(&[public_key(&TRUSTED_KEY)])
            .expect_err("malformed sig");
        assert!(matches!(err, crate::error::VerificationError::Failed(_)));
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn verify_with_keys_ignores_signatures_from_untrusted_keys() {
        let mut envelope = signed_envelope(&OTHER_KEY);
        envelope.sign(&TRUSTED_KEY).expect("sign");
        assert_eq!(
            envelope
                .verify_with_keys(&[public_key(&TRUSTED_KEY)])
                .expect("trusted signature verifies"),
            DsseVerification::Verified
        );
    }

    #[test]
    fn verify_with_keys_rejects_malformed_signature_from_untrusted_key() {
        let mut envelope = signed_envelope(&TRUSTED_KEY);
        envelope.signatures.push(DsseSignature {
            keyid: hex::encode(public_key(&OTHER_KEY)),
            sig: "not-valid-base64!!!".to_string(),
        });
        let error = envelope
            .verify_with_keys(&[public_key(&TRUSTED_KEY)])
            .expect_err("malformed signature must fail closed");
        assert!(error.to_string().contains("Invalid signature"), "{error}");
    }

    #[test]
    fn verify_with_keys_treats_the_keyid_as_an_unauthenticated_hint() {
        let mut envelope = signed_envelope(&TRUSTED_KEY);
        envelope.signatures[0].keyid = String::new();
        assert_eq!(
            envelope
                .verify_with_keys(&[public_key(&TRUSTED_KEY)])
                .expect("signature verifies without a keyid"),
            DsseVerification::Verified
        );
    }

    #[test]
    fn verify_with_keys_reports_legacy_envelopes_and_rejects_legacy_v2() {
        let signer = public_key(&[9u8; 32]);
        assert_eq!(
            legacy_signed_envelope(LEGACY_PREDICATE_TYPE)
                .verify_with_keys(&[signer])
                .expect("legacy verifies"),
            DsseVerification::VerifiedLegacy
        );
        legacy_signed_envelope(PREDICATE_TYPE)
            .verify_with_keys(&[signer])
            .expect_err("legacy encoding is never accepted for v2");
    }

    #[test]
    fn new_attestations_use_the_v2_predicate_type() {
        assert_eq!(fixed_payload().predicate_type, PREDICATE_TYPE);
        assert_eq!(PREDICATE_TYPE, "https://agentshield.dev/attestation/v2");
    }

    fn copy_tree(src: &Path, dst: &Path) {
        std::fs::create_dir_all(dst).expect("mkdir");
        for entry in std::fs::read_dir(src).expect("read") {
            let entry = entry.expect("entry");
            let target = dst.join(entry.file_name());
            if entry.file_type().expect("type").is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).expect("copy");
            }
        }
    }

    fn subject_digest_of(root: &Path) -> String {
        let report = crate::scan(root, &crate::ScanOptions::default()).expect("scan");
        let payload = build_attestation(
            &report.scan_root,
            &report.findings,
            &[],
            &report.targets,
            None,
        );
        payload.subject[0].digest["sha256"].clone()
    }

    #[test]
    fn subject_digest_binds_content_not_directory_name() {
        let fixture = Path::new("tests/fixtures/mcp_servers/vuln_cmd_inject");
        let tmp = tempfile::tempdir().expect("tempdir");
        let first = tmp.path().join("first");
        let renamed = tmp.path().join("completely-different-name");
        copy_tree(fixture, &first);
        copy_tree(fixture, &renamed);

        let original = subject_digest_of(&first);
        assert_eq!(
            original,
            subject_digest_of(&renamed),
            "root name is not hashed"
        );

        let server = first.join("server.py");
        let mut content = std::fs::read_to_string(&server).expect("read");
        content.push_str("\n# changed\n");
        std::fs::write(&server, content).expect("write");
        assert_ne!(original, subject_digest_of(&first), "content is hashed");
    }

    #[test]
    fn policy_binding_roundtrips_is_signed_and_preserves_legacy_v2_compatibility() {
        let dir = tempfile::tempdir().expect("tempdir");
        let payload = build_attestation(dir.path(), &[], &[], &[], None);

        // Older v2 envelope without policy_binding decodes cleanly to Ok(None).
        let legacy_v2 = DsseEnvelope::new(&payload).expect("v2 envelope");
        assert_eq!(legacy_v2.decode_policy_binding().expect("decode"), None);

        let rules = crate::rules::builtin_scanner_rules();
        let policy_default = ResolvedPolicy::resolve(
            dir.path(),
            crate::config::trust::PolicySources {
                explicit_config: None,
                explicit_rules_dir: None,
                trust_target_config: false,
            },
        )
        .expect("resolve default policy");
        let binding_a = PolicyBinding::from_scan(&policy_default, false, rules);
        let binding_b = PolicyBinding::from_scan(&policy_default, true, rules);
        assert_eq!(binding_a.policy_sha256.len(), 64);
        assert_ne!(
            binding_a.policy_sha256, binding_b.policy_sha256,
            "ignore_tests must change policy_sha256"
        );

        let mut env =
            DsseEnvelope::new_with_policy_binding(&payload, &binding_a).expect("envelope");
        let key = [42u8; 32];
        let pub_key = ed25519_dalek::SigningKey::from_bytes(&key)
            .verifying_key()
            .to_bytes();
        env.sign(&key).expect("sign");

        assert_eq!(
            env.verify_with_keys_detailed(&[pub_key]).expect("verify"),
            DsseVerification::Verified
        );
        // Existing AttestationPayload struct still decodes cleanly.
        let decoded_payload = env.decode_payload().expect("decode payload");
        assert_eq!(decoded_payload.predicate_type, PREDICATE_TYPE);
        assert_eq!(
            env.decode_policy_binding().expect("decode policy binding"),
            Some(binding_a)
        );
    }
}
