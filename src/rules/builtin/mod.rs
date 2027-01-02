mod agent_memory_poisoning;
mod arbitrary_file_access;
mod archive_traversal;
mod capability_mismatch;
mod command_injection;
mod composite_toxic_flow;
pub(super) mod credential_exfil;
mod cross_session_state_bleed;
mod download_exec;
mod dynamic_exec;
mod dynamic_tool_registration;
mod excessive_permissions;
mod hardcoded_secrets;
mod insecure_agent_checkpoint;
mod insecure_bind;
mod insecure_mcp_resource;
mod insecure_prompt_concat;
mod insecure_subagent_delegation;
mod insecure_temp_file;
pub(crate) mod metadata_ssrf;
pub(super) mod no_lockfile;
mod overbroad_fs;
mod prompt_injection;
mod runtime_install;
mod secret_leakage;
mod self_modification;
mod sensitive_schema_reflection;
mod source_scan;
mod sql_injection;
mod ssrf;
mod system_prompt_tampering;
mod tool_description_injection;
mod tool_response_injection;
mod typosquat;
mod unauthenticated_mcp_sse;
mod unpinned_deps;
mod unsafe_deser;
mod unsafe_deser_patterns;
mod webhook_file_exfil;

#[cfg(test)]
pub(crate) mod test_helpers;

use super::{ContextDetector, Detector};

/// Returns all built-in target-only detectors (SHIELD-001..019, SHIELD-021..037).
pub fn all_detectors() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(command_injection::CommandInjectionDetector),
        Box::new(credential_exfil::CredentialExfilDetector),
        Box::new(ssrf::SsrfDetector),
        Box::new(arbitrary_file_access::ArbitraryFileAccessDetector),
        Box::new(runtime_install::RuntimeInstallDetector),
        Box::new(self_modification::SelfModificationDetector),
        Box::new(prompt_injection::PromptInjectionDetector),
        Box::new(excessive_permissions::ExcessivePermissionsDetector),
        Box::new(unpinned_deps::UnpinnedDepsDetector),
        Box::new(typosquat::TyposquatDetector),
        Box::new(dynamic_exec::DynamicExecDetector),
        Box::new(no_lockfile::NoLockfileDetector),
        Box::new(metadata_ssrf::MetadataSsrfDetector),
        Box::new(download_exec::DownloadExecDetector),
        Box::new(overbroad_fs::OverbroadFsDetector),
        Box::new(unsafe_deser::UnsafeDeserDetector),
        Box::new(archive_traversal::ArchiveTraversalDetector),
        Box::new(secret_leakage::SecretLeakageDetector),
        Box::new(capability_mismatch::CapabilityMismatchDetector),
        Box::new(sql_injection::SqlInjectionDetector),
        Box::new(webhook_file_exfil::WebhookFileExfilDetector),
        Box::new(system_prompt_tampering::SystemPromptTamperingDetector),
        Box::new(insecure_bind::InsecureBindDetector),
        Box::new(insecure_temp_file::InsecureTempFileDetector),
        Box::new(insecure_prompt_concat::InsecurePromptConcatDetector),
        Box::new(hardcoded_secrets::HardcodedSecretsDetector),
        Box::new(dynamic_tool_registration::DynamicToolRegistrationDetector),
        Box::new(cross_session_state_bleed::CrossSessionStateBleedDetector),
        Box::new(tool_description_injection::ToolDescriptionInjectionDetector),
        Box::new(insecure_subagent_delegation::InsecureSubagentDelegationDetector),
        Box::new(insecure_mcp_resource::InsecureMcpResourceDetector),
        Box::new(sensitive_schema_reflection::SensitiveSchemaReflectionDetector),
        Box::new(insecure_agent_checkpoint::InsecureAgentCheckpointDetector),
        Box::new(unauthenticated_mcp_sse::UnauthenticatedMcpSseDetector),
        Box::new(tool_response_injection::ToolResponseInjectionDetector),
        Box::new(agent_memory_poisoning::AgentMemoryPoisoningDetector),
    ]
}

/// Returns all built-in contextual scanners (not target-only).
pub(crate) fn all_context_detectors() -> Vec<Box<dyn ContextDetector>> {
    vec![Box::new(
        composite_toxic_flow::ArbitraryReadExfiltrationDetector,
    )]
}

/// Shared single-pass `RegexSet` scanner for line-level Python/TypeScript rules.
pub(super) fn single_pass_py_ts_scanner() -> &'static source_scan::SinglePassPyTsScanner {
    source_scan::single_pass_scanner(|| {
        vec![
            system_prompt_tampering::line_rule(),
            insecure_bind::line_rule(),
            insecure_temp_file::line_rule(),
            insecure_prompt_concat::line_rule(),
            dynamic_tool_registration::line_rule(),
            cross_session_state_bleed::line_rule(),
            insecure_subagent_delegation::line_rule(),
        ]
    })
}
