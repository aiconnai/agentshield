use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

use crate::error::ShieldError;
use crate::ir::ScanTarget;

use super::domain::{CompiledDomainPolicy, DomainPolicy};
use super::merge::{self, AuditPolicy, RateLimitPolicy};
use super::network::NetworkPolicy;

/// Pre-compiled, validated egress policy for O(1) rate-limit lookups and
/// zero-reparse domain matching on the proxy request hot path.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
pub(crate) struct CompiledPolicy {
    domains: CompiledDomainPolicy,
    networks: NetworkPolicy,
    default_rate_limit: u32,
    per_domain_limits: HashMap<String, u32>,
}

#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
impl CompiledPolicy {
    pub(crate) fn is_ip_blocked(&self, ip: &str) -> bool {
        self.networks.is_ip_blocked(ip)
    }

    pub(crate) fn is_canonical_domain_allowed(&self, canonical_host: &str) -> bool {
        self.domains.is_canonical_host_allowed(canonical_host)
    }

    pub(crate) fn rate_limit_for_canonical(&self, canonical_host: &str) -> u32 {
        self.per_domain_limits
            .get(canonical_host)
            .copied()
            .unwrap_or(self.default_rate_limit)
    }
}

pub(crate) const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Top-level egress policy loaded from `agentshield.egress.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicy {
    /// Schema version for forward compatibility checks.
    pub schema_version: u32,
    /// Domain allow/deny rules.
    pub domains: DomainPolicy,
    /// Network-level IP blocking rules.
    #[serde(default)]
    pub networks: NetworkPolicy,
    /// Rate limiting configuration.
    #[serde(default)]
    pub rate_limits: RateLimitPolicy,
    /// Audit logging configuration.
    #[serde(default)]
    pub audit: AuditPolicy,
}

impl EgressPolicy {
    /// Load an egress policy from a TOML file.
    pub fn load(path: &Path) -> Result<Self, ShieldError> {
        let content = std::fs::read_to_string(path).map_err(ShieldError::Io)?;
        let policy: Self = toml::from_str(&content)?;
        if policy.schema_version > CURRENT_SCHEMA_VERSION {
            return Err(ShieldError::Config(format!(
                "Egress policy schema version {} is newer than supported version {}",
                policy.schema_version, CURRENT_SCHEMA_VERSION
            )));
        }
        policy.validate()?;
        Ok(policy)
    }

    /// Check that every domain pattern and rate-limit key is well formed.
    ///
    /// [`EgressPolicy::load`] and `EgressProxy::new` call this, so a policy
    /// with an empty-label pattern (`*.`, `.`, `*..x`) or invalid
    /// internationalized name is refused up front instead of matching more
    /// than it says. Call it yourself on policies built in code.
    pub fn validate(&self) -> Result<(), ShieldError> {
        self.compile().map(|_| ())
    }

    /// Validate and compile domain patterns and per-domain rate-limit keys once
    /// for repeated evaluation on the proxy request path.
    pub(crate) fn compile(&self) -> Result<CompiledPolicy, ShieldError> {
        let domains = self.domains.compile()?;
        let per_domain_limits = self.rate_limits.compile_per_domain()?;
        Ok(CompiledPolicy {
            domains,
            networks: self.networks.clone(),
            default_rate_limit: self.rate_limits.max_requests_per_minute,
            per_domain_limits,
        })
    }

    /// Save an egress policy to a TOML file atomically.
    pub fn save(&self, path: &Path) -> Result<(), ShieldError> {
        let content = toml::to_string_pretty(self)?;
        crate::atomic_io::write_atomic_replace(path, content.as_bytes())
            .map_err(ShieldError::Io)?;
        Ok(())
    }

    /// Check if a domain is allowed by this policy.
    ///
    /// Deny rules take precedence over allow rules. If the allow list is
    /// empty, all domains not explicitly denied are allowed.
    pub fn is_domain_allowed(&self, domain: &str) -> bool {
        self.domains.is_domain_allowed(domain)
    }

    /// Check if an IP address is blocked by network policy.
    pub fn is_ip_blocked(&self, ip: &str) -> bool {
        self.networks.is_ip_blocked(ip)
    }

    /// Get rate limit for a domain (requests per minute).
    ///
    /// Returns the per-domain override if one exists, otherwise the global default.
    pub fn rate_limit_for(&self, domain: &str) -> u32 {
        self.rate_limits.rate_limit_for(domain)
    }

    /// Build a starter egress policy by analyzing all `ScanTarget`s.
    pub fn from_scan_targets(targets: &[ScanTarget]) -> Self {
        super::infer::from_scan_targets(targets)
    }

    /// Merge with an operator override policy. The override can only restrict, never expand.
    pub fn merge_override(&self, operator: &EgressPolicy) -> EgressPolicy {
        merge::merge_override(self, operator)
    }

    /// Generate a starter egress policy TOML template (`agentshield.egress.toml`).
    pub fn starter_toml() -> &'static str {
        r#"# AgentShield Egress Policy
# See: https://github.com/aiconnai/agentshield

schema_version = 1

[domains]
# Allowed domain patterns (glob-style)
allow = ["*.example.com", "api.github.com"]
# Explicitly denied (takes precedence over allow)
deny = []

[networks]
block_private = true      # 10/8, 172.16/12, 192.168/16, CGNAT 100.64/10, fc00::/7
block_link_local = true   # 169.254/16, fe80::/10
block_localhost = true    # 127/8, 0.0.0.0/8, ::1, ::, localhost, *.localhost
block_metadata = true     # 169.254.169.254, 168.63.129.16, metadata.google.internal, ...

[rate_limits]
max_requests_per_minute = 60   # per host; 0 = unlimited

[audit]
# log_path = "agentshield-audit.jsonl"
log_format = "json"
log_allowed = false
"#
    }
}
