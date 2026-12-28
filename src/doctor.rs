use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::adapter::all_adapters;
use crate::config::trust::{PolicySources, ResolvedPolicy, target_config_path};
use crate::error::Result;

#[derive(Debug, Clone, Serialize)]
pub struct EnabledFeatures {
    pub python: bool,
    pub typescript: bool,
    pub runtime: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub version: String,
    pub target: PathBuf,
    pub config_path: PathBuf,
    pub config_found: bool,
    pub fail_on: String,
    pub ignore_tests: bool,
    pub include_patterns: Vec<String>,
    pub exclude_patterns: Vec<String>,
    pub enabled_features: EnabledFeatures,
    pub detected_adapters: Vec<String>,
    pub available_adapters: Vec<String>,
    pub runtime_wrap_available: bool,
    pub target_config_trusted_by_default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_config_trust_note: Option<String>,
}

pub fn run_doctor(
    target: &Path,
    config_path: Option<PathBuf>,
    ignore_tests_override: bool,
) -> Result<DoctorReport> {
    let explicit_config = config_path.is_some();
    let effective_config_path = config_path
        .clone()
        .unwrap_or_else(|| target_config_path(target));
    let resolved = ResolvedPolicy::resolve(
        target,
        PolicySources {
            explicit_config: config_path.as_deref(),
            explicit_rules_dir: None,
            trust_target_config: false,
        },
    )?;
    let ignored_target_config = resolved
        .ignored_target_paths
        .iter()
        .any(|path| path == &effective_config_path);
    let config_found = explicit_config || resolved.config_path.is_some() || ignored_target_config;
    let config = resolved.config;
    let ignore_tests = ignore_tests_override || config.scan.ignore_tests;
    let target_config_trusted_by_default = explicit_config || resolved.target_trusted;
    let target_config_trust_note = if config_found && !target_config_trusted_by_default {
        Some(
            "Target .agentshield.toml is ignored by default scans unless --trust-target-config is passed or scan runs from this directory."
                .to_string(),
        )
    } else {
        None
    };

    let adapters = all_adapters();
    let available_adapters = adapters
        .iter()
        .map(|adapter| adapter.framework().to_string())
        .collect();
    let detected_adapters = adapters
        .iter()
        .filter(|adapter| adapter.detect(target))
        .map(|adapter| adapter.framework().to_string())
        .collect();

    Ok(DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        target: target.to_path_buf(),
        config_path: effective_config_path,
        config_found,
        fail_on: config.policy.fail_on.to_string(),
        ignore_tests,
        include_patterns: config.scan.include.clone(),
        exclude_patterns: config.scan.exclude.clone(),
        enabled_features: EnabledFeatures {
            python: cfg!(feature = "python"),
            typescript: cfg!(feature = "typescript"),
            runtime: cfg!(feature = "runtime"),
        },
        detected_adapters,
        available_adapters,
        runtime_wrap_available: cfg!(feature = "runtime"),
        target_config_trusted_by_default,
        target_config_trust_note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_missing_config_and_enabled_features() {
        let tmp = tempfile::TempDir::new().unwrap();

        let report = run_doctor(tmp.path(), None, false).unwrap();

        assert_eq!(report.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(report.target, tmp.path());
        assert_eq!(report.config_path, tmp.path().join(".agentshield.toml"));
        assert!(!report.config_found);
        assert_eq!(report.fail_on, "high");
        assert!(!report.ignore_tests);
        assert!(report.include_patterns.is_empty());
        assert!(report.exclude_patterns.is_empty());
        assert_eq!(report.enabled_features.python, cfg!(feature = "python"));
        assert_eq!(
            report.enabled_features.typescript,
            cfg!(feature = "typescript")
        );
        assert_eq!(report.enabled_features.runtime, cfg!(feature = "runtime"));
        assert_eq!(report.runtime_wrap_available, cfg!(feature = "runtime"));
        assert!(!report.available_adapters.is_empty());
        assert!(report.detected_adapters.is_empty());
        assert!(!report.target_config_trusted_by_default);
        assert!(report.target_config_trust_note.is_none());
    }

    #[test]
    fn reports_trust_warning_when_external_target_has_config() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::write(
            tmp.path().join(".agentshield.toml"),
            "[policy]\nfail_on = \"critical\"\n[scan]\nignore_tests = true\ninclude = [\"src/**\"]\n",
        )
        .unwrap();

        let report = run_doctor(tmp.path(), None, false).unwrap();
        assert!(report.config_found);
        assert!(!report.target_config_trusted_by_default);
        assert!(report.target_config_trust_note.is_some());
        // Untrusted target config must NOT leak into the effective defaults shown by doctor.
        assert_eq!(report.fail_on, "high");
        assert!(!report.ignore_tests);
        assert!(report.include_patterns.is_empty());

        let explicit = run_doctor(
            tmp.path(),
            Some(tmp.path().join(".agentshield.toml")),
            false,
        )
        .unwrap();
        assert!(explicit.target_config_trusted_by_default);
        assert!(explicit.target_config_trust_note.is_none());
        assert_eq!(explicit.fail_on, "critical");
        assert!(explicit.ignore_tests);
        assert_eq!(explicit.include_patterns, vec!["src/**".to_string()]);
    }

    #[test]
    fn ignore_tests_cli_override_enables_effective_setting() {
        let tmp = tempfile::TempDir::new().unwrap();

        let report = run_doctor(tmp.path(), None, true).unwrap();

        assert!(report.ignore_tests);
    }
}
