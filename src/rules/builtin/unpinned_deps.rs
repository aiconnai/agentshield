use crate::ir::ScanTarget;
use crate::rules::{
    AttackCategory, Confidence, Detector, Evidence, Finding, OwaspMcp, RuleMetadata, Severity,
};

/// SHIELD-009: Unpinned Dependencies
///
/// Flags dependencies without exact version pinning (==). Using >=, ~=, ^,
/// or no version constraint allows untested code to be pulled in at install
/// time, enabling supply chain attacks.
pub struct UnpinnedDepsDetector;

impl Detector for UnpinnedDepsDetector {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: "SHIELD-009".into(),
            name: "Unpinned Dependencies".into(),
            description: "Dependencies without exact version pinning".into(),
            default_severity: Severity::Medium,
            attack_category: AttackCategory::SupplyChain,
            cwe_id: Some("CWE-1104".into()),
            owasp_mcp: Some(OwaspMcp::SupplyChain),
        }
    }

    fn run(&self, target: &ScanTarget) -> Vec<Finding> {
        let mut findings = Vec::new();

        for dep in &target.dependencies.dependencies {
            let is_pyproject_requirement = dep.registry == "pypi"
                && dep
                    .location
                    .as_ref()
                    .and_then(|loc| loc.file.file_name())
                    .is_some_and(|file| file == "pyproject.toml");
            let is_pinned = dep.version_constraint.as_deref().is_some_and(|version| {
                if is_pyproject_requirement {
                    return is_exact_python_pin(version);
                }

                !version.starts_with(">=")
                    && !version.starts_with("~=")
                    && !version.starts_with("~>")
                    && !version.starts_with('^')
                    && !version.contains('*')
                    && !version.starts_with('>')
                    && !version.starts_with('<')
            });

            if !is_pinned {
                let version_info = dep
                    .version_constraint
                    .as_deref()
                    .unwrap_or("(no version specified)");

                findings.push(Finding {
                    rule_id: "SHIELD-009".into(),
                    rule_name: "Unpinned Dependencies".into(),
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    attack_category: AttackCategory::SupplyChain,
                    message: format!("Dependency '{}' is not pinned: {}", dep.name, version_info),
                    location: dep.location.clone(),
                    evidence: vec![Evidence {
                        description: format!("{} {} on {}", dep.name, version_info, dep.registry),
                        location: dep.location.clone(),
                        snippet: None,
                    }],
                    taint_path: None,
                    remediation: Some(format!(
                        "Pin '{}' to an exact version (e.g., {}==x.y.z) to prevent \
                         supply chain attacks via malicious updates.",
                        dep.name, dep.name
                    )),
                    cwe_id: Some("CWE-1104".into()),
                });
            }
        }

        findings
    }
}

fn is_exact_python_pin(suffix: &str) -> bool {
    let mut suffix = suffix.trim_start();
    if suffix.starts_with('[') {
        let Some((_, specifiers)) = suffix.split_once(']') else {
            return false;
        };
        suffix = specifiers.trim_start();
    }

    // A direct reference specifies an artifact rather than an exact package version.
    if suffix.starts_with('@') {
        return false;
    }

    let specifiers = suffix
        .split_once(';')
        .map_or(suffix, |(version, _)| version);
    let specifiers = specifiers.trim();
    let specifiers = specifiers
        .strip_prefix('(')
        .and_then(|version| version.strip_suffix(')'))
        .unwrap_or(specifiers);
    specifiers.split(',').any(|specifier| {
        let Some(version) = specifier.trim_start().strip_prefix("==") else {
            return false;
        };
        let version = version.strip_prefix('=').unwrap_or(version).trim();
        !version.is_empty()
            && version
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '+' | '!'))
    })
}

#[cfg(test)]
mod tests {
    use super::super::test_helpers::target_with_deps as make_target;
    use super::*;
    use crate::ir::dependency_surface::*;

    #[test]
    fn flags_unpinned_dep() {
        let target = make_target(vec![Dependency {
            name: "requests".into(),
            version_constraint: Some(">=2.28".into()),
            locked_version: None,
            locked_hash: None,
            registry: "pypi".into(),
            is_dev: false,
            location: None,
        }]);
        let findings = UnpinnedDepsDetector.run(&target);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn passes_pinned_dep() {
        let target = make_target(vec![Dependency {
            name: "requests".into(),
            version_constraint: Some("2.31.0".into()),
            locked_version: None,
            locked_hash: None,
            registry: "pypi".into(),
            is_dev: false,
            location: None,
        }]);
        let findings = UnpinnedDepsDetector.run(&target);
        assert!(findings.is_empty());
    }

    #[test]
    fn flags_no_version() {
        let target = make_target(vec![Dependency {
            name: "flask".into(),
            version_constraint: None,
            locked_version: None,
            locked_hash: None,
            registry: "pypi".into(),
            is_dev: false,
            location: None,
        }]);
        let findings = UnpinnedDepsDetector.run(&target);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn flags_caret_range() {
        let target = make_target(vec![Dependency {
            name: "express".into(),
            version_constraint: Some("^4.18.0".into()),
            locked_version: None,
            locked_hash: None,
            registry: "npm".into(),
            is_dev: false,
            location: None,
        }]);
        let findings = UnpinnedDepsDetector.run(&target);
        assert_eq!(findings.len(), 1);
    }
}
