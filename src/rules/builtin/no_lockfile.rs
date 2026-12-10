use std::collections::{BTreeMap, BTreeSet};

use crate::ir::dependency_surface::LockfileInfo;
use crate::ir::{ScanTarget, SourceLocation};
use crate::rules::{
    AttackCategory, Confidence, Detector, Evidence, Finding, OwaspMcp, RuleMetadata, Severity,
};

pub(crate) const RULE_ID: &str = "SHIELD-012";

/// SHIELD-012: No Lockfile
///
/// Flags dependency ecosystems without a corresponding lockfile.
/// Without a lockfile, installations may resolve different dependencies.
pub struct NoLockfileDetector;

impl Detector for NoLockfileDetector {
    fn metadata(&self) -> RuleMetadata {
        RuleMetadata {
            id: RULE_ID.into(),
            name: "No Lockfile".into(),
            description: "Dependencies declared but no lockfile present".into(),
            default_severity: Severity::Low,
            attack_category: AttackCategory::SupplyChain,
            cwe_id: None,
            owasp_mcp: Some(OwaspMcp::SupplyChain),
        }
    }

    fn run(&self, target: &ScanTarget) -> Vec<Finding> {
        // The public IR records only the target's primary lockfile.
        let surface = &target.dependencies;
        if surface.lockfile.is_some() {
            return Vec::new();
        }
        let Some(first_dependency) = surface.dependencies.first() else {
            return Vec::new();
        };
        let registries = surface
            .dependencies
            .iter()
            .map(|dep| dep.registry.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();

        vec![missing_lockfile_finding(
            format!(
                "{} dependencies declared ({}) but no lockfile found",
                surface.dependencies.len(),
                registries.join(", ")
            ),
            first_dependency.location.as_ref(),
            "Expected lockfile (Pipfile.lock, poetry.lock, uv.lock, \
                         package-lock.json, yarn.lock, pnpm-lock.yaml) but none found",
            "Add a lockfile to pin exact dependency versions. \
             Use `pip freeze > requirements.txt` with hashes, \
             `poetry lock`, `uv lock`, or `npm install` to generate one.",
        )]
    }
}

impl NoLockfileDetector {
    pub(crate) fn run_with_lockfile(
        &self,
        target: &ScanTarget,
        additional_lock: Option<&LockfileInfo>,
    ) -> Vec<Finding> {
        let primary_lock = target.dependencies.lockfile.as_ref();
        let mut missing = BTreeMap::<&str, (usize, Option<&SourceLocation>)>::new();

        for dep in &target.dependencies.dependencies {
            let registry = dep.registry.as_str();
            if primary_lock
                .into_iter()
                .chain(additional_lock)
                .any(|lock| lock.format.registry() == registry)
            {
                continue;
            }
            let (count, location) = missing.entry(registry).or_default();
            *count += 1;
            *location = location.or(dep.location.as_ref());
        }

        missing
            .into_iter()
            .map(|(registry, (count, location))| {
                let (expected_locks, remediation) = match registry {
                    "pypi" => (
                        "Expected a Python lockfile (Pipfile.lock, poetry.lock, uv.lock)",
                        "Generate a Python lockfile with `pipenv lock`, `poetry lock`, or `uv lock`.",
                    ),
                    "npm" => (
                        "Expected an npm lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock)",
                        "Generate an npm lockfile with `npm install`, `pnpm install`, or `yarn install`.",
                    ),
                    _ => (
                        "Expected a lockfile for the declared dependency ecosystem",
                        "Generate a lockfile to pin exact dependency versions.",
                    ),
                };
                let subject = if count == 1 { "dependency" } else { "dependencies" };
                missing_lockfile_finding(
                    format!("{count} {subject} declared ({registry}) but no lockfile found"),
                    location,
                    expected_locks,
                    remediation,
                )
            })
            .collect()
    }
}

fn missing_lockfile_finding(
    message: String,
    first_dependency_location: Option<&SourceLocation>,
    expected_locks: &str,
    remediation: &str,
) -> Finding {
    let location = first_dependency_location.map(|loc| SourceLocation {
        file: loc.file.clone(),
        line: 1,
        column: 0,
        end_line: None,
        end_column: None,
    });

    Finding {
        rule_id: RULE_ID.into(),
        rule_name: "No Lockfile".into(),
        severity: Severity::Low,
        confidence: Confidence::High,
        attack_category: AttackCategory::SupplyChain,
        message,
        location: location.clone(),
        evidence: vec![Evidence {
            description: expected_locks.into(),
            location,
            snippet: None,
        }],
        taint_path: None,
        remediation: Some(remediation.into()),
        cwe_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_helpers::{empty_target, target_with_deps};
    use super::*;
    use crate::ir::dependency_surface::*;
    use std::path::PathBuf;

    #[test]
    fn flags_deps_without_lockfile() {
        let target = target_with_deps(vec![Dependency {
            name: "requests".into(),
            version_constraint: Some("2.31.0".into()),
            locked_version: None,
            locked_hash: None,
            registry: "pypi".into(),
            is_dev: false,
            location: None,
        }]);
        let findings = NoLockfileDetector.run(&target);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SHIELD-012");
    }

    #[test]
    fn passes_with_lockfile() {
        let mut target = target_with_deps(vec![Dependency {
            name: "requests".into(),
            version_constraint: Some("2.31.0".into()),
            locked_version: None,
            locked_hash: None,
            registry: "pypi".into(),
            is_dev: false,
            location: None,
        }]);
        target.dependencies.lockfile = Some(LockfileInfo {
            path: PathBuf::from("poetry.lock"),
            format: LockfileFormat::PoetryLock,
            all_pinned: true,
            all_hashed: false,
        });
        let findings = NoLockfileDetector.run(&target);
        assert!(findings.is_empty());
    }

    #[test]
    fn passes_no_deps() {
        let target = empty_target();
        let findings = NoLockfileDetector.run(&target);
        assert!(findings.is_empty());
    }
}
