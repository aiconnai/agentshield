//! Leaf autofix-support predicates with zero dependency on `crate::rules`,
//! keeping the module graph between `fix` and `rules` strictly acyclic.

use std::path::Path;

use once_cell::sync::Lazy;
use regex::Regex;

pub(super) static REQUIREMENT_RANGE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^([a-zA-Z0-9_.\-]+)\s*(>=|~=|>|\^)\s*([0-9a-zA-Z_.\-]+)(.*)$")
        .expect("valid dependency version range")
});
pub(super) static NPM_RANGE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^(\s*"([^"]+)"\s*:\s*)"([\^~>=]+([0-9a-zA-Z_.\-]+))"(.*)$"#)
        .expect("valid npm version range")
});
static NPM_EXACT_SEMVER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
        .expect("valid exact npm semver regex")
});

pub(super) fn is_exact_npm_semver(version: &str) -> bool {
    NPM_EXACT_SEMVER.is_match(version)
}

pub(super) fn is_requirements_file(file_name: &str) -> bool {
    file_name == "requirements.txt" || file_name.ends_with(".requirements.txt")
}

pub(super) fn valid_suffix(suffix: &str) -> bool {
    suffix.trim_start().starts_with(['#', ';']) || suffix.trim().is_empty()
}

pub(super) fn deserializer_replacement_for(
    description: &str,
) -> Option<(&'static str, &'static str)> {
    Some(match description {
        "yaml.load without SafeLoader" => ("yaml.load", "yaml.safe_load"),
        "Unsafe deserializer 'pickle.loads' found in source"
        | "Unsafe deserializer 'pickle.loads' found in dynamic execution" => {
            ("pickle.loads", "json.loads")
        }
        _ => return None,
    })
}

pub(super) fn dependency_supports(file: &str, description: &str) -> bool {
    if is_requirements_file(file) {
        let Some(spec) = description.strip_suffix(" on pypi") else {
            return false;
        };
        let (spec, op) = spec
            .strip_suffix(" (no version specified)")
            .map_or((spec, ">="), |s| (s, "~="));
        return REQUIREMENT_RANGE
            .captures(spec)
            .is_some_and(|c| &c[2] == op && valid_suffix(&c[4]));
    }
    file == "package.json"
        && description
            .strip_suffix(" on npm")
            .and_then(|s| s.split_once(' '))
            .is_some_and(|(name, range)| {
                NPM_RANGE
                    .captures(&format!(r#""{name}":"{range}""#))
                    .is_some_and(|c| {
                        &c[3] == range
                            && matches!(range.strip_suffix(&c[4]), Some("^" | "~" | ">="))
                            && is_exact_npm_semver(&c[4])
                    })
            })
}

pub(crate) fn supports_finding_spec(
    rule_id: &str,
    file: &Path,
    line: usize,
    evidence_desc: &str,
) -> bool {
    if line == 0 {
        return false;
    }
    match rule_id {
        "SHIELD-016" => {
            file.extension().is_some_and(|ext| ext == "py")
                && deserializer_replacement_for(evidence_desc).is_some()
        }
        "SHIELD-009" => file
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|file_name| dependency_supports(file_name, evidence_desc)),
        _ => false,
    }
}
