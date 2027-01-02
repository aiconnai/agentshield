use std::path::Path;

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;

use crate::rules::Finding;

use super::{AppliedFix, FixOutput, replace_source_line, source_line};

static REQUIREMENT_RANGE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^([a-zA-Z0-9_.\-]+)\s*(>=|~=|>|\^)\s*([0-9a-zA-Z_.\-]+)(.*)$")
        .expect("valid dependency version range")
});
static NPM_RANGE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"^(\s*"([^"]+)"\s*:\s*)"([\^~>=]+([0-9a-zA-Z_.\-]+))"(.*)$"#)
        .expect("valid npm version range")
});
static NPM_EXACT_SEMVER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
        .expect("valid exact npm semver regex")
});

fn is_exact_npm_semver(version: &str) -> bool {
    NPM_EXACT_SEMVER.is_match(version)
}

fn is_requirements_file(file_name: &str) -> bool {
    file_name == "requirements.txt" || file_name.ends_with(".requirements.txt")
}

/// Fix unpinned dependency specifications in requirements.txt or package.json (SHIELD-009).
pub fn fix_unpinned_dependencies(content: &str, path: &Path) -> Option<FixOutput> {
    let file_name = path.file_name().and_then(|f| f.to_str()).unwrap_or("");

    if is_requirements_file(file_name) {
        fix_requirements_txt(content)
    } else if file_name == "package.json" {
        fix_package_json(content)
    } else {
        None
    }
}

pub(super) fn supports(file: &str, description: &str) -> bool {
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

fn valid_suffix(suffix: &str) -> bool {
    suffix.trim_start().starts_with(['#', ';']) || suffix.trim().is_empty()
}

pub(super) fn fix_selected(content: &str, path: &Path, finding: &Finding) -> Option<FixOutput> {
    let file_name = path.file_name()?.to_str()?;
    let line_number = finding.location.as_ref()?.line;
    let evidence = &finding.evidence.first()?.description;
    let (offset, line) = source_line(content, line_number)?;

    let (content, description) = if is_requirements_file(file_name) {
        let trimmed = line.trim_start();
        let captures = REQUIREMENT_RANGE.captures(trimmed)?;
        let (name, operator, version, suffix) =
            (&captures[1], &captures[2], &captures[3], &captures[4]);
        if !matches!(operator, ">=" | "~=") || !valid_suffix(suffix) {
            return None;
        }
        let expected = if operator == ">=" {
            let (_, constraint) = trimmed.split_once(">=")?;
            format!("{name} >={} on pypi", constraint.trim_end())
        } else {
            format!("{} (no version specified) on pypi", trimmed.trim_end())
        };
        if *evidence != expected {
            return None;
        }
        let indentation = &line[..line.len() - trimmed.len()];
        let replacement = format!("{indentation}{name}=={version}{suffix}");
        (
            replace_source_line(content, offset, line, &replacement),
            format!("Pinned '{name}' to exact version '=={version}'"),
        )
    } else if file_name == "package.json" {
        let captures = NPM_RANGE.captures(line)?;
        let (name, range, version) = (&captures[2], &captures[3], &captures[4]);
        let operator = range.strip_suffix(version)?;
        if !matches!(operator, "^" | "~" | ">=")
            || !is_exact_npm_semver(version)
            || *evidence != format!("{name} {range} on npm")
        {
            return None;
        }
        let replacement = format!("{}\"{version}\"{}", &captures[1], &captures[5]);
        let updated = replace_source_line(content, offset, line, &replacement);
        verify_npm_edit(content, &updated, name, range, version)?;
        (
            updated,
            format!("Pinned npm dependency '{name}' to exact version '{version}'"),
        )
    } else {
        return None;
    };

    Some(FixOutput {
        content,
        fixes: vec![AppliedFix {
            rule_id: "SHIELD-009".into(),
            description,
            line_number,
        }],
    })
}

// Locations provided by the manifest parser can point to another occurrence of
// a JSON key. Verify the change maps to one dependency in the parsed document.
fn verify_npm_edit(
    content: &str,
    updated: &str,
    name: &str,
    range: &str,
    version: &str,
) -> Option<()> {
    let mut expected: Value = serde_json::from_str(content).ok()?;
    let mut found = false;
    for section in ["dependencies", "devDependencies"] {
        if let Some(value) = expected
            .get_mut(section)
            .and_then(|deps| deps.get_mut(name))
        {
            if value.as_str() == Some(range) {
                if found {
                    return None;
                }
                *value = Value::String(version.into());
                found = true;
            }
        }
    }
    (found && serde_json::from_str::<Value>(updated).ok()? == expected).then_some(())
}

fn fix_requirements_txt(content: &str) -> Option<FixOutput> {
    let mut modified_lines = Vec::new();
    let mut fixes = Vec::new();
    let mut made_changes = false;

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            modified_lines.push(line.to_string());
            continue;
        }

        if let Some(caps) = REQUIREMENT_RANGE.captures(trimmed) {
            let pkg = &caps[1];
            let ver = &caps[3];
            let rest = &caps[4];

            let new_line = format!("{pkg}=={ver}{rest}");
            fixes.push(AppliedFix {
                rule_id: "SHIELD-009".into(),
                description: format!("Pinned '{pkg}' to exact version '=={ver}'"),
                line_number: line_idx + 1,
            });
            modified_lines.push(new_line);
            made_changes = true;
        } else {
            modified_lines.push(line.to_string());
        }
    }

    if !made_changes {
        return None;
    }

    let mut output = modified_lines.join("\n");
    if content.ends_with('\n') {
        output.push('\n');
    }

    Some(FixOutput {
        content: output,
        fixes,
    })
}

fn fix_package_json(content: &str) -> Option<FixOutput> {
    let mut modified_lines = Vec::new();
    let mut fixes = Vec::new();
    let mut made_changes = false;

    for (line_idx, line) in content.lines().enumerate() {
        if let Some(caps) = NPM_RANGE.captures(line)
            && is_exact_npm_semver(&caps[4])
        {
            let prefix = &caps[1];
            let ver = &caps[4];
            let suffix = &caps[5];

            let new_line = format!("{prefix}\"{ver}\"{suffix}");
            fixes.push(AppliedFix {
                rule_id: "SHIELD-009".into(),
                description: format!("Pinned npm dependency to exact version '{ver}'"),
                line_number: line_idx + 1,
            });
            modified_lines.push(new_line);
            made_changes = true;
        } else {
            modified_lines.push(line.to_string());
        }
    }

    if !made_changes {
        return None;
    }

    let mut output = modified_lines.join("\n");
    if content.ends_with('\n') {
        output.push('\n');
    }

    Some(FixOutput {
        content: output,
        fixes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fix_requirements_txt_unpinned() {
        let reqs = "requests>=2.31.0\nfastapi~=0.100.0\npytest==8.0.0\n";
        let res = fix_unpinned_dependencies(reqs, Path::new("requirements.txt")).unwrap();
        assert_eq!(
            res.content,
            "requests==2.31.0\nfastapi==0.100.0\npytest==8.0.0\n"
        );
        assert_eq!(res.fixes.len(), 2);
    }

    #[test]
    fn test_fix_package_json_unpinned() {
        let pkg = r#"{
  "dependencies": {
    "@modelcontextprotocol/sdk": "^1.0.0",
    "express": "~4.18.2"
  }
}"#;
        let res = fix_unpinned_dependencies(pkg, Path::new("package.json")).unwrap();
        assert!(
            res.content
                .contains("\"@modelcontextprotocol/sdk\": \"1.0.0\"")
        );
        assert!(res.content.contains("\"express\": \"4.18.2\""));
        assert_eq!(res.fixes.len(), 2);
    }
}
