use once_cell::sync::Lazy;
use regex::Regex;
use std::path::Path;

use crate::parser::python::calls::{first_unclosed_paren, join_call_arguments};
use crate::parser::python::classify::split_top_level_args;
use crate::parser::python::defs::mask_strings_and_comments;
use crate::rules::Finding;

use super::{AppliedFix, FixOutput, replace_source_line, source_line};

static LOADER_ARG_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"Loader=[A-Za-z0-9_.]+").expect("valid regex"));

pub(super) fn replacement_for(description: &str) -> Option<(&'static str, &'static str)> {
    Some(match description {
        "yaml.load without SafeLoader" => ("yaml.load", "yaml.safe_load"),
        "Unsafe deserializer 'pickle.loads' found in source"
        | "Unsafe deserializer 'pickle.loads' found in dynamic execution" => {
            ("pickle.loads", "json.loads")
        }
        _ => return None,
    })
}

pub(super) fn fix_selected(
    content: &str,
    path: &Path,
    finding: &Finding,
    pending_import: &mut Option<(usize, &'static str)>,
) -> Option<FixOutput> {
    if path.extension()?.to_str()? != "py" {
        return None;
    }
    let line_number = finding.location.as_ref()?.line;
    let evidence = finding.evidence.first()?;
    let (offset, line) = source_line(content, line_number)?;
    if evidence
        .snippet
        .as_ref()
        .is_some_and(|snippet| snippet != line.trim())
    {
        return None;
    }
    let code = mask_strings_and_comments(content);
    let (_, code_line) = source_line(&code, line_number)?;
    let (function, replacement) = replacement_for(&evidence.description)?;
    let call = format!("{function}(");
    let code_start = unique_match(code_line, &call)?;
    if code_line[..code_start]
        .chars()
        .next_back()
        .is_some_and(|ch| ch == '.' || ch == '_' || ch.is_alphanumeric())
    {
        return None;
    }
    let start = unique_match(line, &call)?;
    let open = start + function.len();
    if first_unclosed_paren(&line[open..]).is_some() {
        return None;
    }
    let (arguments, _) = join_call_arguments(&[line], 0, open);
    let args = split_top_level_args(&arguments);
    let mut updated_line = line.to_owned();
    let description = match args.as_slice() {
        [data] if !data.trim().is_empty() && !data.trim_start().starts_with('*') => {
            updated_line.replace_range(start..open, replacement);
            format!("Replaced '{function}' with '{replacement}'")
        }
        [_, loader] if function == "yaml.load" => {
            let loader = loader.trim();
            let loader_arg = LOADER_ARG_RE.find(loader)?;
            if loader_arg.as_str() != loader {
                return None;
            }
            unique_match(code_line, loader)?;
            let loader_start = unique_match(line, loader)?;
            updated_line.replace_range(
                loader_start..loader_start + loader.len(),
                "Loader=yaml.SafeLoader",
            );
            "Set 'yaml.load' to use SafeLoader".into()
        }
        _ => return None,
    };
    let updated = replace_source_line(content, offset, line, &updated_line);
    if replacement == "json.loads" && !code.lines().any(|line| line.trim_end() == "import json") {
        let pickle_import = code
            .lines()
            .position(|line| line.trim_end() == "import pickle")?;
        let (import_offset, import_line) = source_line(content, pickle_import + 1)?;
        let after_import = import_offset + import_line.len();
        let import = if content[after_import..].starts_with("\r\n") {
            "import json\r\n"
        } else {
            "import json\n"
        };
        if import_offset > offset {
            return None;
        }
        *pending_import = Some((pickle_import + 1, import));
    }
    Some(FixOutput {
        content: updated,
        fixes: vec![AppliedFix {
            rule_id: "SHIELD-016".into(),
            description,
            line_number,
        }],
    })
}

fn unique_match(line: &str, pattern: &str) -> Option<usize> {
    let mut matches = line.match_indices(pattern);
    let (index, _) = matches.next()?;
    matches.next().is_none().then_some(index)
}

/// Fix unsafe deserializer patterns in Python source code (SHIELD-016).
pub fn fix_unsafe_deserializers(content: &str, path: &Path) -> Option<FixOutput> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if ext != "py" {
        return None;
    }

    let mut modified_lines = Vec::new();
    let mut fixes = Vec::new();
    let mut made_changes = false;

    let lines: Vec<&str> = content.lines().collect();

    for (line_idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();

        // 1. Rewrite yaml.load to yaml.safe_load or add SafeLoader
        if trimmed.contains("yaml.load(")
            && !trimmed.contains("yaml.safe_load(")
            && !trimmed.contains("SafeLoader")
            && !trimmed.contains("CSafeLoader")
            && !trimmed.starts_with('#')
        {
            let new_line = if line.contains("Loader=") {
                LOADER_ARG_RE
                    .replace(line, "Loader=yaml.SafeLoader")
                    .to_string()
            } else if line.contains("yaml.load(") {
                // If it's a simple yaml.load(data), replace with yaml.safe_load(data)
                line.replace("yaml.load(", "yaml.safe_load(")
            } else {
                line.to_string()
            };

            if new_line != *line {
                fixes.push(AppliedFix {
                    rule_id: "SHIELD-016".into(),
                    description: "Replaced unsafe 'yaml.load' with 'yaml.safe_load'".into(),
                    line_number: line_idx + 1,
                });
                modified_lines.push(new_line);
                made_changes = true;
                continue;
            }
        }

        // 2. Rewrite pickle.loads to json.loads
        if trimmed.contains("pickle.loads(") && !trimmed.starts_with('#') {
            let new_line = line.replace("pickle.loads(", "json.loads(");
            fixes.push(AppliedFix {
                rule_id: "SHIELD-016".into(),
                description: "Replaced insecure 'pickle.loads' with 'json.loads'".into(),
                line_number: line_idx + 1,
            });
            modified_lines.push(new_line);
            made_changes = true;
            continue;
        }

        modified_lines.push(line.to_string());
    }

    // Check if we need to update `import pickle` to `import json`
    if made_changes
        && content.contains("import pickle")
        && !modified_lines.join("\n").contains("pickle.")
    {
        for line in &mut modified_lines {
            if line.trim() == "import pickle" {
                *line = line.replace("import pickle", "import json");
            }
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
    fn test_fix_yaml_load_to_safe_load() {
        let code = "import yaml\ndata = yaml.load(user_input)\n";
        let res = fix_unsafe_deserializers(code, Path::new("server.py")).unwrap();
        assert_eq!(
            res.content,
            "import yaml\ndata = yaml.safe_load(user_input)\n"
        );
        assert_eq!(res.fixes.len(), 1);
        assert_eq!(res.fixes[0].rule_id, "SHIELD-016");
    }

    #[test]
    fn test_fix_pickle_loads_to_json_loads() {
        let code = "import pickle\ndata = pickle.loads(payload)\n";
        let res = fix_unsafe_deserializers(code, Path::new("loader.py")).unwrap();
        assert_eq!(res.content, "import json\ndata = json.loads(payload)\n");
        assert_eq!(res.fixes.len(), 1);
    }
}
