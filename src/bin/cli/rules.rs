use std::path::PathBuf;

use agentshield::rules::{RuleEngine, RuleMetadata};
use serde::Serialize;

#[derive(Serialize)]
struct RuleMetadataJson<'a> {
    #[serde(flatten)]
    rule: &'a RuleMetadata,
    autofixable: bool,
}

pub(super) fn cmd_list_rules(
    format_str: String,
    rules_dir: Option<PathBuf>,
) -> Result<i32, agentshield::error::ShieldError> {
    let mut engine = RuleEngine::new();
    if let Some(ref dir) = rules_dir {
        engine.load_custom_rules_from_strict(dir)?;
    }
    let rules = engine.list_scanner_rules();

    match format_str.as_str() {
        "json" => {
            let enriched: Vec<RuleMetadataJson<'_>> = rules
                .iter()
                .map(|rule| RuleMetadataJson {
                    rule,
                    autofixable: rule.is_autofixable(),
                })
                .collect();
            let json = serde_json::to_string_pretty(&enriched)?;
            println!("{}", json);
        }
        _ => {
            println!(
                "{:<12} {:<28} {:<10} {:<8} {:<7} CATEGORY",
                "ID", "NAME", "SEVERITY", "CWE", "OWASP"
            );
            println!("{}", "-".repeat(88));
            for rule in &rules {
                println!(
                    "{:<12} {:<28} {:<10} {:<8} {:<7} {}",
                    rule.id,
                    rule.name,
                    rule.default_severity.to_string(),
                    rule.cwe_id.as_deref().unwrap_or("-"),
                    rule.owasp_mcp.map(|c| c.code()).unwrap_or("-"),
                    rule.attack_category,
                );
            }
        }
    }

    Ok(0)
}
