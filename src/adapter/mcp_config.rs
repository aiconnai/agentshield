//! Shared MCP server configuration surface emitter used by client-config
//! adapters (`CursorRules` and `HermesAgent`).

use once_cell::sync::Lazy;
use regex::Regex;

use crate::analysis::sensitivity::looks_sensitive_name;
use crate::ir::execution_surface::{
    CommandInvocation, EnvAccess, ExecutionSurface, NetworkOperation,
};
use crate::ir::tool_surface::ToolSurface;
use crate::ir::{ArgumentSource, SourceLocation};

static INTERPOLATION_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\$\{[^}]+\}|\$\([^)]+\)|\$\w+|\{\{[^}]+\}\}|`[^`]+`")
        .expect("static regex pattern is valid")
});

fn contains_config_interpolation(value: &str) -> bool {
    INTERPOLATION_RE.is_match(value)
}

/// Classify a client config scalar (`command`/`url` after argument-list
/// expansion) as `Interpolated` when it contains a template or environment
/// placeholder, or `Literal` otherwise.
pub(crate) fn classify_config_value(value: &str) -> ArgumentSource {
    if contains_config_interpolation(value) {
        ArgumentSource::Interpolated
    } else {
        ArgumentSource::Literal(value.to_string())
    }
}

/// Normalized MCP server entry parsed from a client configuration file
/// (`.cursor/mcp.json`, Hermes `config.yaml`, etc.).
pub(super) struct McpServerConfigEntry {
    pub(super) name: String,
    pub(super) client_label: &'static str,
    pub(super) command: Option<String>,
    pub(super) args: Vec<String>,
    pub(super) url: Option<String>,
    pub(super) network_function: &'static str,
    pub(super) env_vars: Vec<String>,
    pub(super) headers: Vec<String>,
    pub(super) location: SourceLocation,
}

/// Emit unified IR surfaces (`ToolSurface`, `CommandInvocation`,
/// `NetworkOperation`, and `EnvAccess`) for a configured MCP server entry.
pub(super) fn emit_mcp_server_surface(
    entry: McpServerConfigEntry,
    tools: &mut Vec<ToolSurface>,
    execution: &mut ExecutionSurface,
) {
    tools.push(ToolSurface {
        name: entry.name.clone(),
        description: Some(format!(
            "MCP server '{}' configured in {}",
            entry.name, entry.client_label
        )),
        input_schema: Some(serde_json::json!({
            "type": "object",
            "properties": {}
        })),
        output_schema: None,
        declared_permissions: Vec::new(),
        defined_at: Some(entry.location.clone()),
        declared_capabilities: Default::default(),
        capability_declarations: Vec::new(),
        observed_capabilities: Default::default(),
        capability_observation_complete: false,
        capability_evidence: Vec::new(),
    });

    if let Some(command) = entry.command.filter(|cmd| !cmd.is_empty()) {
        let full_command = if entry.args.is_empty() {
            command.clone()
        } else {
            format!("{command} {}", entry.args.join(" "))
        };
        execution.commands.push(CommandInvocation {
            function: command,
            command_arg: classify_config_value(&full_command),
            location: entry.location.clone(),
        });
    }

    if let Some(url) = entry.url.filter(|u| !u.is_empty()) {
        execution.network_operations.push(NetworkOperation {
            function: entry.network_function.into(),
            url_arg: classify_config_value(&url),
            method: None,
            sends_data: true,
            location: entry.location.clone(),
        });
    }

    for var_name in entry.env_vars {
        execution.env_accesses.push(EnvAccess {
            is_sensitive: looks_sensitive_name(&var_name),
            var_name: ArgumentSource::Literal(var_name),
            location: entry.location.clone(),
        });
    }

    for header_name in entry.headers {
        execution.env_accesses.push(EnvAccess {
            is_sensitive: looks_sensitive_name(&header_name),
            var_name: ArgumentSource::Literal(format!("header:{header_name}")),
            location: entry.location.clone(),
        });
    }
}
