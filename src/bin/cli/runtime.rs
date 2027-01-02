#[cfg(any(feature = "runtime-guard", feature = "runtime"))]
use std::path::PathBuf;

#[cfg(feature = "runtime-guard")]
use std::io::Read;

#[cfg(feature = "runtime-guard")]
use agentshield::runtime::{
    RuntimeEvent, RuntimeVerdict, evaluate_runtime_event, invalid_runtime_guard_input,
};

#[cfg(feature = "runtime")]
const PROXY_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

#[cfg(feature = "runtime-guard")]
const GUARD_STDIN_MAX_BYTES: usize = 1024 * 1024;

#[cfg(feature = "runtime-guard")]
const GUARD_BLOCK_EXIT: i32 = 3;

#[cfg(feature = "runtime-guard")]
fn validate_no_duplicate_json_keys(bytes: &[u8]) -> Result<(), &'static str> {
    use serde::de::{
        DeserializeSeed, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor,
    };
    use std::collections::HashSet;
    use std::fmt;

    const MAX_DEPTH: usize = 256;
    struct Seed(usize);
    impl<'de> DeserializeSeed<'de> for Seed {
        type Value = ();
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            if self.0 > MAX_DEPTH {
                return Err(DeError::custom("depth"));
            }
            deserializer.deserialize_any(V(self.0))
        }
    }
    struct V(usize);
    impl<'de> Visitor<'de> for V {
        type Value = ();
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("JSON value without duplicate keys")
        }
        fn visit_bool<E: DeError>(self, _: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E: DeError>(self, _: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E: DeError>(self, _: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E: DeError>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E: DeError>(self, _: &str) -> Result<(), E> {
            Ok(())
        }
        fn visit_string<E: DeError>(self, _: String) -> Result<(), E> {
            Ok(())
        }
        fn visit_none<E: DeError>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E: DeError>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while seq.next_element_seed(Seed(self.0 + 1))?.is_some() {}
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut seen = HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key) {
                    return Err(DeError::custom("duplicate key"));
                }
                map.next_value_seed(Seed(self.0 + 1))?;
            }
            Ok(())
        }
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    Seed(0)
        .deserialize(&mut de)
        .map_err(|err| match err.classify() {
            serde_json::error::Category::Eof => "truncated JSON runtime guard input",
            serde_json::error::Category::Io => "runtime guard JSON read failed",
            serde_json::error::Category::Syntax | serde_json::error::Category::Data => {
                "malformed JSON runtime guard input"
            }
        })?;
    de.end().map_err(|_| "malformed JSON runtime guard input")
}

#[cfg(feature = "runtime-guard")]
pub(super) fn cmd_guard(read_stdin: bool, strict_schema: bool) -> agentshield::error::Result<i32> {
    if !read_stdin {
        return emit_invalid_guard_input("unsupported runtime guard invocation", false);
    }

    let mut input = Vec::new();
    let read_result = std::io::stdin()
        .lock()
        .take((GUARD_STDIN_MAX_BYTES + 1) as u64)
        .read_to_end(&mut input);

    if read_result.is_err() {
        return emit_invalid_guard_input("runtime guard stdin read failed", true);
    }

    if input.len() > GUARD_STDIN_MAX_BYTES {
        return emit_invalid_guard_input("runtime guard stdin exceeds 1048576 byte limit", true);
    }

    let input = match String::from_utf8(input) {
        Ok(input) => input,
        Err(_) => return emit_invalid_guard_input("non-UTF-8 runtime guard input", true),
    };

    if let Err(reason) = validate_no_duplicate_json_keys(input.as_bytes()) {
        return emit_invalid_guard_input(reason, true);
    }

    let event: RuntimeEvent = if strict_schema {
        let value: serde_json::Value = match serde_json::from_str(&input) {
            Ok(value) => value,
            Err(err) => {
                let reason = match err.classify() {
                    serde_json::error::Category::Eof => "truncated JSON runtime guard input",
                    serde_json::error::Category::Syntax | serde_json::error::Category::Data => {
                        "malformed JSON runtime guard input"
                    }
                    serde_json::error::Category::Io => "runtime guard JSON read failed",
                };
                return emit_invalid_guard_input(reason, true);
            }
        };
        let Some(fields) = value.as_object() else {
            return emit_invalid_guard_input("runtime guard input must be a JSON object", true);
        };
        let schema = agentshield::runtime::runtime_event_schema_json();
        if fields
            .keys()
            .any(|field| schema["properties"].get(field).is_none())
        {
            return emit_invalid_guard_input("unknown field in runtime guard input", true);
        }
        // Value collapses duplicate fields. Deserialize the original input to reject them.
        match serde_json::from_str(&input) {
            Ok(event) => event,
            Err(_) => {
                return emit_invalid_guard_input("malformed JSON runtime guard input", true);
            }
        }
    } else {
        match serde_json::from_str(&input) {
            Ok(event) => event,
            Err(err) => {
                let reason = match err.classify() {
                    serde_json::error::Category::Eof => "truncated JSON runtime guard input",
                    serde_json::error::Category::Syntax | serde_json::error::Category::Data => {
                        "malformed JSON runtime guard input"
                    }
                    serde_json::error::Category::Io => "runtime guard JSON read failed",
                };
                return emit_invalid_guard_input(reason, true);
            }
        }
    };

    let result = evaluate_runtime_event(event);
    let verdict = result.verdict;
    if emit_guard_result(&result).is_err() {
        return Ok(GUARD_BLOCK_EXIT);
    }

    match verdict {
        RuntimeVerdict::Allow | RuntimeVerdict::Warn => Ok(0),
        RuntimeVerdict::Block => Ok(GUARD_BLOCK_EXIT),
    }
}

#[cfg(feature = "runtime-guard")]
pub(super) fn cmd_mcp_proxy(
    config_path: Option<PathBuf>,
    audit_log: Option<PathBuf>,
) -> agentshield::error::Result<i32> {
    let (policy, _) = load_proxy_policy(config_path)?;
    agentshield::runtime::mcp_proxy_stdio::run_line_mode_with_audit(
        &policy,
        GUARD_STDIN_MAX_BYTES,
        GUARD_BLOCK_EXIT,
        audit_log.as_deref(),
    )
    .map_err(agentshield::error::ShieldError::Io)
}

#[cfg(feature = "runtime-guard")]
pub(super) fn cmd_mcp_proxy_transport(
    config_path: Option<PathBuf>,
    server: Vec<String>,
    audit_log: Option<PathBuf>,
) -> agentshield::error::Result<i32> {
    let (policy, _) = load_proxy_policy(config_path)?;
    agentshield::runtime::mcp_proxy_stdio::run_cli_transport_with_audit(
        &policy,
        &server,
        GUARD_STDIN_MAX_BYTES,
        GUARD_BLOCK_EXIT,
        audit_log.as_deref(),
    )
    .map_err(agentshield::error::ShieldError::Io)
}

#[cfg(all(feature = "runtime-guard", feature = "runtime"))]
pub(super) fn cmd_guard_http_sse(
    listen: String,
    target: String,
    config_path: Option<PathBuf>,
    audit_log: Option<PathBuf>,
    allowed_origins: Vec<String>,
) -> agentshield::error::Result<i32> {
    use agentshield::runtime::mcp_proxy_http::{
        HttpSseProxyConfig, run_http_sse_proxy_with_response_redaction,
    };
    use std::net::ToSocketAddrs;
    use url::Url;

    let listen_addr = listen
        .to_socket_addrs()
        .map_err(agentshield::error::ShieldError::Io)?
        .next()
        .ok_or_else(|| {
            agentshield::error::ShieldError::Config(format!("Invalid listen address: {}", listen))
        })?;

    let target_url = Url::parse(&target).map_err(|e| {
        agentshield::error::ShieldError::Config(format!("Invalid target URL: {}", e))
    })?;

    let (policy, redact_tools) = load_proxy_policy(config_path)?;

    let config = HttpSseProxyConfig {
        listen_addr,
        target_url,
        policy,
        audit_log,
        allowed_origins,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(agentshield::error::ShieldError::Io)?;

    let result = rt.block_on(run_http_sse_proxy_with_response_redaction(
        config,
        redact_tools,
    ));
    rt.shutdown_timeout(PROXY_SHUTDOWN_TIMEOUT);
    result?;

    Ok(0)
}

#[cfg(feature = "runtime")]
pub(super) fn cmd_wrap(
    policy_path: PathBuf,
    override_policy_path: Option<PathBuf>,
    audit_log: Option<PathBuf>,
    command: Vec<String>,
) -> Result<i32, agentshield::error::ShieldError> {
    use std::sync::Arc;

    use agentshield::egress::policy::EgressPolicy;
    use agentshield::egress::proxy::{EgressProxy, apply_proxy_env};

    if command.is_empty() {
        return Err(agentshield::error::ShieldError::Internal(
            "No command provided to wrap".to_string(),
        ));
    }

    let base = EgressPolicy::load(&policy_path)?;

    let mut policy = if let Some(ref override_path) = override_policy_path {
        let operator = EgressPolicy::load(override_path).map_err(|e| {
            agentshield::error::ShieldError::Internal(format!(
                "Failed to load override policy '{}': {}",
                override_path.display(),
                e
            ))
        })?;
        eprintln!(
            "agentshield: applying operator override policy: {}",
            override_path.display()
        );
        base.merge_override(&operator)
    } else {
        base
    };

    if let Some(log_path) = audit_log {
        policy.audit.log_path = Some(log_path);
    }

    let proxy = Arc::new(EgressProxy::new(policy)?);

    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| agentshield::error::ShieldError::Internal(format!("tokio runtime: {}", e)))?;

    let result = rt.block_on(async {
        let (listener, addr) = proxy.bind().await?;

        let proxy_clone = Arc::clone(&proxy);
        let proxy_handle = tokio::spawn(async move {
            proxy_clone.run(listener).await;
        });

        let proxy_url = format!("http://{}", addr);

        eprintln!("agentshield: proxy listening on {}", addr);
        eprintln!("agentshield: wrapping command: {}", command.join(" "));

        // Proxy-aware clients are routed through the policy. This is not a
        // sandbox: a process that ignores these variables can still open
        // sockets directly.
        let mut child_command = std::process::Command::new(&command[0]);
        child_command.args(&command[1..]);
        apply_proxy_env(&mut child_command, &proxy_url);
        let mut child = child_command.spawn().map_err(|e| {
            agentshield::error::ShieldError::Internal(format!(
                "Failed to start command '{}': {}",
                command[0], e
            ))
        })?;

        let status = child.wait().map_err(|e| {
            agentshield::error::ShieldError::Internal(format!("Failed to wait for command: {}", e))
        })?;

        proxy_handle.abort();

        #[cfg(unix)]
        let exit_code = {
            use std::os::unix::process::ExitStatusExt;
            status
                .code()
                .unwrap_or_else(|| status.signal().map_or(1, |sig| 128 + sig))
        };
        #[cfg(not(unix))]
        let exit_code = status.code().unwrap_or(1);
        Ok::<i32, agentshield::error::ShieldError>(exit_code)
    });
    rt.shutdown_timeout(PROXY_SHUTDOWN_TIMEOUT);
    result
}

#[cfg(feature = "runtime-guard")]
fn load_proxy_policy(
    config_path: Option<PathBuf>,
) -> agentshield::error::Result<(agentshield::runtime::ProxyPolicy, Vec<String>)> {
    use agentshield::config::{Config, ProxyFailOn};
    use agentshield::runtime::{FailOn, ProxyPolicy};

    fn map_fail_on(value: ProxyFailOn) -> FailOn {
        match value {
            ProxyFailOn::Block => FailOn::Block,
            ProxyFailOn::Warn => FailOn::Warn,
            ProxyFailOn::Never => FailOn::Never,
        }
    }

    let config = if let Some(path) = config_path {
        Config::load_required(&path)?
    } else {
        let path = PathBuf::from(".agentshield.toml");
        Config::load_optional(&path)?.unwrap_or_else(|| {
            eprintln!(
                "agentshield: no {} found; using the default runtime proxy policy (fail_on = \"block\")",
                path.display()
            );
            Config::default()
        })
    };

    let proxy = config.runtime.proxy;
    let policy = ProxyPolicy {
        fail_on: map_fail_on(proxy.fail_on),
        tool_overrides: proxy
            .tool_overrides
            .into_iter()
            .map(|entry| (entry.name, map_fail_on(entry.fail_on)))
            .collect(),
    };
    Ok((policy, proxy.redact_http_response_tools))
}

#[cfg(feature = "runtime-guard")]
fn emit_guard_result(
    result: &agentshield::runtime::RuntimeGuardResult,
) -> Result<(), Box<dyn std::error::Error>> {
    let rendered = serde_json::to_string_pretty(result)?;
    use std::io::Write;
    writeln!(std::io::stdout(), "{rendered}")?;
    Ok(())
}

#[cfg(feature = "runtime-guard")]
fn emit_invalid_guard_input(reason: &str, redacted: bool) -> agentshield::error::Result<i32> {
    let result = invalid_runtime_guard_input(reason, redacted);
    let _ = emit_guard_result(&result);
    Ok(GUARD_BLOCK_EXIT)
}
