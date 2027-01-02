use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use url::{Host, Url};

use crate::runtime::ProxyPolicy;

pub(crate) const MAX_HTTP_HEAD_BYTES: usize = 32 * 1024;
const MAX_TRACKED_SESSIONS: usize = 4096;

/// Telemetry metrics for the HTTP / SSE & Streamable HTTP proxy.
#[derive(Debug, Default, Serialize)]
pub struct ProxyMetrics {
    pub total_requests: u64,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub redacted_events: u64,
    pub active_sse_connections: u64,
    pub active_sessions: u64,
}

// Keep the public ProxyMetrics struct constructible with its existing fields.
#[derive(Serialize)]
pub(super) struct EndpointMetrics {
    #[serde(flatten)]
    proxy: ProxyMetrics,
    http_results_unchanged: u64,
    http_results_masked: u64,
    http_results_withheld: u64,
    audit_write_failures: u64,
    audit_degraded: bool,
}

pub(crate) struct AtomicMetrics {
    pub(super) http_results_unchanged: AtomicU64,
    pub(super) http_results_masked: AtomicU64,
    pub(super) http_results_withheld: AtomicU64,
    pub(crate) total_requests: AtomicU64,
    pub(crate) allowed_requests: AtomicU64,
    pub(crate) blocked_requests: AtomicU64,
    pub(crate) redacted_events: AtomicU64,
    pub(crate) active_sse_connections: AtomicU64,
    pub(crate) get_sse_slots: AtomicU64,
    pub(crate) post_sse_slots: AtomicU64,
    pub(crate) active_sessions: AtomicU64,
    /// Failed attempts to open or write the `--audit-log` file.
    pub(crate) audit_write_failures: AtomicU64,
    /// Whether the last audit-log write failed. Used to warn once per outage.
    pub(crate) audit_degraded: AtomicBool,
}

impl AtomicMetrics {
    pub(crate) fn new() -> Self {
        Self {
            http_results_unchanged: AtomicU64::new(0),
            http_results_masked: AtomicU64::new(0),
            http_results_withheld: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            allowed_requests: AtomicU64::new(0),
            blocked_requests: AtomicU64::new(0),
            redacted_events: AtomicU64::new(0),
            active_sse_connections: AtomicU64::new(0),
            get_sse_slots: AtomicU64::new(0),
            post_sse_slots: AtomicU64::new(0),
            active_sessions: AtomicU64::new(0),
            audit_write_failures: AtomicU64::new(0),
            audit_degraded: AtomicBool::new(false),
        }
    }

    pub(super) fn endpoint_snapshot(&self) -> EndpointMetrics {
        EndpointMetrics {
            proxy: self.snapshot(),
            http_results_unchanged: self.http_results_unchanged.load(Ordering::Relaxed),
            http_results_masked: self.http_results_masked.load(Ordering::Relaxed),
            http_results_withheld: self.http_results_withheld.load(Ordering::Relaxed),
            audit_write_failures: self.audit_write_failures.load(Ordering::Relaxed),
            audit_degraded: self.audit_degraded.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn snapshot(&self) -> ProxyMetrics {
        ProxyMetrics {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            allowed_requests: self.allowed_requests.load(Ordering::Relaxed),
            blocked_requests: self.blocked_requests.load(Ordering::Relaxed),
            redacted_events: self.redacted_events.load(Ordering::Relaxed),
            active_sse_connections: self.active_sse_connections.load(Ordering::Relaxed),
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
        }
    }
}

/// Bounded registry tracking active `Mcp-Session-Id` values observed from upstream servers.
pub(crate) struct SessionRegistry {
    sessions: Mutex<HashMap<String, Instant>>,
}

impl SessionRegistry {
    pub(crate) fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn register(&self, session_id: &str) -> usize {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        if !guard.contains_key(session_id) && guard.len() >= MAX_TRACKED_SESSIONS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, seen_at)| *seen_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(session_id.to_string(), now);
        guard.len()
    }

    pub(crate) fn remove(&self, session_id: &str) -> (bool, usize) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let removed = guard.remove(session_id).is_some();
        (removed, guard.len())
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, session_id: &str) -> bool {
        let guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.contains_key(session_id)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.len()
    }
}

/// Validate `Mcp-Session-Id` format per MCP Streamable HTTP spec (non-empty visible ASCII).
pub(crate) fn is_valid_session_id(val: &str) -> bool {
    !val.is_empty() && val.len() <= 256 && val.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn parsed_origin_key(raw: &str) -> Option<(String, String, u16)> {
    let url = Url::parse(raw.trim()).ok()?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (!url.path().is_empty() && url.path() != "/")
    {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    let port = url.port_or_known_default()?;
    Some((scheme, host, port))
}

/// Check whether a request `Origin` header is permitted (explicit allowlist or loopback).
pub(crate) fn is_origin_allowed(origin: &str, allowed_origins: &[String]) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return false;
    }

    let Some(req_key) = parsed_origin_key(trimmed) else {
        return false;
    };

    for allowed in allowed_origins {
        if let Some(allowed_key) = parsed_origin_key(allowed) {
            if allowed_key == req_key {
                return true;
            }
        } else if allowed.trim().eq_ignore_ascii_case(trimmed) {
            return true;
        }
    }

    let Ok(url) = Url::parse(trimmed) else {
        return false;
    };
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Audit event for blocked or allowed MCP HTTP requests.
#[derive(Debug, Serialize)]
pub struct HttpAuditEvent {
    pub timestamp: String,
    pub client_addr: String,
    pub method: String,
    pub path: String,
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// Configuration for running the MCP HTTP / SSE & Streamable HTTP proxy.
#[derive(Debug, Clone)]
pub struct HttpSseProxyConfig {
    pub listen_addr: SocketAddr,
    pub target_url: Url,
    pub policy: ProxyPolicy,
    pub audit_log: Option<PathBuf>,
    pub allowed_origins: Vec<String>,
}

const TARGET_ADDR_CACHE_TTL: Duration = Duration::from_secs(30);

/// Short-lived DNS cache for the fixed `--target` upstream host, avoiding a
/// blocking `getaddrinfo` call per request while invalidating immediately on
/// connect failure.
pub(crate) struct TargetAddrCache {
    cached: Mutex<Option<(Instant, Vec<SocketAddr>)>>,
}

impl TargetAddrCache {
    pub(crate) fn new() -> Self {
        Self {
            cached: Mutex::new(None),
        }
    }

    pub(crate) fn get(&self) -> Option<Vec<SocketAddr>> {
        let guard = self
            .cached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (stored_at, addrs) = guard.as_ref()?;
        (stored_at.elapsed() < TARGET_ADDR_CACHE_TTL).then(|| addrs.clone())
    }

    pub(crate) fn set(&self, addrs: Vec<SocketAddr>) {
        let mut guard = self
            .cached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some((Instant::now(), addrs));
    }

    pub(crate) fn invalidate(&self) {
        let mut guard = self
            .cached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = None;
    }
}

pub(crate) use crate::runtime::audit_sink::{
    AUDIT_WRITE_WAIT_TIMEOUT, AuditSubmitOutcome, BoundedAuditWriter,
};

/// Dedicated bounded-queue writer for HTTP `--audit-log`, delegating all queue,
/// byte-budget, stall, and drain mechanics to the shared [`BoundedAuditWriter`].
pub(crate) struct AuditFileHandle {
    inner: BoundedAuditWriter,
}

impl AuditFileHandle {
    pub(crate) fn new(path: PathBuf, metrics: Option<Arc<AtomicMetrics>>) -> Self {
        let reporter = metrics.map(|m| {
            let report_path = path.clone();
            Arc::new(move |result: io::Result<()>| {
                if let Some(msg) = super::forward::note_audit_outcome(&m, &report_path, result) {
                    eprintln!("{msg}");
                }
            }) as Arc<dyn Fn(io::Result<()>) + Send + Sync>
        });
        Self {
            inner: BoundedAuditWriter::for_path("agentshield-http-audit", path, reporter),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_writer_and_budget<F>(
        wait_timeout: Duration,
        max_bytes: usize,
        metrics_reporter: Option<(Arc<AtomicMetrics>, PathBuf)>,
        writer: F,
    ) -> Self
    where
        F: FnMut(&str) -> io::Result<()> + Send + 'static,
    {
        let reporter = metrics_reporter.map(|(metrics, path)| {
            Arc::new(move |result: io::Result<()>| {
                if let Some(msg) = super::forward::note_audit_outcome(&metrics, &path, result) {
                    eprintln!("{msg}");
                }
            }) as Arc<dyn Fn(io::Result<()>) + Send + Sync>
        });
        Self {
            inner: BoundedAuditWriter::with_writer_and_budget(
                "agentshield-http-audit",
                wait_timeout,
                max_bytes,
                reporter,
                writer,
            ),
        }
    }

    #[cfg(test)]
    pub(crate) fn queued_bytes(&self) -> usize {
        self.inner.queued_bytes()
    }

    /// Close the submission channel and wait up to `timeout` for the background
    /// writer thread to drain queued records and exit.
    #[cfg(test)]
    pub(crate) fn flush_and_close(&self, timeout: Duration) -> bool {
        self.inner.flush_and_close(timeout)
    }

    pub(crate) async fn enqueue_and_wait(&self, line: String) -> AuditSubmitOutcome {
        self.inner.enqueue_and_wait_async(line).await
    }
}
