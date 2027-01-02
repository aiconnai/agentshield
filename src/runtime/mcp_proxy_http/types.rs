use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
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

const AUDIT_QUEUE_CAPACITY: usize = 256;
pub(crate) const AUDIT_QUEUE_MAX_BYTES: usize = 1024 * 1024;
pub(crate) const AUDIT_WRITE_WAIT_TIMEOUT: Duration = Duration::from_millis(50);
const AUDIT_DROP_DRAIN_TIMEOUT: Duration = Duration::from_millis(200);

/// Result of submitting an audit line to [`AuditFileHandle`].
pub(crate) enum AuditSubmitOutcome {
    /// The write outcome (or timeout/rejection) was already applied in strict
    /// completion order under [`AuditFileHandle`]'s state lock; the caller
    /// must not mutate `audit_degraded` or `audit_write_failures` again.
    AccountedOnWriter,
    /// The caller must report `io::Result<()>` to `note_audit_outcome` (used
    /// when no writer-level `metrics_reporter` was attached or without a handle).
    Completed(io::Result<()>),
    /// The writer is currently stalled/degraded, so the record was queued
    /// without blocking forwarding; the background writer thread owns outcome
    /// accounting (failure count or genuine recovery) when this write finishes.
    QueuedWhileStalled,
}

struct QueuedBytesGuard {
    queued_bytes: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for QueuedBytesGuard {
    fn drop(&mut self) {
        self.queued_bytes.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

struct AuditWriteJob {
    line: String,
    done: Option<tokio::sync::oneshot::Sender<io::Result<()>>>,
    _bytes_guard: QueuedBytesGuard,
}

fn append_audit_record(path: &Path, line: &str) -> io::Result<()> {
    use std::io::Write;

    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(format!("{line}\n").as_bytes())
}

/// Dedicated bounded-queue writer for `--audit-log`, shared across HTTP
/// connections.
///
/// A single background thread serializes writes and reopens by path per record
/// (so log rotation is followed safely) without holding a mutex on Tokio worker
/// threads. Both entry count (`256`) and aggregate queued bytes (`1 MiB`) are
/// strictly capped. When disk I/O is healthy, callers observe completion within
/// milliseconds; once a write stalls beyond `wait_timeout`, subsequent callers
/// enqueue non-blockingly with zero wait (returning [`AuditSubmitOutcome::QueuedWhileStalled`],
/// never claiming premature recovery) while the writer thread accounts for
/// every asynchronous failure or genuine recovery. Dropping the last handle
/// closes the channel and drains healthy queued records within a bounded timeout.
pub(crate) struct AuditFileHandle {
    sender: Mutex<Option<mpsc::SyncSender<AuditWriteJob>>>,
    writer_done: Arc<(Mutex<bool>, Condvar)>,
    state_lock: Arc<Mutex<()>>,
    metrics_reporter: Option<(Arc<AtomicMetrics>, PathBuf)>,
    queued_bytes: Arc<AtomicUsize>,
    max_bytes: usize,
    wait_timeout: Duration,
    writer_stalled: Arc<AtomicBool>,
}

impl AuditFileHandle {
    pub(crate) fn new(path: PathBuf, metrics: Option<Arc<AtomicMetrics>>) -> Self {
        let write_path = path.clone();
        let reporter = metrics.map(|m| (m, path));
        Self::with_writer_and_budget(
            AUDIT_WRITE_WAIT_TIMEOUT,
            AUDIT_QUEUE_MAX_BYTES,
            reporter,
            move |line| append_audit_record(&write_path, line),
        )
    }

    pub(crate) fn with_writer_and_budget<F>(
        wait_timeout: Duration,
        max_bytes: usize,
        metrics_reporter: Option<(Arc<AtomicMetrics>, PathBuf)>,
        mut writer: F,
    ) -> Self
    where
        F: FnMut(&str) -> io::Result<()> + Send + 'static,
    {
        let (tx, rx) = mpsc::sync_channel::<AuditWriteJob>(AUDIT_QUEUE_CAPACITY);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let writer_stalled = Arc::new(AtomicBool::new(false));
        let writer_done = Arc::new((Mutex::new(false), Condvar::new()));
        let state_lock = Arc::new(Mutex::new(()));
        let stalled_flag = Arc::clone(&writer_stalled);
        let done_signal = Arc::clone(&writer_done);
        let writer_state_lock = Arc::clone(&state_lock);
        let writer_metrics = metrics_reporter.clone();

        let spawned = std::thread::Builder::new()
            .name("agentshield-http-audit".to_string())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    let result = writer(&job.line);
                    let succeeded = result.is_ok();
                    let _state = writer_state_lock.lock().unwrap_or_else(|p| p.into_inner());
                    if succeeded {
                        stalled_flag.store(false, Ordering::Release);
                    } else if job.done.as_ref().is_none_or(|d| d.is_closed()) {
                        // Timed-out or async job failed: keep stalled until a real write succeeds.
                        stalled_flag.store(true, Ordering::Release);
                    }
                    if let Some((ref metrics, ref path)) = writer_metrics {
                        if let Some(msg) = super::forward::note_audit_outcome(metrics, path, result)
                        {
                            eprintln!("{msg}");
                        }
                        if let Some(done) = job.done {
                            let _ = done.send(Ok(()));
                        }
                    } else if let Some(done) = job.done {
                        let _ = done.send(result);
                    }
                }
                let (lock, cvar) = &*done_signal;
                let mut finished = lock.lock().unwrap_or_else(|p| p.into_inner());
                *finished = true;
                cvar.notify_all();
            });
        if spawned.is_err() {
            let (lock, cvar) = &*writer_done;
            let mut finished = lock.lock().unwrap_or_else(|p| p.into_inner());
            *finished = true;
            cvar.notify_all();
        }
        Self {
            sender: Mutex::new(Some(tx)),
            writer_done,
            state_lock,
            metrics_reporter,
            queued_bytes,
            max_bytes,
            wait_timeout,
            writer_stalled,
        }
    }

    fn report_error(&self, err: io::Error) -> AuditSubmitOutcome {
        if let Some((ref metrics, ref path)) = self.metrics_reporter {
            let _state = self.state_lock.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(msg) = super::forward::note_audit_outcome(metrics, path, Err(err)) {
                eprintln!("{msg}");
            }
            AuditSubmitOutcome::AccountedOnWriter
        } else {
            AuditSubmitOutcome::Completed(Err(err))
        }
    }

    fn reserve_bytes(&self, bytes: usize) -> Option<QueuedBytesGuard> {
        let mut current = self.queued_bytes.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(bytes)?;
            if next > self.max_bytes {
                return None;
            }
            match self.queued_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(QueuedBytesGuard {
                        queued_bytes: Arc::clone(&self.queued_bytes),
                        bytes,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    /// Close the submission channel and wait up to `timeout` for the background
    /// writer thread to drain queued records and exit. Returns `true` if the
    /// writer finished within `timeout`, or `false` if I/O remained stalled.
    pub(crate) fn flush_and_close(&self, timeout: Duration) -> bool {
        let _ = self
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let (lock, cvar) = &*self.writer_done;
        let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        let (finished, _) = cvar
            .wait_timeout_while(guard, timeout, |done| !*done)
            .unwrap_or_else(|p| p.into_inner());
        *finished
    }

    pub(crate) async fn enqueue_and_wait(&self, line: String) -> AuditSubmitOutcome {
        let Some(bytes_guard) = self.reserve_bytes(line.len()) else {
            return self.report_error(io::Error::new(
                io::ErrorKind::WouldBlock,
                "audit byte budget exceeded; dropping record so forwarding continues",
            ));
        };

        let stalled = self.writer_stalled.load(Ordering::Acquire);
        let (tx_opt, rx_opt) = if stalled {
            (None, None)
        } else {
            let (tx, rx) = tokio::sync::oneshot::channel();
            (Some(tx), Some(rx))
        };

        let send_result = {
            let guard = self
                .sender
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.as_ref() {
                Some(sender) => sender.try_send(AuditWriteJob {
                    line,
                    done: tx_opt,
                    _bytes_guard: bytes_guard,
                }),
                None => {
                    drop(bytes_guard);
                    return self.report_error(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "audit writer channel closed",
                    ));
                }
            }
        };

        match send_result {
            Ok(()) => {
                let Some(mut rx) = rx_opt else {
                    // Writer is currently stalled; record is queued within
                    // byte/count bounds with zero forwarding delay, and the
                    // writer thread owns real failure/recovery accounting.
                    return AuditSubmitOutcome::QueuedWhileStalled;
                };
                match tokio::time::timeout(self.wait_timeout, &mut rx).await {
                    Ok(Ok(result)) => {
                        if self.metrics_reporter.is_some() {
                            AuditSubmitOutcome::AccountedOnWriter
                        } else {
                            AuditSubmitOutcome::Completed(result)
                        }
                    }
                    Ok(Err(_)) => self.report_error(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "audit writer thread terminated",
                    )),
                    Err(_) => {
                        let _state = self.state_lock.lock().unwrap_or_else(|p| p.into_inner());
                        match rx.try_recv() {
                            Ok(result) => {
                                if self.metrics_reporter.is_some() {
                                    AuditSubmitOutcome::AccountedOnWriter
                                } else {
                                    AuditSubmitOutcome::Completed(result)
                                }
                            }
                            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                                self.writer_stalled.store(true, Ordering::Release);
                                drop(rx);
                                let err = io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "audit write timed out; forwarding continues",
                                );
                                if let Some((ref metrics, ref path)) = self.metrics_reporter {
                                    if let Some(msg) =
                                        super::forward::note_audit_outcome(metrics, path, Err(err))
                                    {
                                        eprintln!("{msg}");
                                    }
                                    AuditSubmitOutcome::AccountedOnWriter
                                } else {
                                    AuditSubmitOutcome::Completed(Err(err))
                                }
                            }
                            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                                drop(_state);
                                self.report_error(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "audit writer thread terminated",
                                ))
                            }
                        }
                    }
                }
            }
            Err(mpsc::TrySendError::Full(_)) => self.report_error(io::Error::new(
                io::ErrorKind::WouldBlock,
                "audit queue full; dropping record so forwarding continues",
            )),
            Err(mpsc::TrySendError::Disconnected(_)) => self.report_error(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "audit writer channel closed",
            )),
        }
    }
}

impl Drop for AuditFileHandle {
    fn drop(&mut self) {
        let _ = self
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if !self.writer_stalled.load(Ordering::Acquire) {
            let _ = self.flush_and_close(AUDIT_DROP_DRAIN_TIMEOUT);
        }
    }
}
