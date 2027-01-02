//! Shared bounded-queue JSONL audit writer for runtime guard transports
//! (stdio and HTTP/SSE).
//!
//! A single background thread serializes writes and reopens by path per record
//! (so log rotation is followed safely). Both entry count (`256`) and
//! aggregate queued bytes (`1 MiB`) are strictly capped. When disk I/O is
//! healthy, callers observe completion within `wait_timeout`; once a write
//! stalls beyond `wait_timeout`, subsequent callers enqueue non-blockingly
//! with zero wait while the writer thread owns asynchronous failure/recovery
//! accounting. The core queue is 100% Tokio-free (stdlib `mpsc` + `Condvar`)
//! and offers an optional non-blocking async wait adapter under the `runtime`
//! feature so Tokio worker threads never block.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::Duration;

pub(crate) const AUDIT_QUEUE_CAPACITY: usize = 256;
pub(crate) const AUDIT_QUEUE_MAX_BYTES: usize = 1024 * 1024;
pub(crate) const AUDIT_WRITE_WAIT_TIMEOUT: Duration = Duration::from_millis(50);
const AUDIT_DROP_DRAIN_TIMEOUT: Duration = Duration::from_millis(200);

/// Serialize each complete record and reopen by path to follow log rotation.
#[allow(dead_code)]
pub(crate) fn append_record(path: &Path, lock: &Mutex<()>, line: &str) -> io::Result<()> {
    let _guard = lock.lock().unwrap_or_else(|err| err.into_inner());
    append_record_unlocked(path, line)
}

pub(crate) fn append_record_unlocked(path: &Path, line: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(format!("{line}\n").as_bytes())
}

/// Result of submitting an audit line to [`BoundedAuditWriter`].
#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
pub(crate) enum AuditSubmitOutcome {
    /// The write outcome (or timeout/rejection) was already applied in strict
    /// completion order under [`BoundedAuditWriter`]'s state lock; the caller
    /// must not mutate outage/failure counters again.
    AccountedOnWriter,
    /// The caller must report `io::Result<()>` to its outcome handler (used
    /// when no writer-level outcome reporter was attached).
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

enum CompletionTx {
    Sync(mpsc::SyncSender<io::Result<()>>),
    #[cfg(feature = "runtime")]
    Async(tokio::sync::oneshot::Sender<io::Result<()>>),
}

impl CompletionTx {
    fn send(self, result: io::Result<()>) -> bool {
        match self {
            Self::Sync(tx) => tx.send(result).is_ok(),
            #[cfg(feature = "runtime")]
            Self::Async(tx) => tx.send(result).is_ok(),
        }
    }
}

struct AuditWriteJob {
    line: String,
    done: Option<CompletionTx>,
    _bytes_guard: QueuedBytesGuard,
}

type OutcomeReporter = Arc<dyn Fn(io::Result<()>) + Send + Sync>;

/// Tokio-free bounded-queue background writer for JSONL audit logs.
pub(crate) struct BoundedAuditWriter {
    sender: Mutex<Option<mpsc::SyncSender<AuditWriteJob>>>,
    writer_done: Arc<(Mutex<bool>, Condvar)>,
    state_lock: Arc<Mutex<()>>,
    reporter: Option<OutcomeReporter>,
    queued_bytes: Arc<AtomicUsize>,
    max_bytes: usize,
    wait_timeout: Duration,
    writer_stalled: Arc<AtomicBool>,
}

impl BoundedAuditWriter {
    pub(crate) fn for_path(
        thread_name: &str,
        path: PathBuf,
        reporter: Option<OutcomeReporter>,
    ) -> Self {
        Self::with_writer_and_budget(
            thread_name,
            AUDIT_WRITE_WAIT_TIMEOUT,
            AUDIT_QUEUE_MAX_BYTES,
            reporter,
            move |line| append_record_unlocked(&path, line),
        )
    }

    pub(crate) fn with_writer_and_budget<F>(
        thread_name: &str,
        wait_timeout: Duration,
        max_bytes: usize,
        reporter: Option<OutcomeReporter>,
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
        let writer_reporter = reporter.clone();

        let spawned = std::thread::Builder::new()
            .name(thread_name.to_string())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    let result = writer(&job.line);
                    let succeeded = result.is_ok();
                    let _state = writer_state_lock.lock().unwrap_or_else(|p| p.into_inner());
                    let caller_received = if let Some(ref report) = writer_reporter {
                        report(result);
                        job.done.is_some_and(|done| done.send(Ok(())))
                    } else {
                        job.done.is_some_and(|done| done.send(result))
                    };
                    if succeeded {
                        stalled_flag.store(false, Ordering::Release);
                    } else if !caller_received {
                        // Timed-out or async job failed: keep stalled until a real write succeeds.
                        stalled_flag.store(true, Ordering::Release);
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
            reporter,
            queued_bytes,
            max_bytes,
            wait_timeout,
            writer_stalled,
        }
    }

    fn report_error(&self, err: io::Error) -> AuditSubmitOutcome {
        if let Some(ref report) = self.reporter {
            let _state = self.state_lock.lock().unwrap_or_else(|p| p.into_inner());
            report(Err(err));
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

    fn try_submit(
        &self,
        line: String,
        done: Option<CompletionTx>,
        bytes_guard: QueuedBytesGuard,
    ) -> Result<(), AuditSubmitOutcome> {
        let send_result = {
            let guard = self
                .sender
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match guard.as_ref() {
                Some(sender) => sender.try_send(AuditWriteJob {
                    line,
                    done,
                    _bytes_guard: bytes_guard,
                }),
                None => {
                    drop(bytes_guard);
                    return Err(self.report_error(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "audit writer channel closed",
                    )));
                }
            }
        };
        match send_result {
            Ok(()) => Ok(()),
            Err(mpsc::TrySendError::Full(_)) => Err(self.report_error(io::Error::new(
                io::ErrorKind::WouldBlock,
                "audit queue full; dropping record so forwarding continues",
            ))),
            Err(mpsc::TrySendError::Disconnected(_)) => Err(self.report_error(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "audit writer channel closed",
            ))),
        }
    }

    fn finish_completed(&self, result: io::Result<()>) -> AuditSubmitOutcome {
        if self.reporter.is_some() {
            AuditSubmitOutcome::AccountedOnWriter
        } else {
            AuditSubmitOutcome::Completed(result)
        }
    }

    /// Synchronously enqueue a line and wait up to `wait_timeout` when healthy
    /// (zero-wait enqueue while stalled). 100% Tokio-free.
    pub(crate) fn enqueue_and_wait_sync(&self, line: String) -> AuditSubmitOutcome {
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
            let (tx, rx) = mpsc::sync_channel(1);
            (Some(CompletionTx::Sync(tx)), Some(rx))
        };

        if let Err(outcome) = self.try_submit(line, tx_opt, bytes_guard) {
            return outcome;
        }

        let Some(rx) = rx_opt else {
            return AuditSubmitOutcome::QueuedWhileStalled;
        };

        match rx.recv_timeout(self.wait_timeout) {
            Ok(result) => self.finish_completed(result),
            Err(mpsc::RecvTimeoutError::Disconnected) => self.report_error(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "audit writer thread terminated",
            )),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _state = self.state_lock.lock().unwrap_or_else(|p| p.into_inner());
                match rx.try_recv() {
                    Ok(result) => self.finish_completed(result),
                    Err(mpsc::TryRecvError::Empty) => {
                        self.writer_stalled.store(true, Ordering::Release);
                        drop(rx);
                        let err = io::Error::new(
                            io::ErrorKind::TimedOut,
                            "audit write timed out; forwarding continues",
                        );
                        if let Some(ref report) = self.reporter {
                            report(Err(err));
                            AuditSubmitOutcome::AccountedOnWriter
                        } else {
                            AuditSubmitOutcome::Completed(Err(err))
                        }
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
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

    /// Async-friendly bounded wait over the same Tokio-free queue thread, so
    /// Tokio worker threads never block on disk I/O.
    #[cfg(feature = "runtime")]
    pub(crate) async fn enqueue_and_wait_async(&self, line: String) -> AuditSubmitOutcome {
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
            (Some(CompletionTx::Async(tx)), Some(rx))
        };

        if let Err(outcome) = self.try_submit(line, tx_opt, bytes_guard) {
            return outcome;
        }

        let Some(mut rx) = rx_opt else {
            return AuditSubmitOutcome::QueuedWhileStalled;
        };

        match tokio::time::timeout(self.wait_timeout, &mut rx).await {
            Ok(Ok(result)) => self.finish_completed(result),
            Ok(Err(_)) => self.report_error(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "audit writer thread terminated",
            )),
            Err(_) => {
                let _state = self.state_lock.lock().unwrap_or_else(|p| p.into_inner());
                match rx.try_recv() {
                    Ok(result) => self.finish_completed(result),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                        self.writer_stalled.store(true, Ordering::Release);
                        drop(rx);
                        let err = io::Error::new(
                            io::ErrorKind::TimedOut,
                            "audit write timed out; forwarding continues",
                        );
                        if let Some(ref report) = self.reporter {
                            report(Err(err));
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
}

impl Drop for BoundedAuditWriter {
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

struct AuditSinkState {
    path: PathBuf,
    degraded: AtomicBool,
    write_failures: AtomicU64,
}

impl AuditSinkState {
    fn note_outcome(&self, result: io::Result<()>) -> Option<String> {
        match result {
            Ok(()) => self.degraded.swap(false, Ordering::Relaxed).then(|| {
                format!(
                    "agentshield: audit log {} is writable again",
                    self.path.display()
                )
            }),
            Err(err) => {
                self.write_failures.fetch_add(1, Ordering::Relaxed);
                (!self.degraded.swap(true, Ordering::Relaxed)).then(|| {
                    format!(
                        "agentshield: warning: cannot write audit log {}: {err}; \
                         requests are still served and further failures are not repeated until it recovers",
                        self.path.display()
                    )
                })
            }
        }
    }
}

/// Outage-deduplicating, bounded-queue JSONL audit sink for synchronous
/// runtime guard transports (stdio).
pub(crate) struct AuditSink {
    #[cfg(test)]
    state: Arc<AuditSinkState>,
    writer: BoundedAuditWriter,
}

impl AuditSink {
    pub(crate) fn new(path: PathBuf) -> Self {
        let state = Arc::new(AuditSinkState {
            path: path.clone(),
            degraded: AtomicBool::new(false),
            write_failures: AtomicU64::new(0),
        });
        let reporter_state = Arc::clone(&state);
        let reporter: OutcomeReporter = Arc::new(move |result| {
            if let Some(msg) = reporter_state.note_outcome(result) {
                eprintln!("{msg}");
            }
        });
        let writer = BoundedAuditWriter::for_path("agentshield-stdio-audit", path, Some(reporter));
        Self {
            #[cfg(test)]
            state,
            writer,
        }
    }

    pub(crate) fn write_json_line(&self, line: &str) {
        let _ = self.writer.enqueue_and_wait_sync(line.to_string());
    }

    #[cfg(test)]
    fn note_outcome(&self, result: io::Result<()>) -> Option<String> {
        self.state.note_outcome(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_sink_appends_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stdio-audit.jsonl");
        let sink = AuditSink::new(path.clone());

        sink.write_json_line(r#"{"decision":"allowed"}"#);
        sink.write_json_line(r#"{"decision":"blocked"}"#);

        let lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(sink.state.write_failures.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn audit_sink_follows_rotation_deletion_and_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let old = dir.path().join("old");
        let sink = AuditSink::new(path.clone());
        sink.write_json_line("1");
        std::fs::rename(&path, &old).unwrap();
        std::fs::write(&path, "").unwrap();
        sink.write_json_line("2");
        assert_eq!(std::fs::read_to_string(old).unwrap(), "1\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "2\n");
        std::fs::remove_file(&path).unwrap();
        sink.write_json_line("3");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "3\n");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        sink.write_json_line("4");
        assert!(sink.state.degraded.load(Ordering::Relaxed));
        std::fs::remove_dir(&path).unwrap();
        sink.write_json_line("5");
        assert!(!sink.state.degraded.load(Ordering::Relaxed));
        assert_eq!(std::fs::read_to_string(path).unwrap(), "5\n");
    }

    #[test]
    fn audit_sink_deduplicates_outage_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let sink = AuditSink::new(dir.path().join("missing").join("audit.jsonl"));

        assert!(sink.note_outcome(Err(io::Error::other("enoent"))).is_some());
        assert!(sink.note_outcome(Err(io::Error::other("enoent"))).is_none());
        assert_eq!(sink.state.write_failures.load(Ordering::Relaxed), 2);
        assert!(sink.note_outcome(Ok(())).is_some());
        assert!(sink.note_outcome(Ok(())).is_none());
    }

    #[test]
    fn bounded_audit_writer_enforces_byte_budget_and_stalled_zero_wait() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let writer_gate = Arc::clone(&gate);
        let writer = BoundedAuditWriter::with_writer_and_budget(
            "test-sync-audit",
            Duration::from_millis(15),
            64,
            None,
            move |_| {
                let (lock, cvar) = &*writer_gate;
                let guard = lock.lock().unwrap();
                drop(cvar.wait_while(guard, |open| !*open).unwrap());
                Ok(())
            },
        );

        // First write times out and flips writer into stalled mode.
        assert!(matches!(
            writer.enqueue_and_wait_sync("12345678901234567890".into()),
            AuditSubmitOutcome::Completed(Err(err)) if err.kind() == io::ErrorKind::TimedOut
        ));
        // Next small write enqueues with zero wait while stalled.
        assert!(matches!(
            writer.enqueue_and_wait_sync("small".into()),
            AuditSubmitOutcome::QueuedWhileStalled
        ));
        // Oversized record beyond 64-byte budget is rejected immediately.
        assert!(matches!(
            writer.enqueue_and_wait_sync("x".repeat(60)),
            AuditSubmitOutcome::Completed(Err(err)) if err.kind() == io::ErrorKind::WouldBlock
        ));

        // Release writer thread and verify clean drain & zero leaked bytes.
        {
            let (lock, cvar) = &*gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        assert!(writer.flush_and_close(Duration::from_millis(500)));
        assert_eq!(writer.queued_bytes(), 0);
    }
}
