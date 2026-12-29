//! An outage-deduplicating JSONL audit log writer shared across
//! runtime guard transports (stdio and HTTP/SSE).

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Serialize each complete record and reopen by path to follow log rotation.
pub(crate) fn append_record(path: &Path, lock: &Mutex<()>, line: &str) -> io::Result<()> {
    let _guard = lock.lock().unwrap_or_else(|err| err.into_inner());
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(format!("{line}\n").as_bytes())
}

/// Outage-deduplicating JSONL audit sink for runtime guard transports.
pub(crate) struct AuditSink {
    path: PathBuf,
    lock: Mutex<()>,
    degraded: AtomicBool,
    write_failures: AtomicU64,
}

impl AuditSink {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
            degraded: AtomicBool::new(false),
            write_failures: AtomicU64::new(0),
        }
    }

    pub(crate) fn write_json_line(&self, line: &str) {
        let result = append_record(&self.path, &self.lock, line);
        if let Some(msg) = self.note_outcome(result) {
            eprintln!("{msg}");
        }
    }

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
        assert_eq!(sink.write_failures.load(Ordering::Relaxed), 0);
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
        assert!(sink.degraded.load(Ordering::Relaxed));
        std::fs::remove_dir(&path).unwrap();
        sink.write_json_line("5");
        assert!(!sink.degraded.load(Ordering::Relaxed));
        assert_eq!(std::fs::read_to_string(path).unwrap(), "5\n");
    }

    #[test]
    fn audit_sink_deduplicates_outage_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let sink = AuditSink::new(dir.path().join("missing").join("audit.jsonl"));

        assert!(sink.note_outcome(Err(io::Error::other("enoent"))).is_some());
        assert!(sink.note_outcome(Err(io::Error::other("enoent"))).is_none());
        assert_eq!(sink.write_failures.load(Ordering::Relaxed), 2);
        assert!(sink.note_outcome(Ok(())).is_some());
        assert!(sink.note_outcome(Ok(())).is_none());
    }
}
