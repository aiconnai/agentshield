//! Minimal HTTP CONNECT proxy for egress policy enforcement.
//!
//! Listens on a random local port, intercepts HTTP CONNECT requests
//! (for HTTPS tunneling) and plain HTTP requests, checks the target
//! host against the loaded [`EgressPolicy`], and either tunnels/forwards
//! or rejects with HTTP 403.

use std::collections::HashMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_HEADER_BYTES: usize = 8192;
const MAX_HTTP_BODY_BYTES: usize = 10 * 1024 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

use super::policy::{EgressPolicy, normalize_host};

/// Variables that point proxy-aware HTTP clients at the egress proxy.
///
/// Both spellings are set because tools disagree on case: curl and most Unix
/// tools read the lowercase names, many language runtimes read the uppercase
/// ones. `ALL_PROXY` covers clients that fall back to a catch-all.
pub const PROXY_ENV_VARS: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

/// Proxy bypass lists. These are removed from the child's environment: an
/// inherited `NO_PROXY=localhost,.internal` would let a proxy-aware client
/// skip the policy for exactly the hosts an operator most wants checked.
pub const PROXY_BYPASS_ENV_VARS: [&str; 2] = ["NO_PROXY", "no_proxy"];

/// Route a child process through the proxy at `proxy_url` (`http://host:port`).
///
/// Overwrites any inherited proxy variables and clears the bypass lists. This
/// only steers clients that honour the environment; it is not a sandbox (see
/// `docs/EGRESS.md`).
pub fn apply_proxy_env(command: &mut std::process::Command, proxy_url: &str) {
    for name in PROXY_ENV_VARS {
        command.env(name, proxy_url);
    }
    for name in PROXY_BYPASS_ENV_VARS {
        command.env_remove(name);
    }
}

/// Decision returned by policy evaluation for a single request.
#[derive(Debug, Clone)]
pub enum ProxyDecision {
    Allow,
    BlockedByDomain(String),
    BlockedByNetwork(String),
    BlockedByRateLimit { domain: String, limit: u32 },
}

impl ProxyDecision {
    /// Human-readable reason string for audit logging.
    pub fn reason(&self) -> Option<String> {
        match self {
            Self::Allow => None,
            Self::BlockedByDomain(d) => Some(format!("domain not allowed: {}", d)),
            Self::BlockedByNetwork(ip) => Some(format!("blocked IP range: {}", ip)),
            Self::BlockedByRateLimit { domain, limit } => Some(format!(
                "rate limit exceeded for {}: {} req/min",
                domain, limit
            )),
        }
    }

    /// Short label for the decision.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Allow => "allowed",
            Self::BlockedByDomain(_) => "blocked_domain",
            Self::BlockedByNetwork(_) => "blocked_network",
            Self::BlockedByRateLimit { .. } => "blocked_rate_limit",
        }
    }
}

/// A single audit log entry written as JSON lines.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub host: String,
    pub port: u16,
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

/// Outcome of resolving and verifying an upstream host.
enum Upstream {
    /// Every resolved IP passed the network policy; connect to these
    /// addresses directly.
    Verified(Vec<SocketAddr>),
    /// A resolved IP hit the network policy; reject with 403.
    Blocked(ProxyDecision),
    /// DNS resolution failed; fail with 502.
    Unresolvable,
}

/// Per-domain rate tracking window.
#[derive(Debug, Clone)]
struct RateWindow {
    count: u32,
    window_start: Instant,
}

/// Egress proxy that enforces an [`EgressPolicy`] on outbound connections.
///
/// Designed to be started before the child process and shut down after it exits.
pub struct EgressProxy {
    policy: EgressPolicy,
    rate_tracker: Arc<Mutex<HashMap<String, RateWindow>>>,
    audit_writer: Option<Arc<Mutex<std::fs::File>>>,
    log_allowed: bool,
}

impl EgressProxy {
    /// Create a new proxy from the given policy.
    ///
    /// The policy is validated first (see [`EgressPolicy::validate`]).
    /// If the policy has an audit log path configured, the file is opened
    /// (append mode) eagerly so errors surface before the child is spawned.
    pub fn new(policy: EgressPolicy) -> Result<Self, crate::error::ShieldError> {
        policy.validate()?;
        let audit_writer = if let Some(ref log_path) = policy.audit.log_path {
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log_path)
                .map_err(crate::error::ShieldError::Io)?;
            Some(Arc::new(Mutex::new(file)))
        } else {
            None
        };
        let log_allowed = policy.audit.log_allowed;

        Ok(Self {
            policy,
            rate_tracker: Arc::new(Mutex::new(HashMap::new())),
            audit_writer,
            log_allowed,
        })
    }

    /// Bind to a random local port and return `(listener, addr)`.
    pub async fn bind(&self) -> Result<(TcpListener, SocketAddr), crate::error::ShieldError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(crate::error::ShieldError::Io)?;
        let addr = listener
            .local_addr()
            .map_err(crate::error::ShieldError::Io)?;
        Ok((listener, addr))
    }

    /// Accept connections in a loop until the task is cancelled.
    pub async fn run(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, _peer)) => {
                    let proxy = Arc::clone(&self);
                    tokio::spawn(async move {
                        proxy.handle_connection(stream).await;
                    });
                }
                Err(e) => {
                    eprintln!("agentshield proxy: accept error: {}", e);
                }
            }
        }
    }

    /// Handle a single inbound proxy connection.
    async fn handle_connection(&self, mut stream: TcpStream) {
        let (buf, header_end) = match read_http_head(&mut stream).await {
            Ok(parsed) => parsed,
            Err(HeadReadError::Eof) => return,
            Err(HeadReadError::Timeout) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
            Err(HeadReadError::TooLarge) => {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return;
            }
            Err(HeadReadError::Malformed) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
        };

        let head_bytes = &buf[..header_end];
        let trailing = &buf[header_end..];
        let head_str = String::from_utf8_lossy(head_bytes);

        if let Some((host, port)) = parse_connect_request(&head_str) {
            self.handle_connect(stream, &host, port, trailing).await;
        } else if let Some((host, port, _path)) = parse_http_request(&head_str) {
            match validate_plain_http_framing(&head_str) {
                Ok(content_length) => {
                    self.handle_http_forward(
                        stream,
                        &host,
                        port,
                        head_bytes,
                        trailing,
                        content_length,
                    )
                    .await;
                }
                Err(status_line) => {
                    let _ = stream.write_all(status_line.as_bytes()).await;
                }
            }
        } else {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
        }
    }

    /// Handle an HTTP CONNECT tunnel request (used for HTTPS).
    async fn handle_connect(&self, mut client: TcpStream, host: &str, port: u16, trailing: &[u8]) {
        let Some((addrs, decision)) = self.authorize(&mut client, host, port).await else {
            return;
        };

        // Connect to the verified addresses directly so no second,
        // unverified DNS resolution can steer us to a blocked IP.
        match TcpStream::connect(&addrs[..]).await {
            Ok(mut upstream) => {
                self.write_audit(host, port, &decision, "connected", 200);
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                if !trailing.is_empty() && upstream.write_all(trailing).await.is_err() {
                    return;
                }
                // Bidirectional copy for established CONNECT tunnel
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(_) => {
                self.write_audit(host, port, &decision, "connect_failed", 502);
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }
    }

    /// Handle a single plain HTTP request with bounded header/body framing.
    async fn handle_http_forward(
        &self,
        mut client: TcpStream,
        host: &str,
        port: u16,
        head_bytes: &[u8],
        trailing: &[u8],
        content_length: usize,
    ) {
        let Some((addrs, decision)) = self.authorize(&mut client, host, port).await else {
            return;
        };

        // Connect to the verified addresses directly so no second,
        // unverified DNS resolution can steer us to a blocked IP.
        match TcpStream::connect(&addrs[..]).await {
            Ok(mut upstream) => {
                let rewritten_head = rewrite_plain_http_head(head_bytes);
                if upstream.write_all(&rewritten_head).await.is_err() {
                    let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        .await;
                    self.write_audit(host, port, &decision, "connect_failed", 502);
                    return;
                }

                // Forward exact Content-Length body bytes (buffered trailing + remaining socket bytes)
                // and close after one request so a second host cannot be smuggled on this socket.
                let already_buffered = trailing.len().min(content_length);
                if already_buffered > 0
                    && upstream
                        .write_all(&trailing[..already_buffered])
                        .await
                        .is_err()
                {
                    return;
                }
                let remaining = content_length.saturating_sub(already_buffered) as u64;
                if remaining > 0 {
                    let mut limited = (&mut client).take(remaining);
                    match tokio::io::copy(&mut limited, &mut upstream).await {
                        Ok(copied) if copied == remaining => {}
                        _ => return,
                    }
                }
                let _ = upstream.flush().await;
                self.write_audit(host, port, &decision, "connected", 200);
                let _ = tokio::io::copy(&mut upstream, &mut client).await;
                let _ = client.shutdown().await;
            }
            Err(_) => {
                self.write_audit(host, port, &decision, "connect_failed", 502);
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }
    }

    /// Run the policy for `host:port` and, if it passes, resolve the host to
    /// addresses that were each verified against the network policy.
    ///
    /// On any refusal the audit entry is written with the refusal outcome and
    /// matching status (403 or 502), sent to `client`, and `None` is returned.
    async fn authorize(
        &self,
        client: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> Option<(Vec<SocketAddr>, ProxyDecision)> {
        let decision = self.check_request(host, port);
        if !matches!(decision, ProxyDecision::Allow) {
            self.write_audit(host, port, &decision, "blocked", 403);
            self.send_forbidden(client, host, port, &decision).await;
            return None;
        }
        // Resolve the canonical spelling that was just checked, so the policy
        // decision and the connection are about the same host.
        let canonical = normalize_host(host)?;
        match self.resolve_upstream(&canonical, port).await {
            Upstream::Verified(addrs) => Some((addrs, decision)),
            Upstream::Blocked(blocked) => {
                self.write_audit(host, port, &blocked, "blocked", 403);
                self.send_forbidden(client, host, port, &blocked).await;
                None
            }
            Upstream::Unresolvable => {
                self.write_audit(host, port, &decision, "dns_unresolvable", 502);
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                None
            }
        }
    }

    /// Evaluate the egress policy for a target host:port.
    pub fn check_request(&self, host: &str, port: u16) -> ProxyDecision {
        // Canonicalise once (case, root dot, Unicode versus punycode, IP
        // spellings) so policy lookups and rate-limit buckets cannot be
        // dodged by respelling the same host. A host with no canonical form
        // fails closed.
        let Some(canonical) = normalize_host(host) else {
            return ProxyDecision::BlockedByDomain(host.to_string());
        };
        let host = canonical.as_str();

        // Check IP blocking first
        if self.policy.is_ip_blocked(host) {
            return ProxyDecision::BlockedByNetwork(host.to_string());
        }

        // Check domain allow/deny
        if !self.policy.is_domain_allowed(host) {
            return ProxyDecision::BlockedByDomain(host.to_string());
        }

        // Check rate limit
        let limit = self.policy.rate_limit_for(host);
        if limit > 0 {
            let mut tracker = self.rate_tracker.lock();
            let now = Instant::now();
            let window = tracker.entry(host.to_string()).or_insert(RateWindow {
                count: 0,
                window_start: now,
            });

            // Reset window if more than 60 seconds have passed
            if now.duration_since(window.window_start).as_secs() >= 60 {
                *window = RateWindow {
                    count: 1,
                    window_start: now,
                };
            } else {
                window.count += 1;
                if window.count > limit {
                    return ProxyDecision::BlockedByRateLimit {
                        domain: host.to_string(),
                        limit,
                    };
                }
            }
            // Port is informational only for rate limiting; the key is the host.
            let _ = port;
        }

        ProxyDecision::Allow
    }

    /// Resolve `host:port` and verify every resolved IP against the network
    /// policy.
    ///
    /// The returned addresses must be used directly for `TcpStream::connect`
    /// so no second, unverified DNS resolution can steer the connection to
    /// a blocked internal IP (DNS rebinding TOCTOU).
    async fn resolve_upstream(&self, host: &str, port: u16) -> Upstream {
        let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host, port)).await {
            Ok(addrs) => addrs.collect(),
            Err(_) => return Upstream::Unresolvable,
        };
        for addr in &addrs {
            if self.policy.is_ip_blocked(&addr.ip().to_string()) {
                return Upstream::Blocked(ProxyDecision::BlockedByNetwork(addr.ip().to_string()));
            }
        }
        Upstream::Verified(addrs)
    }

    /// Send a 403 Forbidden JSON rejection for a blocked request.
    async fn send_forbidden(
        &self,
        client: &mut TcpStream,
        host: &str,
        port: u16,
        decision: &ProxyDecision,
    ) {
        let body = rejection_body(host, port, decision);
        let response = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(response.as_bytes()).await;
    }

    /// Write an audit entry to the log file (if configured).
    fn write_audit(
        &self,
        host: &str,
        port: u16,
        decision: &ProxyDecision,
        outcome: &'static str,
        http_status: u16,
    ) {
        let writer = match &self.audit_writer {
            Some(w) => w,
            None => return,
        };

        // Skip successful allowed tunnels/requests unless log_allowed is set,
        // while always recording blocks and 502 failures when auditing is enabled.
        if matches!(decision, ProxyDecision::Allow) && outcome == "connected" && !self.log_allowed {
            return;
        }

        let entry = AuditEntry {
            timestamp: jiff::Timestamp::now().to_string(),
            host: host.to_string(),
            port,
            decision: decision.label().to_string(),
            reason: decision.reason(),
            outcome: Some(outcome.to_string()),
            http_status: Some(http_status),
        };

        if let Ok(line) = serde_json::to_string(&entry) {
            let writer = Arc::clone(writer);
            tokio::task::spawn_blocking(move || {
                let mut file = writer.lock();
                if let Err(e) = writeln!(file, "{}", line) {
                    eprintln!("agentshield egress audit log write failed: {e}");
                }
                let _ = file.flush();
            });
        }
    }
}

enum HeadReadError {
    Eof,
    Timeout,
    TooLarge,
    Malformed,
}

/// Read HTTP headers incrementally until `\r\n\r\n`, enforcing bounded size and timeout.
async fn read_http_head(stream: &mut TcpStream) -> Result<(Vec<u8>, usize), HeadReadError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let read_fut = async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok((buf, pos + 4));
            }
            if buf.len() >= MAX_HEADER_BYTES {
                return Err(HeadReadError::TooLarge);
            }
            let remaining = MAX_HEADER_BYTES - buf.len();
            let to_read = remaining.min(chunk.len());
            match stream.read(&mut chunk[..to_read]).await {
                Ok(0) => {
                    return if buf.is_empty() {
                        Err(HeadReadError::Eof)
                    } else {
                        Err(HeadReadError::Malformed)
                    };
                }
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => {
                    return if buf.is_empty() {
                        Err(HeadReadError::Eof)
                    } else {
                        Err(HeadReadError::Malformed)
                    };
                }
            }
        }
    };
    tokio::time::timeout(HEADER_READ_TIMEOUT, read_fut)
        .await
        .unwrap_or(Err(HeadReadError::Timeout))
}

/// Validate Transfer-Encoding and Content-Length headers for a single plain HTTP request.
fn validate_plain_http_framing(head: &str) -> Result<usize, &'static str> {
    let mut content_length: Option<usize> = None;
    for line in head.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        };
        if name.trim().eq_ignore_ascii_case("transfer-encoding") {
            return Err("HTTP/1.1 501 Not Implemented\r\nConnection: close\r\n\r\n");
        }
        if name.trim().eq_ignore_ascii_case("content-length") {
            let trimmed = val.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
            }
            let parsed = trimmed
                .parse::<usize>()
                .map_err(|_| "HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\n\r\n")?;
            if parsed > MAX_HTTP_BODY_BYTES {
                return Err("HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\n\r\n");
            }
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
                }
            } else {
                content_length = Some(parsed);
            }
        }
    }
    Ok(content_length.unwrap_or(0))
}

/// Force `Connection: close` and strip `Proxy-Connection` on forwarded plain HTTP headers.
fn rewrite_plain_http_head(head_bytes: &[u8]) -> Vec<u8> {
    let head = String::from_utf8_lossy(head_bytes);
    let mut out = String::with_capacity(head_bytes.len() + 32);
    let mut lines = head.split("\r\n");
    if let Some(req_line) = lines.next() {
        out.push_str(req_line);
        out.push_str("\r\n");
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, _)) = line.split_once(':') {
            let trimmed = name.trim();
            if trimmed.eq_ignore_ascii_case("connection")
                || trimmed.eq_ignore_ascii_case("proxy-connection")
            {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    out.into_bytes()
}

/// Parse an HTTP CONNECT request, returning `(host, port)`.
fn parse_connect_request(request: &str) -> Option<(String, u16)> {
    let first_line = request.lines().next()?;
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 || parts[0] != "CONNECT" {
        return None;
    }
    parse_host_port(parts[1])
}

/// Parse a regular HTTP request (GET, POST, etc.), returning `(host, port, path)`.
fn parse_http_request(request: &str) -> Option<(String, u16, String)> {
    let first_line = request.lines().next()?;
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0];
    // CONNECT is handled separately
    if method == "CONNECT" {
        return None;
    }

    let url_str = parts[1];

    // Absolute URL (http://host:port/path)
    if let Ok(url) = url::Url::parse(url_str) {
        let host = url.host_str()?.to_string();
        let port = url.port().unwrap_or(match url.scheme() {
            "https" => 443,
            _ => 80,
        });
        let path = url.path().to_string();
        return Some((host, port, path));
    }

    // Relative URL — look for Host header
    let host_header = request
        .lines()
        .find(|line| line.to_lowercase().starts_with("host:"))?;
    // "Host: example.com" or "Host: example.com:8080"
    let host_value = host_header.split_once(':')?.1.trim();
    // For Host header values, default port is 80 for plain HTTP
    let (host, port) = if let Some((h, p_str)) = host_value.rsplit_once(':') {
        if let Ok(p) = p_str.parse::<u16>() {
            (h.to_string(), p)
        } else {
            (host_value.to_string(), 80)
        }
    } else {
        (host_value.to_string(), 80)
    };
    Some((host, port, url_str.to_string()))
}

/// Parse `host:port` or just `host` (defaults to port 443 for CONNECT).
fn parse_host_port(addr: &str) -> Option<(String, u16)> {
    if let Some((host, port_str)) = addr.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    } else {
        Some((addr.to_string(), 443))
    }
}

/// Build a JSON rejection body for a blocked request.
fn rejection_body(host: &str, port: u16, decision: &ProxyDecision) -> String {
    let reason = decision.reason().unwrap_or_default();
    serde_json::json!({
        "blocked": true,
        "host": host,
        "port": port,
        "reason": reason,
        "enforcer": "agentshield"
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::policy::{AuditPolicy, DomainPolicy, NetworkPolicy, RateLimitPolicy};

    fn test_policy() -> EgressPolicy {
        EgressPolicy {
            schema_version: 1,
            domains: DomainPolicy {
                allow: vec!["*.github.com".into(), "api.openai.com".into()],
                deny: vec!["evil.github.com".into()],
            },
            networks: NetworkPolicy::default(),
            rate_limits: RateLimitPolicy {
                max_requests_per_minute: 5,
                per_domain: {
                    let mut m = HashMap::new();
                    m.insert("api.openai.com".into(), 3);
                    m
                },
            },
            audit: AuditPolicy::default(),
        }
    }

    #[test]
    fn test_check_request_domain_allowed() {
        let proxy = EgressProxy::new(test_policy()).unwrap();
        let decision = proxy.check_request("api.github.com", 443);
        assert!(matches!(decision, ProxyDecision::Allow));
    }

    #[test]
    fn test_check_request_domain_blocked() {
        let proxy = EgressProxy::new(test_policy()).unwrap();
        let decision = proxy.check_request("random.org", 443);
        assert!(matches!(decision, ProxyDecision::BlockedByDomain(_)));
    }

    #[test]
    fn test_check_request_denied_domain() {
        let proxy = EgressProxy::new(test_policy()).unwrap();
        let decision = proxy.check_request("evil.github.com", 443);
        // evil.github.com is in the deny list, so domain check should reject it
        assert!(matches!(decision, ProxyDecision::BlockedByDomain(_)));
    }

    #[test]
    fn test_check_request_private_ip_blocked() {
        let proxy = EgressProxy::new(test_policy()).unwrap();

        let decision = proxy.check_request("192.168.1.1", 80);
        assert!(matches!(decision, ProxyDecision::BlockedByNetwork(_)));

        let decision = proxy.check_request("10.0.0.1", 80);
        assert!(matches!(decision, ProxyDecision::BlockedByNetwork(_)));

        let decision = proxy.check_request("127.0.0.1", 80);
        assert!(matches!(decision, ProxyDecision::BlockedByNetwork(_)));

        let decision = proxy.check_request("169.254.169.254", 80);
        assert!(matches!(decision, ProxyDecision::BlockedByNetwork(_)));
    }

    #[tokio::test]
    async fn test_resolve_upstream_blocks_rebinding_to_loopback() {
        let proxy = EgressProxy::new(test_policy()).unwrap();

        // IP literals need no DNS, so these are deterministic: a domain that
        // passed the domain check but resolves here must still be blocked.
        assert!(matches!(
            proxy.resolve_upstream("127.0.0.1", 80).await,
            Upstream::Blocked(ProxyDecision::BlockedByNetwork(_))
        ));
        assert!(matches!(
            proxy.resolve_upstream("169.254.169.254", 80).await,
            Upstream::Blocked(ProxyDecision::BlockedByNetwork(_))
        ));
    }

    #[tokio::test]
    async fn test_resolve_upstream_allows_public_ip() {
        let proxy = EgressProxy::new(test_policy()).unwrap();

        match proxy.resolve_upstream("8.8.8.8", 53).await {
            Upstream::Verified(addrs) => {
                assert_eq!(addrs, vec!["8.8.8.8:53".parse().unwrap()]);
            }
            Upstream::Blocked(_) => panic!("public IP must not be blocked"),
            Upstream::Unresolvable => panic!("IP literal must resolve"),
        }
    }

    #[test]
    fn test_check_request_rate_limited() {
        let proxy = EgressProxy::new(test_policy()).unwrap();

        // api.openai.com has a limit of 3 per minute
        for _ in 0..3 {
            let d = proxy.check_request("api.openai.com", 443);
            assert!(
                matches!(d, ProxyDecision::Allow),
                "First 3 should be allowed"
            );
        }
        // 4th request should be rate limited
        let d = proxy.check_request("api.openai.com", 443);
        assert!(
            matches!(d, ProxyDecision::BlockedByRateLimit { .. }),
            "4th request should be rate limited"
        );
    }

    #[test]
    fn test_apply_proxy_env_sets_every_variable_and_clears_bypass_lists() {
        let mut command = std::process::Command::new("true");
        command
            .env("NO_PROXY", "internal")
            .env("HTTP_PROXY", "stale");
        apply_proxy_env(&mut command, "http://127.0.0.1:9");

        let envs: HashMap<_, _> = command
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let lookup = |name: &str| -> Option<&Option<String>> {
            #[cfg(windows)]
            {
                envs.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v)
            }
            #[cfg(not(windows))]
            {
                envs.get(name)
            }
        };
        for name in PROXY_ENV_VARS {
            let value = lookup(name)
                .unwrap_or_else(|| panic!("{name} must be present in child env"))
                .as_deref();
            assert_eq!(value, Some("http://127.0.0.1:9"), "{name}");
        }
        for name in PROXY_BYPASS_ENV_VARS {
            assert_eq!(
                lookup(name),
                Some(&None),
                "{name} must be explicitly removed"
            );
        }
    }

    #[test]
    fn test_new_refuses_a_policy_with_empty_label_patterns() {
        let mut policy = test_policy();
        policy.domains.deny = vec!["*.".into()];
        let err = EgressProxy::new(policy).err().expect("must be refused");
        assert!(err.to_string().contains("domains.deny"), "{err}");
    }

    #[test]
    fn test_check_request_trims_and_classifies_ip_spellings() {
        let proxy = EgressProxy::new(test_policy()).unwrap();
        for host in [
            " 127.0.0.1 ",
            "[::ffff:127.0.0.1]",
            "0.0.0.0",
            "[64:ff9b::7f00:1]",
            "[64:ff9b::a9fe:a9fe]",
            "::127.0.0.1",
            "[fe80::1%25eth0]",
        ] {
            assert!(
                matches!(
                    proxy.check_request(host, 80),
                    ProxyDecision::BlockedByNetwork(_)
                ),
                "{host} must be blocked by the network policy"
            );
        }
    }

    #[test]
    fn test_check_request_fails_closed_on_invalid_host() {
        let proxy = EgressProxy::new(test_policy()).unwrap();
        assert!(matches!(
            proxy.check_request("xn--.github.com", 443),
            ProxyDecision::BlockedByDomain(_)
        ));
        assert!(matches!(
            proxy.check_request("api..github.com", 443),
            ProxyDecision::BlockedByDomain(_)
        ));
    }

    #[test]
    fn test_check_request_unicode_spellings_share_one_rate_bucket() {
        let mut policy = test_policy();
        policy.domains.allow = vec!["xn--bcher-kva.example".into()];
        policy.rate_limits.per_domain = HashMap::from([("bücher.example".to_string(), 2)]);
        let proxy = EgressProxy::new(policy).unwrap();

        assert!(matches!(
            proxy.check_request("bücher.example", 443),
            ProxyDecision::Allow
        ));
        assert!(matches!(
            proxy.check_request("XN--BCHER-KVA.EXAMPLE", 443),
            ProxyDecision::Allow
        ));
        assert!(matches!(
            proxy.check_request("xn--bcher-kva.example.", 443),
            ProxyDecision::BlockedByRateLimit { .. }
        ));
    }

    #[test]
    fn test_audit_entry_serialization() {
        let entry = AuditEntry {
            timestamp: "2026-03-21T12:00:00Z".to_string(),
            host: "api.github.com".to_string(),
            port: 443,
            decision: "allowed".to_string(),
            reason: None,
            outcome: Some("connected".to_string()),
            http_status: Some(200),
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("api.github.com"));
        assert!(json.contains("443"));
        assert!(json.contains("allowed"));
        assert!(json.contains("\"outcome\":\"connected\""));
        assert!(json.contains("\"http_status\":200"));
        // reason should be absent (skip_serializing_if)
        assert!(!json.contains("reason"));

        let blocked_entry = AuditEntry {
            timestamp: "2026-03-21T12:00:00Z".to_string(),
            host: "evil.com".to_string(),
            port: 80,
            decision: "blocked_domain".to_string(),
            reason: Some("domain not allowed: evil.com".to_string()),
            outcome: Some("blocked".to_string()),
            http_status: Some(403),
        };
        let json2 = serde_json::to_string(&blocked_entry).unwrap();
        assert!(json2.contains("reason"));
        assert!(json2.contains("domain not allowed"));
        assert!(json2.contains("\"http_status\":403"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_fragmented_connect_and_plain_http_framing() {
        use tokio::net::TcpListener as AsyncListener;

        let upstream_listener = AsyncListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream_listener.accept().await {
                tokio::spawn(async move {
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 512];
                    while let Ok(n) = sock.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&req_buf[..pos + 4]);
                            let cl = validate_plain_http_framing(&head).unwrap_or(0);
                            while req_buf.len() < pos + 4 + cl {
                                match sock.read(&mut tmp).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(m) => req_buf.extend_from_slice(&tmp[..m]),
                                }
                            }
                            let _ = sock
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                                .await;
                            break;
                        }
                    }
                });
            }
        });

        let mut policy = test_policy();
        policy.domains.allow = vec!["127.0.0.1".into()];
        policy.networks.block_localhost = false;
        let proxy = Arc::new(EgressProxy::new(policy).unwrap());
        let (listener, proxy_addr) = proxy.bind().await.unwrap();
        let p_clone = Arc::clone(&proxy);
        tokio::spawn(async move { p_clone.run(listener).await });

        // 1. Fragmented CONNECT across small writes
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let part1 = format!("CONNECT 127.0.0.1:{} ", upstream_addr.port());
        let part2 = format!(
            "HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            upstream_addr.port()
        );
        client.write_all(part1.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.write_all(part2.as_bytes()).await.unwrap();

        let mut reply = Vec::new();
        let mut buf = [0u8; 256];
        while !reply.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = client.read(&mut buf).await.unwrap();
            assert!(n > 0);
            reply.extend_from_slice(&buf[..n]);
        }
        assert!(String::from_utf8_lossy(&reply).starts_with("HTTP/1.1 200 Connection Established"));
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp).await;
        assert!(String::from_utf8_lossy(&resp).ends_with("ok"));

        // 2. Fragmented plain HTTP POST with Content-Length
        let mut http_client = TcpStream::connect(proxy_addr).await.unwrap();
        let p_head1 = format!(
            "POST http://127.0.0.1:{}/submit HTTP/1.1\r\n",
            upstream_addr.port()
        );
        let p_head2 = format!(
            "Host: 127.0.0.1:{}\r\nConnection: keep-alive\r\nContent-Length: 5\r\n\r\nhe",
            upstream_addr.port()
        );
        http_client.write_all(p_head1.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        http_client.write_all(p_head2.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        http_client.write_all(b"llo").await.unwrap();
        let mut http_resp = Vec::new();
        let _ = http_client.read_to_end(&mut http_resp).await;
        assert!(String::from_utf8_lossy(&http_resp).contains("200 OK"));
        assert!(String::from_utf8_lossy(&http_resp).ends_with("ok"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_audit_logs_502_failures_even_when_log_allowed_false() {
        let dir = tempfile::TempDir::new().unwrap();
        let log_path = dir.path().join("audit.jsonl");

        let mut policy = test_policy();
        policy.domains.allow = vec!["127.0.0.1".into(), "nonexistent.invalid".into()];
        policy.networks.block_localhost = false;
        policy.audit.log_path = Some(log_path.clone());
        policy.audit.log_allowed = false;

        let proxy = Arc::new(EgressProxy::new(policy).unwrap());
        let (listener, proxy_addr) = proxy.bind().await.unwrap();
        let p_clone = Arc::clone(&proxy);
        tokio::spawn(async move { p_clone.run(listener).await });

        // Bind then drop an ephemeral port so connect fails deterministically with ECONNREFUSED
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(format!("CONNECT 127.0.0.1:{dead_port} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut r1 = Vec::new();
        let _ = c1.read_to_end(&mut r1).await;
        assert!(String::from_utf8_lossy(&r1).contains("502 Bad Gateway"));

        // Unresolvable host -> dns_unresolvable 502
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(b"CONNECT nonexistent.invalid:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        let _ = c2.read_to_end(&mut r2).await;
        assert!(String::from_utf8_lossy(&r2).contains("502 Bad Gateway"));

        tokio::time::sleep(Duration::from_millis(80)).await;
        let logged = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<serde_json::Value> = logged
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(
            lines
                .iter()
                .any(|v| v["outcome"] == "connect_failed" && v["http_status"] == 502),
            "expected connect_failed 502 audit entry in {logged}"
        );
        assert!(
            lines
                .iter()
                .any(|v| v["outcome"] == "dns_unresolvable" && v["http_status"] == 502),
            "expected dns_unresolvable 502 audit entry in {logged}"
        );
    }

    #[test]
    fn test_parse_connect_request() {
        let req = "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com\r\n\r\n";
        let (host, port) = parse_connect_request(req).unwrap();
        assert_eq!(host, "api.github.com");
        assert_eq!(port, 443);
    }

    #[test]
    fn test_parse_connect_request_no_port() {
        let req = "CONNECT example.com HTTP/1.1\r\n\r\n";
        let (host, port) = parse_connect_request(req).unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 443);
    }

    #[test]
    fn test_parse_http_request_absolute() {
        let req = "GET http://example.com:8080/path HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
        let (host, port, path) = parse_http_request(req).unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 8080);
        assert_eq!(path, "/path");
    }

    #[test]
    fn test_parse_http_request_relative_with_host_header() {
        let req = "GET /api/v1/data HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let (host, port, _path) = parse_http_request(req).unwrap();
        assert_eq!(host, "api.example.com");
        assert_eq!(port, 80);
    }

    #[test]
    fn test_parse_http_request_connect_returns_none() {
        let req = "CONNECT api.github.com:443 HTTP/1.1\r\n\r\n";
        assert!(parse_http_request(req).is_none());
    }

    #[test]
    fn test_rejection_body() {
        let decision = ProxyDecision::BlockedByDomain("evil.com".to_string());
        let body = rejection_body("evil.com", 443, &decision);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["blocked"], true);
        assert_eq!(parsed["host"], "evil.com");
        assert_eq!(parsed["port"], 443);
        assert_eq!(parsed["enforcer"], "agentshield");
        assert!(
            parsed["reason"]
                .as_str()
                .unwrap()
                .contains("domain not allowed")
        );
    }
}
