//! Minimal HTTP CONNECT proxy for egress policy enforcement.
//!
//! Listens on a random local port, intercepts HTTP CONNECT requests
//! (for HTTPS tunneling) and plain HTTP requests, checks the target
//! host against the loaded [`EgressPolicy`], and either tunnels/forwards
//! or rejects with HTTP 403.

mod target;
use target::{parse_host_port, parse_http_target};

use std::collections::HashMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::policy::{CompiledPolicy, EgressPolicy, normalize_host};
use crate::http_transport::{
    BODY_TIMEOUT, CONNECT_TIMEOUT, HEADER_TIMEOUT, HeadReadError, HttpHead, MAX_HTTP_BODY_BYTES,
    REJECT_DRAIN_FALLBACK_BYTES, WRITE_TIMEOUT, connection_header_tokens, content_length,
    copy_body, drain_request_body, header_field, header_values, is_hop_by_hop_header,
    parse_request_line, read_final_response, read_http_head, relay_response_body,
    resolve_upstream_host, serve_connections, wants_continue, with_timeout,
};

const MAX_HEADER_BYTES: usize = 8 * 1024;
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

const BAD_REQUEST: &str =
    "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_GATEWAY: &str =
    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const REQUEST_TIMEOUT: &str =
    "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const GATEWAY_TIMEOUT: &str =
    "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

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
    policy: CompiledPolicy,
    rate_tracker: Arc<Mutex<HashMap<String, RateWindow>>>,
    audit_writer: Option<Arc<Mutex<std::fs::File>>>,
    audit_degraded: Arc<AtomicBool>,
    log_allowed: bool,
    upstream_header_timeout: Duration,
}

impl EgressProxy {
    /// Create a new proxy from the given policy.
    ///
    /// The policy is validated and pre-compiled first (see
    /// [`EgressPolicy::validate`]). If the policy has an audit log path
    /// configured, the file is opened (append mode) eagerly so errors surface
    /// before the child is spawned.
    pub fn new(policy: EgressPolicy) -> Result<Self, crate::error::ShieldError> {
        let compiled = policy.compile()?;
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
            policy: compiled,
            rate_tracker: Arc::new(Mutex::new(HashMap::new())),
            audit_writer,
            audit_degraded: Arc::new(AtomicBool::new(false)),
            log_allowed,
            upstream_header_timeout: HEADER_TIMEOUT,
        })
    }

    #[cfg(test)]
    fn with_upstream_header_timeout(mut self, timeout: Duration) -> Self {
        self.upstream_header_timeout = timeout;
        self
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
        serve_connections(listener, move |stream, _| {
            let proxy = Arc::clone(&self);
            async move { proxy.handle_connection(stream).await }
        })
        .await;
    }

    /// Handle a single inbound proxy connection.
    async fn handle_connection(&self, stream: TcpStream) {
        let mut client = BufReader::new(stream);
        let head = match read_http_head(&mut client, MAX_HEADER_BYTES, HEADER_TIMEOUT).await {
            Ok(head) => head,
            Err(HeadReadError::Eof) => return,
            Err(err) => {
                let response = match err {
                    HeadReadError::Timeout => REQUEST_TIMEOUT,
                    HeadReadError::TooLarge => {
                        "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    _ => BAD_REQUEST,
                };
                send_error_and_drain(&mut client, response, REJECT_DRAIN_FALLBACK_BYTES).await;
                return;
            }
        };

        if head.headers.iter().any(|line| header_field(line).is_none()) {
            send_error_and_drain(&mut client, BAD_REQUEST, REJECT_DRAIN_FALLBACK_BYTES).await;
            return;
        }

        let Some((method, target, _)) = parse_request_line(&head.start_line) else {
            send_error_and_drain(&mut client, BAD_REQUEST, REJECT_DRAIN_FALLBACK_BYTES).await;
            return;
        };
        if method == "CONNECT" {
            if let Some((host, port)) = parse_host_port(target, 443) {
                self.handle_connect(client, host, port).await;
            } else {
                send_error_and_drain(&mut client, BAD_REQUEST, REJECT_DRAIN_FALLBACK_BYTES).await;
            }
            return;
        }

        match PlainRequest::parse(&head) {
            Ok(request) => self.handle_http_forward(client, request).await,
            Err(response) => {
                send_error_and_drain(&mut client, response, REJECT_DRAIN_FALLBACK_BYTES).await;
            }
        }
    }

    /// Handle an HTTP CONNECT tunnel request (used for HTTPS).
    async fn handle_connect(&self, mut client: BufReader<TcpStream>, host: &str, port: u16) {
        let Some((addrs, decision)) = self.authorize(&mut client, host, port).await else {
            return;
        };

        // Connect to the verified addresses directly so there is no second DNS lookup.
        match with_timeout(CONNECT_TIMEOUT, TcpStream::connect(&addrs[..])).await {
            Ok(mut upstream) => {
                self.write_audit(host, port, &decision, "connected", 200)
                    .await;
                if with_timeout(
                    WRITE_TIMEOUT,
                    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
                )
                .await
                .is_ok()
                {
                    let _ = relay_tunnel(&mut client, &mut upstream).await;
                }
            }
            Err(_) => {
                self.send_bad_gateway(&mut client, host, port, &decision, "connect_failed")
                    .await;
            }
        }
    }

    /// Handle a single plain HTTP request with bounded header and body framing.
    async fn handle_http_forward(&self, mut client: BufReader<TcpStream>, request: PlainRequest) {
        let PlainRequest {
            host,
            port,
            head,
            body_len,
            expect_continue,
            is_head,
        } = request;
        let drain_bytes = body_len.min(REJECT_DRAIN_FALLBACK_BYTES as u64) as usize;
        let Some((addrs, decision)) = self.authorize(&mut client, &host, port).await else {
            drain_request_body(&mut client, drain_bytes).await;
            return;
        };
        let mut upstream = match with_timeout(CONNECT_TIMEOUT, TcpStream::connect(&addrs[..])).await
        {
            Ok(stream) => BufReader::new(stream),
            Err(_) => {
                self.send_bad_gateway(&mut client, &host, port, &decision, "connect_failed")
                    .await;
                drain_request_body(&mut client, drain_bytes).await;
                return;
            }
        };

        if with_timeout(WRITE_TIMEOUT, upstream.write_all(head.as_bytes()))
            .await
            .is_err()
        {
            self.send_bad_gateway(&mut client, &host, port, &decision, "connect_failed")
                .await;
            drain_request_body(&mut client, drain_bytes).await;
            return;
        }
        if expect_continue
            && body_len > 0
            && with_timeout(
                WRITE_TIMEOUT,
                client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n"),
            )
            .await
            .is_err()
        {
            return;
        }

        if let Err(error) = with_timeout(
            BODY_TIMEOUT,
            copy_body(&mut client, &mut upstream, Some(body_len)),
        )
        .await
        {
            match error.kind() {
                std::io::ErrorKind::TimedOut => {
                    send_proxy_response(&mut client, REQUEST_TIMEOUT).await
                }
                std::io::ErrorKind::UnexpectedEof => {
                    send_proxy_response(&mut client, BAD_REQUEST).await
                }
                _ => {
                    self.send_bad_gateway(&mut client, &host, port, &decision, "forward_failed")
                        .await
                }
            }
            return;
        }

        let (response, status) = match read_final_response(
            &mut upstream,
            MAX_HEADER_BYTES,
            self.upstream_header_timeout,
        )
        .await
        {
            Ok(response) => response,
            Err(HeadReadError::Timeout) => {
                self.write_audit(&host, port, &decision, "upstream_timeout", 504)
                    .await;
                send_proxy_response(&mut client, GATEWAY_TIMEOUT).await;
                return;
            }
            Err(_) => {
                self.send_bad_gateway(
                    &mut client,
                    &host,
                    port,
                    &decision,
                    "invalid_upstream_response",
                )
                .await;
                return;
            }
        };
        let Ok(body_len) = content_length(&response.headers) else {
            self.send_bad_gateway(
                &mut client,
                &host,
                port,
                &decision,
                "invalid_upstream_response",
            )
            .await;
            return;
        };
        if body_len.is_some()
            && header_values(&response.headers, "transfer-encoding")
                .next()
                .is_some()
        {
            self.send_bad_gateway(
                &mut client,
                &host,
                port,
                &decision,
                "invalid_upstream_response",
            )
            .await;
            return;
        }

        self.write_audit(&host, port, &decision, "connected", 200)
            .await;
        let response_conn_tokens = connection_header_tokens(&response.headers);
        let mut outgoing = response.start_line;
        outgoing.push_str("\r\n");
        append_http_headers(&mut outgoing, &response.headers, &response_conn_tokens, &[]);
        outgoing.push_str("Connection: close\r\n\r\n");
        if with_timeout(WRITE_TIMEOUT, client.write_all(outgoing.as_bytes()))
            .await
            .is_ok()
        {
            if !is_head && !matches!(status, 204 | 304) {
                let _ = relay_response_body(&mut upstream, &mut client, body_len).await;
            }
            let _ = client.shutdown().await;
        }
    }

    /// Run the policy for `host:port` and, if it passes, resolve the host to
    /// addresses that were each verified against the network policy.
    ///
    /// On any refusal the audit entry is written with the refusal outcome and
    /// matching status (403 or 502), sent to `client`, and `None` is returned.
    async fn authorize(
        &self,
        client: &mut BufReader<TcpStream>,
        host: &str,
        port: u16,
    ) -> Option<(Vec<SocketAddr>, ProxyDecision)> {
        let decision = self.check_request(host, port);
        if !matches!(decision, ProxyDecision::Allow) {
            self.write_audit(host, port, &decision, "blocked", 403)
                .await;
            self.send_forbidden(client, host, port, &decision).await;
            return None;
        }
        // Resolve the canonical spelling that was just checked, so the policy
        // decision and the connection are about the same host.
        let canonical = normalize_host(host)?;
        match self.resolve_upstream(&canonical, port).await {
            Upstream::Verified(addrs) => Some((addrs, decision)),
            Upstream::Blocked(blocked) => {
                self.write_audit(host, port, &blocked, "blocked", 403).await;
                self.send_forbidden(client, host, port, &blocked).await;
                None
            }
            Upstream::Unresolvable => {
                self.send_bad_gateway(client, host, port, &decision, "dns_unresolvable")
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

        // Check domain allow/deny via pre-compiled patterns
        if !self.policy.is_canonical_domain_allowed(host) {
            return ProxyDecision::BlockedByDomain(host.to_string());
        }

        // Check rate limit via pre-normalized canonical table
        let limit = self.policy.rate_limit_for_canonical(host);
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
        let addrs: Vec<SocketAddr> = match resolve_upstream_host(host, port).await {
            Ok(addrs) => addrs,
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
        client: &mut BufReader<TcpStream>,
        host: &str,
        port: u16,
        decision: &ProxyDecision,
    ) {
        let body = rejection_body(host, port, decision);
        let response = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        send_proxy_response(client, &response).await;
    }

    async fn send_bad_gateway(
        &self,
        client: &mut BufReader<TcpStream>,
        host: &str,
        port: u16,
        decision: &ProxyDecision,
        outcome: &'static str,
    ) {
        self.write_audit(host, port, decision, outcome, 502).await;
        send_proxy_response(client, BAD_GATEWAY).await;
    }

    /// Write an audit entry to the log file (if configured).
    async fn write_audit(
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
            let degraded = Arc::clone(&self.audit_degraded);
            let _ = tokio::task::spawn_blocking(move || {
                let mut file = writer.lock();
                let outcome = writeln!(file, "{}", line).and_then(|()| file.flush());
                if let Some(message) = note_egress_audit_outcome(&degraded, outcome) {
                    eprintln!("{message}");
                }
            })
            .await;
        }
    }
}

fn note_egress_audit_outcome(degraded: &AtomicBool, result: std::io::Result<()>) -> Option<String> {
    match result {
        Ok(()) => degraded
            .swap(false, Ordering::Relaxed)
            .then(|| "agentshield: egress audit log is writable again".to_owned()),
        Err(err) => (!degraded.swap(true, Ordering::Relaxed)).then(|| {
            format!(
                "agentshield: warning: egress audit log write failed: {err}; \
                 traffic enforcement continues and further failures are not repeated until it recovers"
            )
        }),
    }
}

/// Allow long-lived CONNECT tunnels while either direction remains active.
async fn relay_tunnel(
    client: &mut BufReader<TcpStream>,
    upstream: &mut TcpStream,
) -> std::io::Result<()> {
    let (client_reader, client_writer) = tokio::io::split(client);
    let (upstream_reader, upstream_writer) = upstream.split();
    let last_activity = Mutex::new(tokio::time::Instant::now());
    let relay = async {
        tokio::try_join!(
            relay_direction(client_reader, upstream_writer, &last_activity),
            relay_direction(upstream_reader, client_writer, &last_activity),
        )
        .map(|_| ())
    };
    tokio::pin!(relay);
    loop {
        let deadline = *last_activity.lock() + TUNNEL_IDLE_TIMEOUT;
        tokio::select! {
            result = &mut relay => return result,
            _ = tokio::time::sleep_until(deadline) => {
                if last_activity.lock().elapsed() >= TUNNEL_IDLE_TIMEOUT {
                    return Ok(());
                }
            }
        }
    }
}

async fn relay_direction(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    last_activity: &Mutex<tokio::time::Instant>,
) -> std::io::Result<()> {
    let mut buffer = [0; 8192];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return with_timeout(WRITE_TIMEOUT, writer.shutdown()).await;
        }
        *last_activity.lock() = tokio::time::Instant::now();
        with_timeout(WRITE_TIMEOUT, writer.write_all(&buffer[..count])).await?;
    }
}

async fn send_proxy_response(client: &mut BufReader<TcpStream>, response: &str) {
    let _ = with_timeout(WRITE_TIMEOUT, async {
        client.write_all(response.as_bytes()).await?;
        client.shutdown().await
    })
    .await;
}

async fn send_error_and_drain(
    client: &mut BufReader<TcpStream>,
    response: &str,
    drain_bytes: usize,
) {
    send_proxy_response(client, response).await;
    drain_request_body(client, drain_bytes).await;
}

struct PlainRequest {
    host: String,
    port: u16,
    head: String,
    body_len: u64,
    expect_continue: bool,
    is_head: bool,
}

impl PlainRequest {
    fn parse(head: &HttpHead) -> Result<Self, &'static str> {
        let (method, target, version) = parse_request_line(&head.start_line).ok_or(BAD_REQUEST)?;
        let (host, port, authority, path) =
            parse_http_target(method, target, &head.headers).ok_or(BAD_REQUEST)?;
        let body_len = validate_plain_http_framing(&head.headers)?;
        let expect_continue = wants_continue(&head.headers).map_err(|()| {
            "HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        })?;
        let conn_tokens = connection_header_tokens(&head.headers);

        let mut outgoing =
            format!("{method} {path} {version}\r\nHost: {authority}\r\nConnection: close\r\n");
        append_http_headers(
            &mut outgoing,
            &head.headers,
            &conn_tokens,
            &["host", "expect", "content-length"],
        );
        if body_len > 0
            || header_values(&head.headers, "content-length")
                .next()
                .is_some()
        {
            outgoing.push_str(&format!("Content-Length: {body_len}\r\n"));
        }
        outgoing.push_str("\r\n");

        Ok(Self {
            host,
            port,
            head: outgoing,
            body_len,
            expect_continue,
            is_head: method == "HEAD",
        })
    }
}

fn validate_plain_http_framing(headers: &[String]) -> Result<u64, &'static str> {
    if header_values(headers, "transfer-encoding").next().is_some() {
        return Err(
            "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    }
    let length = content_length(headers)
        .map_err(|()| BAD_REQUEST)?
        .unwrap_or(0);
    if length > MAX_HTTP_BODY_BYTES as u64 {
        return Err(
            "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    }
    Ok(length)
}

fn append_http_headers(
    out: &mut String,
    headers: &[String],
    connection_tokens: &[String],
    extra_skip: &[&str],
) {
    for line in headers {
        let Some((name, _)) = header_field(line) else {
            continue;
        };
        if is_hop_by_hop_header(name, connection_tokens)
            || extra_skip.iter().any(|s| name.eq_ignore_ascii_case(s))
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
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
mod tests;
