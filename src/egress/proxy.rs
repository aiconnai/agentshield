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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::policy::{EgressPolicy, normalize_host};
use crate::http_transport::{
    BODY_TIMEOUT, CONNECT_TIMEOUT, HEADER_TIMEOUT, HeadReadError, HttpHead, MAX_HTTP_BODY_BYTES,
    WRITE_TIMEOUT, content_length, copy_body, header_field, header_values, http_authority,
    parse_request_line, read_final_response, read_http_head, relay_response_body,
    resolve_upstream_host, serve_connections, validate_http_destination, wants_continue,
    with_timeout,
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
                send_proxy_response(&mut client, response).await;
                return;
            }
        };

        if head.headers.iter().any(|line| header_field(line).is_none()) {
            send_proxy_response(&mut client, BAD_REQUEST).await;
            return;
        }

        let Some((method, target, _)) = parse_request_line(&head.start_line) else {
            send_proxy_response(&mut client, BAD_REQUEST).await;
            return;
        };
        if method == "CONNECT" {
            if let Some((host, port)) = parse_host_port(target, 443) {
                self.handle_connect(client, host, port).await;
            } else {
                send_proxy_response(&mut client, BAD_REQUEST).await;
            }
            return;
        }

        match PlainRequest::parse(&head) {
            Ok(request) => self.handle_http_forward(client, request).await,
            Err(response) => send_proxy_response(&mut client, response).await,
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
        let Some((addrs, decision)) = self.authorize(&mut client, &host, port).await else {
            return;
        };
        let mut upstream = match with_timeout(CONNECT_TIMEOUT, TcpStream::connect(&addrs[..])).await
        {
            Ok(stream) => BufReader::new(stream),
            Err(_) => {
                self.send_bad_gateway(&mut client, &host, port, &decision, "connect_failed")
                    .await;
                return;
            }
        };

        if with_timeout(WRITE_TIMEOUT, upstream.write_all(head.as_bytes()))
            .await
            .is_err()
        {
            self.send_bad_gateway(&mut client, &host, port, &decision, "connect_failed")
                .await;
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

        let (response, status) = match read_final_response(&mut upstream, MAX_HEADER_BYTES).await {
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
        let mut outgoing = response.start_line;
        outgoing.push_str("\r\n");
        append_http_headers(
            &mut outgoing,
            &response.headers,
            &["connection", "keep-alive"],
        );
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
            let _ = tokio::task::spawn_blocking(move || {
                let mut file = writer.lock();
                if let Err(e) = writeln!(file, "{}", line) {
                    eprintln!("agentshield egress audit log write failed: {e}");
                }
                let _ = file.flush();
            })
            .await;
        }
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

        let mut outgoing =
            format!("{method} {path} {version}\r\nHost: {authority}\r\nConnection: close\r\n");
        append_http_headers(
            &mut outgoing,
            &head.headers,
            &[
                "host",
                "connection",
                "proxy-connection",
                "proxy-authorization",
                "keep-alive",
                "expect",
                "content-length",
            ],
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

fn append_http_headers(out: &mut String, headers: &[String], skip: &[&str]) {
    for line in headers {
        let Some((name, _)) = header_field(line) else {
            continue;
        };
        if skip.iter().any(|s| name.eq_ignore_ascii_case(s)) {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
}

fn parse_http_target(
    method: &str,
    target: &str,
    headers: &[String],
) -> Option<(String, u16, String, String)> {
    if method == "CONNECT" {
        return None;
    }
    if target.starts_with('/') || (method == "OPTIONS" && target == "*") {
        let mut values = header_values(headers, "host");
        let authority = values.next()?;
        if values.next().is_some() {
            return None;
        }
        let (host, port) = parse_host_port(authority, 80)?;
        return Some((
            host.to_owned(),
            port,
            authority.to_owned(),
            target.to_owned(),
        ));
    }
    let (scheme, remainder) = target.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority_end = remainder.find(['/', '?']).unwrap_or(remainder.len());
    let (authority, path) = remainder.split_at(authority_end);
    let (raw_host, raw_port) = parse_host_port(authority, 80)?;
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    match url::Url::parse(target) {
        Ok(url) => {
            validate_http_destination(&url).ok()?;
            let host = url.host_str()?.to_owned();
            let port = url.port_or_known_default()?;
            Some((host, port, http_authority(&url).to_owned(), path))
        }
        // Preserve the policy's 403 and audit record for unrecognizable names.
        Err(_) if normalize_host(raw_host).is_none() => {
            Some((raw_host.to_owned(), raw_port, authority.to_owned(), path))
        }
        Err(_) => None,
    }
}

/// Parse a bracketed IPv6 authority or a host with an optional port.
fn parse_host_port(authority: &str, default_port: u16) -> Option<(&str, u16)> {
    let (host, port) = if authority.starts_with('[') {
        let (host, rest) = authority.split_at(authority.find(']')? + 1);
        (
            host,
            if rest.is_empty() {
                default_port
            } else {
                rest.strip_prefix(':')?.parse().ok()?
            },
        )
    } else if let Some((host, port)) = authority.split_once(':') {
        (host, port.parse().ok()?)
    } else {
        (authority, default_port)
    };
    if port == 0
        || host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return None;
    }
    Some((host, port))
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
                            let headers = head
                                .split("\r\n")
                                .skip(1)
                                .take_while(|line| !line.is_empty())
                                .map(str::to_owned)
                                .collect::<Vec<_>>();
                            let cl = validate_plain_http_framing(&headers).unwrap_or(0) as usize;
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

        let invalid_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let invalid_addr = invalid_upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = invalid_upstream.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            read_http_head(&mut stream, MAX_HEADER_BYTES, HEADER_TIMEOUT)
                .await
                .unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: unknown\r\n\r\n")
                .await
                .unwrap();
        });
        let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
        c3.write_all(
            format!("GET http://{invalid_addr}/ HTTP/1.1\r\nHost: {invalid_addr}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut r3 = String::new();
        c3.read_to_string(&mut r3).await.unwrap();
        assert!(r3.starts_with("HTTP/1.1 502 Bad Gateway"), "{r3}");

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
        assert!(
            lines
                .iter()
                .any(|v| v["outcome"] == "invalid_upstream_response" && v["http_status"] == 502),
            "expected invalid_upstream_response 502 audit entry in {logged}"
        );
    }

    #[tokio::test]
    async fn plain_http_upload_handles_continue_and_preserves_authority() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (stream, _) = upstream.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            let request = read_http_head(&mut stream, MAX_HEADER_BYTES, HEADER_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(
                request.start_line,
                "POST /demo/../upload?folder=demo HTTP/1.1"
            );
            assert!(request.headers.contains(&format!("Host: {upstream_addr}")));
            assert!(header_values(&request.headers, "expect").next().is_none());
            let mut body = [0; 5];
            stream.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"hello");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let mut policy = test_policy();
        policy.domains.allow = vec!["127.0.0.1".into()];
        policy.networks.block_localhost = false;
        let proxy = Arc::new(EgressProxy::new(policy).unwrap());
        let (listener, proxy_addr) = proxy.bind().await.unwrap();
        let proxy_task = tokio::spawn(proxy.run(listener));

        let mut client = BufReader::new(TcpStream::connect(proxy_addr).await.unwrap());
        let head = format!(
            "POST http://{upstream_addr}/demo/../upload?folder=demo HTTP/1.1\r\nHost: {upstream_addr}\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n"
        );
        client.write_all(head.as_bytes()).await.unwrap();
        let response = read_http_head(&mut client, MAX_HEADER_BYTES, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(response.start_line, "HTTP/1.1 100 Continue");
        client.write_all(b"hello").await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.ends_with("ok"));
        upstream_task.await.unwrap();
        proxy_task.abort();
    }

    #[test]
    fn parse_connect_authority() {
        assert_eq!(
            parse_host_port("api.github.com:443", 443),
            Some(("api.github.com", 443))
        );
        assert_eq!(
            parse_host_port("example.com", 443),
            Some(("example.com", 443))
        );
        assert_eq!(parse_host_port("[::1]", 443), Some(("[::1]", 443)));
        assert_eq!(parse_host_port("[::1]:8443", 443), Some(("[::1]", 8443)));
    }

    #[test]
    fn parse_absolute_http_target_preserves_authority_and_query() {
        let (host, port, authority, path) = parse_http_target(
            "GET",
            "http://example.com:8080/path/../latest?view=all",
            &[],
        )
        .unwrap();
        assert_eq!(host, "example.com");
        assert_eq!(port, 8080);
        assert_eq!(authority, "example.com:8080");
        assert_eq!(path, "/path/../latest?view=all");
        assert!(parse_http_target("GET", "https://example.com/path", &[]).is_none());
    }

    #[test]
    fn parse_origin_form_http_target_uses_host_header() {
        let headers = vec!["Host: api.example.com".to_owned()];
        let (host, port, _, _) = parse_http_target("GET", "/api/v1/data", &headers).unwrap();
        assert_eq!(host, "api.example.com");
        assert_eq!(port, 80);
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
