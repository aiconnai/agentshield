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
use std::time::Instant;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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
        let mut buf = vec![0u8; 8192];
        let n = match stream.read(&mut buf).await {
            Ok(0) => return,
            Ok(n) => n,
            Err(_) => return,
        };

        let request = String::from_utf8_lossy(&buf[..n]);

        if let Some((host, port)) = parse_connect_request(&request) {
            self.handle_connect(stream, &host, port).await;
        } else if let Some((host, port, _path)) = parse_http_request(&request) {
            self.handle_http_forward(stream, &host, port, &buf[..n])
                .await;
        } else {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        }
    }

    /// Handle an HTTP CONNECT tunnel request (used for HTTPS).
    async fn handle_connect(&self, mut client: TcpStream, host: &str, port: u16) {
        let Some(addrs) = self.authorize(&mut client, host, port).await else {
            return;
        };

        // Connect to the verified addresses directly so no second,
        // unverified DNS resolution can steer us to a blocked IP.
        match TcpStream::connect(&addrs[..]).await {
            Ok(mut upstream) => {
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                // Bidirectional copy
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            }
        }
    }

    /// Handle a plain HTTP request by forwarding to the upstream.
    async fn handle_http_forward(
        &self,
        mut client: TcpStream,
        host: &str,
        port: u16,
        original_request: &[u8],
    ) {
        let Some(addrs) = self.authorize(&mut client, host, port).await else {
            return;
        };

        // Connect to the verified addresses directly so no second,
        // unverified DNS resolution can steer us to a blocked IP.
        match TcpStream::connect(&addrs[..]).await {
            Ok(mut upstream) => {
                let _ = upstream.write_all(original_request).await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            }
        }
    }

    /// Run the policy for `host:port` and, if it passes, resolve the host to
    /// addresses that were each verified against the network policy.
    ///
    /// On any refusal the audit entry is written and the matching response
    /// (403 or 502) is sent to `client`, and `None` is returned.
    async fn authorize(
        &self,
        client: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> Option<Vec<SocketAddr>> {
        let decision = self.check_request(host, port);
        if !matches!(decision, ProxyDecision::Allow) {
            self.write_audit(host, port, &decision);
            self.send_forbidden(client, host, port, &decision).await;
            return None;
        }
        // Resolve the canonical spelling that was just checked, so the policy
        // decision and the connection are about the same host.
        let canonical = normalize_host(host)?;
        match self.resolve_upstream(&canonical, port).await {
            Upstream::Verified(addrs) => {
                self.write_audit(host, port, &decision);
                Some(addrs)
            }
            Upstream::Blocked(blocked) => {
                self.write_audit(host, port, &blocked);
                self.send_forbidden(client, host, port, &blocked).await;
                None
            }
            Upstream::Unresolvable => {
                self.write_audit(host, port, &decision);
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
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
    fn write_audit(&self, host: &str, port: u16, decision: &ProxyDecision) {
        let writer = match &self.audit_writer {
            Some(w) => w,
            None => return,
        };

        // Skip allowed requests unless log_allowed is set
        if matches!(decision, ProxyDecision::Allow) && !self.log_allowed {
            return;
        }

        let entry = AuditEntry {
            timestamp: jiff::Timestamp::now().to_string(),
            host: host.to_string(),
            port,
            decision: decision.label().to_string(),
            reason: decision.reason(),
        };

        if let Ok(line) = serde_json::to_string(&entry) {
            let writer = Arc::clone(writer);
            tokio::task::spawn_blocking(move || {
                let mut file = writer.lock();
                if let Err(e) = writeln!(file, "{}", line) {
                    eprintln!("agentshield egress audit log write failed: {e}");
                }
            });
        }
    }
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
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("api.github.com"));
        assert!(json.contains("443"));
        assert!(json.contains("allowed"));
        // reason should be absent (skip_serializing_if)
        assert!(!json.contains("reason"));

        let blocked_entry = AuditEntry {
            timestamp: "2026-03-21T12:00:00Z".to_string(),
            host: "evil.com".to_string(),
            port: 80,
            decision: "blocked_domain".to_string(),
            reason: Some("domain not allowed: evil.com".to_string()),
        };
        let json2 = serde_json::to_string(&blocked_entry).unwrap();
        assert!(json2.contains("reason"));
        assert!(json2.contains("domain not allowed"));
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
