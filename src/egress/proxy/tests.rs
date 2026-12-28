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
        format!("GET http://{invalid_addr}/ HTTP/1.1\r\nHost: {invalid_addr}\r\n\r\n").as_bytes(),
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

#[tokio::test]
async fn plain_http_rejects_oversized_body_chunked_bad_expect_and_large_headers() {
    let mut policy = test_policy();
    policy.domains.allow = vec!["127.0.0.1".into()];
    policy.networks.block_localhost = false;
    let proxy = Arc::new(EgressProxy::new(policy).unwrap());
    let (listener, proxy_addr) = proxy.bind().await.unwrap();
    let proxy_task = tokio::spawn(proxy.run(listener));

    let send = |wire: Vec<u8>| async move {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&wire).await.unwrap();
        let mut raw = Vec::new();
        client
            .read_to_end(&mut raw)
            .await
            .expect("proxy rejection must close cleanly with TCP FIN, not RST");
        String::from_utf8_lossy(&raw).into_owned()
    };

    // 413 Payload Too Large (even with an in-flight body prefix)
    let mut oversized = b"POST http://127.0.0.1:8080/upload HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 20000000\r\n\r\n".to_vec();
    oversized.extend_from_slice(&vec![b'x'; 8 * 1024]);
    let r413 = send(oversized).await;
    assert!(r413.starts_with("HTTP/1.1 413 Payload Too Large"), "{r413}");

    // 501 Not Implemented for Transfer-Encoding: chunked
    let r501 = send(
        b"POST http://127.0.0.1:8080/upload HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec(),
    )
    .await;
    assert!(r501.starts_with("HTTP/1.1 501 Not Implemented"), "{r501}");

    // 417 Expectation Failed for unsupported Expect
    let r417 = send(
        b"POST http://127.0.0.1:8080/upload HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nExpect: 999-custom\r\nContent-Length: 4\r\n\r\ntest".to_vec(),
    )
    .await;
    assert!(
        r417.starts_with("HTTP/1.1 417 Expectation Failed"),
        "{r417}"
    );

    // 431 Request Header Fields Too Large
    let huge = "a".repeat(MAX_HEADER_BYTES + 128);
    let r431 = send(
        format!(
            "GET http://127.0.0.1:8080/ HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Big: {huge}\r\n\r\n"
        )
        .into_bytes(),
    )
    .await;
    assert!(
        r431.starts_with("HTTP/1.1 431 Request Header Fields Too Large"),
        "{r431}"
    );

    // 403 Forbidden on blocked domain with large unread request body closes cleanly
    let mut blocked_post = format!(
        "POST http://blocked.example/upload HTTP/1.1\r\nHost: blocked.example\r\nContent-Length: {}\r\n\r\n",
        16 * 1024
    )
    .into_bytes();
    blocked_post.extend_from_slice(&vec![b'y'; 16 * 1024]);
    let r403 = send(blocked_post).await;
    assert!(r403.starts_with("HTTP/1.1 403 Forbidden"), "{r403}");

    proxy_task.abort();
}

#[tokio::test]
async fn plain_http_strips_rfc9110_hop_by_hop_and_connection_token_headers() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = upstream.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let head = read_http_head(&mut stream, MAX_HEADER_BYTES, HEADER_TIMEOUT)
            .await
            .unwrap();
        for forbidden in [
            "te",
            "trailer",
            "upgrade",
            "proxy-authorization",
            "proxy-connection",
            "x-client-hop",
        ] {
            assert!(
                header_values(&head.headers, forbidden).next().is_none(),
                "hop-by-hop request header {forbidden} leaked upstream: {:?}",
                head.headers
            );
        }
        assert_eq!(
            header_values(&head.headers, "x-keep-request").next(),
            Some("yes")
        );
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: X-Resp-Hop\r\nX-Resp-Hop: internal\r\nTE: trailers\r\nTrailer: X-End\r\nUpgrade: websocket\r\nProxy-Authenticate: Basic\r\nX-Keep-Response: ok\r\n\r\nok",
            )
            .await
            .unwrap();
    });

    let mut policy = test_policy();
    policy.domains.allow = vec!["127.0.0.1".into()];
    policy.networks.block_localhost = false;
    let proxy = Arc::new(EgressProxy::new(policy).unwrap());
    let (listener, proxy_addr) = proxy.bind().await.unwrap();
    let proxy_task = tokio::spawn(proxy.run(listener));

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let wire = format!(
        "GET http://{upstream_addr}/hop HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: keep-alive, X-Client-Hop\r\nX-Client-Hop: drop-me\r\nTE: trailers\r\nTrailer: X-Sum\r\nUpgrade: h2c\r\nProxy-Authorization: Basic secret\r\nX-Keep-Request: yes\r\n\r\n"
    );
    client.write_all(wire.as_bytes()).await.unwrap();
    let mut raw = String::new();
    client.read_to_string(&mut raw).await.unwrap();
    let (resp_head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
    assert!(resp_head.starts_with("HTTP/1.1 200 OK"), "{resp_head}");
    assert_eq!(resp_body, "ok");
    for forbidden in [
        "X-Resp-Hop:",
        "TE:",
        "Trailer:",
        "Upgrade:",
        "Proxy-Authenticate:",
    ] {
        assert!(
            !resp_head.contains(forbidden),
            "hop-by-hop response header {forbidden} leaked to client: {resp_head}"
        );
    }
    assert!(resp_head.contains("X-Keep-Response: ok"), "{resp_head}");

    upstream_task.await.unwrap();
    proxy_task.abort();
}

#[tokio::test]
async fn plain_http_upstream_timeout_and_smuggling_responses_are_audited() {
    let dir = tempfile::TempDir::new().unwrap();
    let log_path = dir.path().join("audit.jsonl");

    let mut policy = test_policy();
    policy.domains.allow = vec!["127.0.0.1".into()];
    policy.networks.block_localhost = false;
    policy.audit.log_path = Some(log_path.clone());
    policy.audit.log_allowed = false;

    let proxy = Arc::new(
        EgressProxy::new(policy)
            .unwrap()
            .with_upstream_header_timeout(Duration::from_millis(80)),
    );
    let (listener, proxy_addr) = proxy.bind().await.unwrap();
    let proxy_task = tokio::spawn(proxy.run(listener));

    // 1. Upstream sends conflicting Content-Length + Transfer-Encoding -> 502 Bad Gateway
    let smuggle_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smuggle_addr = smuggle_upstream.local_addr().unwrap();
    let smuggle_task = tokio::spawn(async move {
        let (stream, _) = smuggle_upstream.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        read_http_head(&mut stream, MAX_HEADER_BYTES, HEADER_TIMEOUT)
            .await
            .unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    c1.write_all(
        format!("GET http://{smuggle_addr}/ HTTP/1.1\r\nHost: {smuggle_addr}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut r1 = String::new();
    c1.read_to_string(&mut r1).await.unwrap();
    assert!(r1.starts_with("HTTP/1.1 502 Bad Gateway"), "{r1}");
    smuggle_task.await.unwrap();

    // 2. Upstream stalls past upstream_header_timeout -> 504 Gateway Timeout
    let slow_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_upstream.local_addr().unwrap();
    let _slow_task = tokio::spawn(async move {
        let (stream, _) = slow_upstream.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let _ = read_http_head(&mut stream, MAX_HEADER_BYTES, HEADER_TIMEOUT).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(
        format!("GET http://{slow_addr}/slow HTTP/1.1\r\nHost: {slow_addr}\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut r2 = String::new();
    c2.read_to_string(&mut r2).await.unwrap();
    assert!(r2.starts_with("HTTP/1.1 504 Gateway Timeout"), "{r2}");

    let logged = std::fs::read_to_string(&log_path).unwrap();
    let lines: Vec<serde_json::Value> = logged
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        lines
            .iter()
            .any(|v| v["outcome"] == "invalid_upstream_response" && v["http_status"] == 502),
        "expected invalid_upstream_response 502 audit entry in {logged}"
    );
    assert!(
        lines
            .iter()
            .any(|v| v["outcome"] == "upstream_timeout" && v["http_status"] == 504),
        "expected upstream_timeout 504 audit entry in {logged}"
    );

    proxy_task.abort();
}

#[test]
fn egress_audit_failure_is_reported_once_per_outage() {
    let degraded = AtomicBool::new(false);
    let err = || Err(std::io::Error::other("disk full"));

    let first = note_egress_audit_outcome(&degraded, err());
    assert!(first.is_some_and(|msg| msg.contains("disk full")));
    assert!(note_egress_audit_outcome(&degraded, err()).is_none());
    assert!(note_egress_audit_outcome(&degraded, err()).is_none());

    let recovered = note_egress_audit_outcome(&degraded, Ok(()));
    assert!(recovered.is_some_and(|msg| msg.contains("writable again")));
    assert!(note_egress_audit_outcome(&degraded, Ok(())).is_none());
    assert!(note_egress_audit_outcome(&degraded, err()).is_some());
}
