use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use url::Url;

use super::sse::{
    append_forwarded_request_headers, format_upstream_host_header, header_value_ci,
    is_chunked_header_line, parse_http_status_code, stream_sse_body,
};
use super::types::{AtomicMetrics, HttpAuditEvent, SessionRegistry, is_valid_session_id};
use crate::error::ShieldError;

const MAX_RESPONSE_HEADERS: usize = 128;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_http_request(
    target_url: &Url,
    method: &str,
    path: &str,
    headers: &[String],
    body: &[u8],
    request_session_id: Option<&str>,
    metrics: &AtomicMetrics,
    sessions: &SessionRegistry,
    client_write: &mut tokio::net::tcp::WriteHalf<'_>,
) -> Result<(), ShieldError> {
    let upstream_host = target_url.host_str().unwrap_or("127.0.0.1");
    let upstream_port = target_url.port_or_known_default().unwrap_or(80);

    let upstream_addr = format!("{upstream_host}:{upstream_port}");
    let mut upstream = TcpStream::connect(&upstream_addr)
        .await
        .map_err(ShieldError::Io)?;

    let host_hdr = format_upstream_host_header(target_url);
    let mut req_header =
        format!("{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n");
    append_forwarded_request_headers(&mut req_header, headers);
    if !body.is_empty() || method == "POST" {
        req_header.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req_header.push_str("\r\n");

    upstream
        .write_all(req_header.as_bytes())
        .await
        .map_err(ShieldError::Io)?;
    if !body.is_empty() {
        upstream.write_all(body).await.map_err(ShieldError::Io)?;
    }
    upstream.flush().await.map_err(ShieldError::Io)?;

    let (upstream_read, _) = upstream.split();
    let mut reader = BufReader::new(upstream_read);

    // Inspect upstream response headers so Streamable HTTP responses can:
    // 1) register/remove Mcp-Session-Id lifecycle state, and
    // 2) redact secrets inside `Content-Type: text/event-stream` POST bodies.
    let mut status_line = String::new();
    if reader
        .read_line(&mut status_line)
        .await
        .map_err(ShieldError::Io)?
        == 0
    {
        let _ = client_write.shutdown().await;
        return Ok(());
    }

    let status_code = parse_http_status_code(&status_line);
    let mut resp_headers: Vec<String> = Vec::new();
    let mut is_sse = false;
    let mut is_chunked = false;
    let mut terminated_headers = false;

    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.map_err(ShieldError::Io)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            terminated_headers = true;
            break;
        }
        if resp_headers.len() >= MAX_RESPONSE_HEADERS {
            return Err(ShieldError::Internal(
                "Upstream HTTP response exceeded maximum header count".into(),
            ));
        }

        if let Some(ct) = header_value_ci(trimmed, "content-type") {
            if ct.to_ascii_lowercase().contains("text/event-stream") {
                is_sse = true;
            }
        }
        if is_chunked_header_line(trimmed) {
            is_chunked = true;
        }
        if let Some(sid) = header_value_ci(trimmed, "mcp-session-id") {
            if is_valid_session_id(sid) {
                let count = sessions.register(sid);
                metrics
                    .active_sessions
                    .store(count as u64, Ordering::Relaxed);
            }
        }
        resp_headers.push(line);
    }

    if method == "DELETE" {
        if let Some(sid) = request_session_id {
            if matches!(status_code, Some(200..=299 | 404 | 405)) {
                let (_removed, count) = sessions.remove(sid);
                metrics
                    .active_sessions
                    .store(count as u64, Ordering::Relaxed);
            }
        }
    }

    client_write
        .write_all(status_line.as_bytes())
        .await
        .map_err(ShieldError::Io)?;
    for h in &resp_headers {
        // Strip Content-Length on SSE streams because redaction may alter payload length.
        if is_sse && header_value_ci(h.trim(), "content-length").is_some() {
            continue;
        }
        client_write
            .write_all(h.as_bytes())
            .await
            .map_err(ShieldError::Io)?;
    }
    if terminated_headers {
        client_write
            .write_all(b"\r\n")
            .await
            .map_err(ShieldError::Io)?;
    }
    client_write.flush().await.map_err(ShieldError::Io)?;

    if is_sse {
        return stream_sse_body(&mut reader, client_write, is_chunked, metrics).await;
    }

    let mut buf = vec![0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await.map_err(ShieldError::Io)?;
        if n == 0 {
            break;
        }
        client_write
            .write_all(&buf[..n])
            .await
            .map_err(ShieldError::Io)?;
    }
    client_write.flush().await.map_err(ShieldError::Io)?;
    let _ = client_write.shutdown().await;
    Ok(())
}

pub(crate) async fn send_http_response(
    client_write: &mut tokio::net::tcp::WriteHalf<'_>,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), ShieldError> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_code,
        reason,
        content_type,
        body.len()
    );
    client_write
        .write_all(header.as_bytes())
        .await
        .map_err(ShieldError::Io)?;
    if !body.is_empty() {
        client_write
            .write_all(body)
            .await
            .map_err(ShieldError::Io)?;
    }
    client_write.flush().await.map_err(ShieldError::Io)?;
    let _ = client_write.shutdown().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn log_audit(
    audit_path: &Option<PathBuf>,
    client_addr: &SocketAddr,
    method: &str,
    path: &str,
    decision: &str,
    rule_id: Option<&str>,
    tool_name: Option<&str>,
    session_id: Option<&str>,
) {
    if let Some(path_buf) = audit_path {
        let event = HttpAuditEvent {
            timestamp: jiff::Timestamp::now().to_string(),
            client_addr: client_addr.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            decision: decision.to_string(),
            rule_id: rule_id.map(String::from),
            tool_name: tool_name.map(String::from),
            session_id: session_id.map(String::from),
        };
        if let Ok(json_line) = serde_json::to_string(&event) {
            use std::io::Write;
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path_buf)
            {
                let _ = writeln!(file, "{}", json_line);
            }
        }
    }
}
