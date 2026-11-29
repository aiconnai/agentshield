use std::sync::atomic::Ordering;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use url::Url;

use super::types::{AtomicMetrics, HttpSseProxyConfig, SessionRegistry, is_valid_session_id};
use crate::error::ShieldError;
use crate::runtime::redaction::redact_text;

const MAX_SSE_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const MAX_SSE_RESPONSE_HEADERS: usize = 128;

pub(crate) fn format_upstream_host_header(target_url: &Url) -> String {
    let host = target_url.host_str().unwrap_or("127.0.0.1");
    match (target_url.port(), target_url.port_or_known_default()) {
        (Some(port), Some(default)) if port != default => format!("{host}:{port}"),
        (Some(port), None) => format!("{host}:{port}"),
        _ => host.to_string(),
    }
}

pub(crate) fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

pub(crate) fn append_forwarded_request_headers(
    req_header: &mut String,
    headers: &[String],
) -> bool {
    let mut saw_accept = false;
    for h in headers {
        let trimmed = h.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((raw_name, _)) = trimmed.split_once(':') {
            let name = raw_name.trim();
            if is_hop_by_hop_header(name) {
                continue;
            }
            if name.eq_ignore_ascii_case("accept") {
                saw_accept = true;
            }
            req_header.push_str(trimmed);
            req_header.push_str("\r\n");
        }
    }
    saw_accept
}

pub(crate) fn parse_http_status_code(status_line: &str) -> Option<u16> {
    status_line.split_whitespace().nth(1)?.parse::<u16>().ok()
}

pub(crate) fn is_chunked_header_line(line: &str) -> bool {
    let Some((name, val)) = line.split_once(':') else {
        return false;
    };
    name.trim().eq_ignore_ascii_case("transfer-encoding")
        && val
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
}

pub(crate) fn header_value_ci<'a>(line: &'a str, target_name: &str) -> Option<&'a str> {
    let (name, val) = line.split_once(':')?;
    if name.trim().eq_ignore_ascii_case(target_name) {
        Some(val.trim())
    } else {
        None
    }
}

fn redact_sse_line(line: &str, metrics: &AtomicMetrics) -> String {
    let Some((prefix, payload)) = line
        .strip_prefix("data: ")
        .map(|p| ("data: ", p))
        .or_else(|| line.strip_prefix("data:").map(|p| ("data:", p)))
    else {
        return line.to_string();
    };

    let report = redact_text(payload);
    if !report.redactions.is_empty() {
        metrics
            .redacted_events
            .fetch_add(report.redactions.len() as u64, Ordering::Relaxed);
    }
    format!("{prefix}{}", report.redacted_text)
}

async fn write_sse_output(
    client_write: &mut tokio::net::tcp::WriteHalf<'_>,
    bytes: &[u8],
    is_chunked: bool,
) -> Result<(), ShieldError> {
    if bytes.is_empty() {
        return Ok(());
    }
    if is_chunked {
        let header = format!("{:x}\r\n", bytes.len());
        client_write
            .write_all(header.as_bytes())
            .await
            .map_err(ShieldError::Io)?;
        client_write
            .write_all(bytes)
            .await
            .map_err(ShieldError::Io)?;
        client_write
            .write_all(b"\r\n")
            .await
            .map_err(ShieldError::Io)?;
    } else {
        client_write
            .write_all(bytes)
            .await
            .map_err(ShieldError::Io)?;
    }
    client_write.flush().await.map_err(ShieldError::Io)?;
    Ok(())
}

async fn read_next_chunk<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, ShieldError> {
    let mut size_line = String::new();
    if reader
        .read_line(&mut size_line)
        .await
        .map_err(ShieldError::Io)?
        == 0
    {
        return Ok(None);
    }

    let hex_part = size_line
        .trim_end_matches(['\r', '\n'])
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let chunk_size = usize::from_str_radix(hex_part, 16).map_err(|e| {
        ShieldError::Internal(format!("Invalid upstream chunk size '{hex_part}': {e}"))
    })?;

    if chunk_size > MAX_SSE_CHUNK_BYTES {
        return Err(ShieldError::Internal(
            "Upstream SSE chunk exceeds maximum allowed size".into(),
        ));
    }

    if chunk_size == 0 {
        // Consume optional trailers through the blank terminating line.
        loop {
            let mut trailer = String::new();
            if reader
                .read_line(&mut trailer)
                .await
                .map_err(ShieldError::Io)?
                == 0
            {
                break;
            }
            if trailer.trim().is_empty() {
                break;
            }
        }
        return Ok(None);
    }

    let mut buf = vec![0u8; chunk_size];
    reader.read_exact(&mut buf).await.map_err(ShieldError::Io)?;

    // Consume the trailing CRLF after the chunk payload.
    let mut crlf = [0u8; 2];
    let _ = reader.read_exact(&mut crlf).await;
    Ok(Some(buf))
}

pub(crate) async fn stream_sse_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    client_write: &mut tokio::net::tcp::WriteHalf<'_>,
    is_chunked: bool,
    metrics: &AtomicMetrics,
) -> Result<(), ShieldError> {
    if !is_chunked {
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).await.map_err(ShieldError::Io)? == 0 {
                break;
            }
            let sanitized = redact_sse_line(&line, metrics);
            write_sse_output(client_write, sanitized.as_bytes(), false).await?;
        }
        let _ = client_write.shutdown().await;
        return Ok(());
    }

    let mut line_buf: Vec<u8> = Vec::new();
    while let Some(chunk) = read_next_chunk(reader).await? {
        line_buf.extend_from_slice(&chunk);
        while let Some(nl_pos) = line_buf.iter().position(|&b| b == b'\n') {
            let raw_line: Vec<u8> = line_buf.drain(..=nl_pos).collect();
            let line = String::from_utf8_lossy(&raw_line);
            let sanitized = redact_sse_line(&line, metrics);
            write_sse_output(client_write, sanitized.as_bytes(), true).await?;
        }
    }

    if !line_buf.is_empty() {
        let line = String::from_utf8_lossy(&line_buf);
        let sanitized = redact_sse_line(&line, metrics);
        write_sse_output(client_write, sanitized.as_bytes(), true).await?;
    }

    client_write
        .write_all(b"0\r\n\r\n")
        .await
        .map_err(ShieldError::Io)?;
    client_write.flush().await.map_err(ShieldError::Io)?;
    let _ = client_write.shutdown().await;
    Ok(())
}

pub(crate) async fn handle_sse_tunnel<R: AsyncReadExt + Unpin>(
    _client_reader: R,
    mut client_write: tokio::net::tcp::WriteHalf<'_>,
    path: &str,
    headers: &[String],
    config: &HttpSseProxyConfig,
    metrics: &AtomicMetrics,
    sessions: &SessionRegistry,
) -> Result<(), ShieldError> {
    let upstream_host = config.target_url.host_str().unwrap_or("127.0.0.1");
    let upstream_port = config.target_url.port_or_known_default().unwrap_or(80);

    let upstream_addr = format!("{upstream_host}:{upstream_port}");
    let mut upstream = TcpStream::connect(&upstream_addr)
        .await
        .map_err(ShieldError::Io)?;

    let host_hdr = format_upstream_host_header(&config.target_url);
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n");
    let saw_accept = append_forwarded_request_headers(&mut req, headers);
    if !saw_accept {
        req.push_str("Accept: text/event-stream\r\n");
    }
    req.push_str("\r\n");

    upstream
        .write_all(req.as_bytes())
        .await
        .map_err(ShieldError::Io)?;
    upstream.flush().await.map_err(ShieldError::Io)?;

    let (upstream_read, _) = upstream.split();
    let mut reader = BufReader::new(upstream_read);

    // Read status line and headers, preserving Mcp-Session-Id & chunked framing while dropping Content-Length.
    let mut line = String::new();
    let mut is_first_line = true;
    let mut is_chunked = false;
    let mut header_count = 0usize;

    loop {
        line.clear();
        if reader.read_line(&mut line).await.map_err(ShieldError::Io)? == 0 {
            break;
        }
        if is_first_line {
            is_first_line = false;
            client_write
                .write_all(line.as_bytes())
                .await
                .map_err(ShieldError::Io)?;
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            client_write
                .write_all(line.as_bytes())
                .await
                .map_err(ShieldError::Io)?;
            break;
        }

        header_count += 1;
        if header_count > MAX_SSE_RESPONSE_HEADERS {
            return Err(ShieldError::Internal(
                "Upstream SSE response exceeded maximum header count".into(),
            ));
        }

        if let Some(sid) = header_value_ci(trimmed, "mcp-session-id") {
            if is_valid_session_id(sid) {
                let count = sessions.register(sid);
                metrics
                    .active_sessions
                    .store(count as u64, Ordering::Relaxed);
            }
        }
        if header_value_ci(trimmed, "content-length").is_some() {
            continue;
        }
        if is_chunked_header_line(trimmed) {
            is_chunked = true;
        }

        client_write
            .write_all(line.as_bytes())
            .await
            .map_err(ShieldError::Io)?;
    }
    client_write.flush().await.map_err(ShieldError::Io)?;

    stream_sse_body(&mut reader, &mut client_write, is_chunked, metrics).await
}
