use std::future::Future;
use std::io;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use super::types::{AtomicMetrics, MAX_HTTP_HEAD_BYTES};
use crate::error::ShieldError;
use crate::http_transport::{
    BODY_TIMEOUT, HEADER_TIMEOUT, MAX_HTTP_HEADERS, MAX_HTTP_LINE_BYTES, WRITE_TIMEOUT,
    read_bounded_line, with_timeout,
};
use crate::runtime::redaction::redact_transport_line;

const MAX_SSE_CHUNK_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
const SSE_PEER_PROBE_INTERVAL: Duration = Duration::from_secs(1);

struct SseClient<'a, R, W> {
    reader: &'a mut R,
    writer: &'a mut W,
    is_chunked: bool,
    metrics: &'a AtomicMetrics,
    next_probe: Option<Instant>,
}

impl<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin> SseClient<'_, R, W> {
    async fn wait_for_upstream<T>(
        &mut self,
        operation: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        tokio::pin!(operation);
        loop {
            tokio::select! {
                biased;
                result = &mut operation => return result,
                read = self.reader.fill_buf(), if self.next_probe.is_none() => {
                    if !read?.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected client data after the SSE request",
                        ));
                    }
                    // A FIN can be a legitimate half-close. Probe the write
                    // side with an SSE comment, which does not dispatch an event.
                    self.next_probe = Some(Instant::now());
                }
                _ = tokio::time::sleep_until(self.next_probe.unwrap_or_else(Instant::now)),
                    if self.next_probe.is_some() =>
                {
                    self.write_line(b":\n").await?;
                }
            }
        }
    }

    async fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        write_sse_line(self.writer, line, self.is_chunked, self.metrics).await?;
        if self.next_probe.is_some() {
            self.next_probe = Some(Instant::now() + SSE_PEER_PROBE_INTERVAL);
        }
        Ok(())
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

    let (sanitized, count) = redact_transport_line(payload);
    if count > 0 {
        metrics
            .redacted_events
            .fetch_add(count as u64, Ordering::Relaxed);
    }
    format!("{prefix}{sanitized}")
}

async fn write_sse_line(
    client: &mut (impl AsyncWrite + Unpin),
    line: &[u8],
    is_chunked: bool,
    metrics: &AtomicMetrics,
) -> io::Result<()> {
    let sanitized = redact_sse_line(&String::from_utf8_lossy(line), metrics);
    with_timeout(WRITE_TIMEOUT, async {
        if is_chunked {
            client
                .write_all(format!("{:x}\r\n", sanitized.len()).as_bytes())
                .await?;
        }
        client.write_all(sanitized.as_bytes()).await?;
        if is_chunked {
            client.write_all(b"\r\n").await?;
        }
        client.flush().await
    })
    .await
}

async fn read_chunk_size(
    reader: &mut (impl AsyncBufRead + Unpin),
    size_line: &mut Vec<u8>,
) -> io::Result<usize> {
    // A stream can be quiet between chunks. Finish parsing a chunk header
    // within a deadline once its first bytes are available.
    reader.fill_buf().await?;
    with_timeout(
        HEADER_TIMEOUT,
        read_bounded_line(reader, size_line, MAX_HTTP_LINE_BYTES),
    )
    .await?;
    let raw = size_line.strip_suffix(b"\r\n").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete upstream SSE chunk header",
        )
    })?;
    let number = raw.split(|&byte| byte == b';').next().unwrap_or_default();
    let size = std::str::from_utf8(number)
        .ok()
        .filter(|text| text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .and_then(|hex| usize::from_str_radix(hex, 16).ok())
        .filter(|size| *size <= MAX_SSE_CHUNK_BYTES)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid upstream SSE chunk size",
            )
        })?;
    Ok(size)
}

async fn read_trailers(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<()> {
    let mut line = Vec::new();
    let mut remaining = MAX_HTTP_HEAD_BYTES;
    for _ in 0..=MAX_HTTP_HEADERS {
        read_bounded_line(reader, &mut line, remaining.min(MAX_HTTP_LINE_BYTES)).await?;
        if line == b"\r\n" {
            return Ok(());
        }
        if !line.ends_with(b"\r\n") {
            break;
        }
        remaining -= line.len();
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or oversized upstream SSE trailers",
    ))
}

async fn copy_chunked_sse<R, W>(
    reader: &mut (impl AsyncBufRead + Unpin),
    client: &mut SseClient<'_, R, W>,
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut chunk_header = Vec::new();
    let mut pending = Vec::new();
    let mut buffer = [0u8; MAX_HTTP_LINE_BYTES];
    loop {
        let mut remaining = client
            .wait_for_upstream(read_chunk_size(reader, &mut chunk_header))
            .await?;
        if remaining == 0 {
            client
                .wait_for_upstream(with_timeout(HEADER_TIMEOUT, read_trailers(reader)))
                .await?;
            if !pending.is_empty() {
                client.write_line(&pending).await?;
            }
            return with_timeout(WRITE_TIMEOUT, client.writer.write_all(b"0\r\n\r\n")).await;
        }

        let deadline = Instant::now() + BODY_TIMEOUT;
        while remaining > 0 {
            let limit = remaining.min(buffer.len());
            let read = client
                .wait_for_upstream(with_timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    reader.read(&mut buffer[..limit]),
                ))
                .await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete upstream SSE chunk",
                ));
            }
            remaining -= read;
            for fragment in buffer[..read].split_inclusive(|&byte| byte == b'\n') {
                if fragment.len() > MAX_SSE_LINE_BYTES - pending.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "upstream SSE line exceeds its byte limit",
                    ));
                }
                pending.extend_from_slice(fragment);
                if fragment.ends_with(b"\n") {
                    client.write_line(&pending).await?;
                    pending.clear();
                }
            }
        }
        let mut delimiter = [0u8; 2];
        client
            .wait_for_upstream(with_timeout(
                deadline.saturating_duration_since(Instant::now()),
                reader.read_exact(&mut delimiter),
            ))
            .await?;
        if delimiter != *b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed upstream SSE chunk delimiter",
            ));
        }
    }
}

async fn copy_sse_lines<R, W>(
    reader: &mut (impl AsyncBufRead + Unpin),
    client: &mut SseClient<'_, R, W>,
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = Vec::new();
    while client
        .wait_for_upstream(async { reader.fill_buf().await.map(|buffer| !buffer.is_empty()) })
        .await?
    {
        client
            .wait_for_upstream(with_timeout(
                BODY_TIMEOUT,
                read_bounded_line(reader, &mut line, MAX_SSE_LINE_BYTES),
            ))
            .await?;
        client.write_line(&line).await?;
    }
    Ok(())
}

pub(crate) async fn stream_sse_body(
    reader: &mut (impl AsyncBufRead + Unpin),
    client_reader: &mut (impl AsyncBufRead + Unpin),
    client_writer: &mut (impl AsyncWrite + Unpin),
    is_chunked: bool,
    length: Option<u64>,
    metrics: &AtomicMetrics,
) -> Result<(), ShieldError> {
    let mut client = SseClient {
        reader: client_reader,
        writer: client_writer,
        is_chunked,
        metrics,
        next_probe: None,
    };
    if is_chunked {
        copy_chunked_sse(reader, &mut client).await?;
    } else if let Some(length) = length {
        let mut limited = reader.take(length);
        copy_sse_lines(&mut limited, &mut client).await?;
        if limited.limit() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete upstream SSE body",
            )
            .into());
        }
    } else {
        copy_sse_lines(reader, &mut client).await?;
    }
    with_timeout(WRITE_TIMEOUT, client.writer.shutdown())
        .await
        .map_err(ShieldError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sse_masks_multiline_json_and_preserves_framing_across_chunks() {
        let data =
            "data:{\"id\":7,\"result\":{\"text\":\"café\\npassword=TEST-ONLY-sse\\nfin\"}}\r\n";
        let masked = data.replace("TEST-ONLY-sse", "[REDACTED:generic_secret]");
        let stream = format!("event: message\r\n{data}\r\n");
        // Split the JSON escape between two HTTP chunks.
        let (a, b) = stream.split_at(stream.find("\\n").unwrap() + 1);
        let chunks = format!("{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n", a.len(), b.len());
        for (input, chunked, length) in [
            (&stream, false, None),
            (&stream, false, Some(stream.len() as u64)),
            (&chunks, true, None),
        ] {
            let mut reader = tokio::io::BufReader::new(input.as_bytes());
            let (_tx, rx) = tokio::io::duplex(64);
            let mut client = Vec::new();
            let metrics = AtomicMetrics::new();
            stream_sse_body(
                &mut reader,
                &mut tokio::io::BufReader::new(rx),
                &mut client,
                chunked,
                length,
                &metrics,
            )
            .await
            .unwrap();
            let expected = if chunked {
                format!(
                    "10\r\nevent: message\r\n\r\n{:x}\r\n{masked}\r\n2\r\n\r\n\r\n0\r\n\r\n",
                    masked.len()
                )
            } else {
                format!("event: message\r\n{masked}\r\n")
            };
            assert_eq!(String::from_utf8(client).unwrap(), expected);
            assert_eq!(metrics.redacted_events.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn oversized_sse_line_is_rejected_in_both_framings() {
        let long_line = format!("data: {}\n", "x".repeat(MAX_SSE_LINE_BYTES));
        let (first, second) = long_line.split_at(long_line.len() / 2);
        let chunked = format!(
            "{:x}\r\n{first}\r\n{:x}\r\n{second}\r\n0\r\n\r\n",
            first.len(),
            second.len()
        );

        for (payload, is_chunked) in [(long_line.as_bytes(), false), (chunked.as_bytes(), true)] {
            let mut reader = tokio::io::BufReader::new(payload);
            let (_request_writer, request_reader) = tokio::io::duplex(1024);
            let mut request_reader = tokio::io::BufReader::new(request_reader);
            let mut client = Vec::new();
            let error = stream_sse_body(
                &mut reader,
                &mut request_reader,
                &mut client,
                is_chunked,
                None,
                &AtomicMetrics::new(),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(error, ShieldError::Io(err) if err.kind() == io::ErrorKind::InvalidData)
            );
            assert!(
                client.is_empty(),
                "an incomplete SSE line must not be forwarded"
            );
        }
    }
}
