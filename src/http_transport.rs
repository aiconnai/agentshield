use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use url::{Position, Url};

pub(crate) const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
pub(crate) const MAX_HTTP_HEADERS: usize = 128;
pub(crate) const MAX_HTTP_BODY_BYTES: usize = 10 * 1024 * 1024;
pub(crate) const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const BODY_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_CONNECTIONS: usize = 64;
/// Fallback byte cap drained when rejecting requests with unknown or oversized framing.
pub(crate) const REJECT_DRAIN_FALLBACK_BYTES: usize = 64 * 1024;
/// Bounded wait when draining unread client body bytes after half-closing the write side.
pub(crate) const REJECT_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_DNS_QUERIES: usize = 16;
static ACTIVE_DNS_QUERIES: AtomicUsize = AtomicUsize::new(0);

const OVER_CAPACITY: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Accept a bounded number of connections. Cancelling the listener also closes
/// its accepted connections, including active streams.
pub(crate) async fn serve_connections<F, Fut>(listener: TcpListener, handle: F)
where
    F: Fn(TcpStream, SocketAddr) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            result = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(err)) = result {
                    tracing::warn!("HTTP proxy connection task ended unexpectedly: {err}");
                }
            }
            result = listener.accept() => match result {
                Ok((stream, peer)) if connections.len() < MAX_CONNECTIONS => {
                    connections.spawn(handle(stream, peer));
                }
                Ok((mut stream, _)) => {
                    let _ = with_timeout(Duration::from_millis(20), async {
                        stream.write_all(OVER_CAPACITY).await?;
                        stream.shutdown().await
                    }).await;
                }
                Err(err) => {
                    tracing::warn!("HTTP proxy failed to accept a connection: {err}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

pub(crate) async fn with_timeout<T>(
    limit: Duration,
    operation: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::time::timeout(limit, operation)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP proxy I/O timed out"))?
}

/// Do system DNS on a bounded set of blocking tasks. A timed-out caller
/// releases its connection, while the DNS permit stays with the OS lookup.
pub(crate) async fn resolve_upstream_host(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let permit = ActiveDnsQuery::acquire(&ACTIVE_DNS_QUERIES)?;
    let host = host.to_owned();
    let query = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        (host.as_str(), port)
            .to_socket_addrs()
            .map(|addresses| addresses.collect())
    });
    with_timeout(CONNECT_TIMEOUT, async {
        query.await.map_err(io::Error::other)?
    })
    .await
}

struct ActiveDnsQuery<'a>(&'a AtomicUsize);

impl<'a> ActiveDnsQuery<'a> {
    fn acquire(counter: &'a AtomicUsize) -> io::Result<Self> {
        counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < MAX_DNS_QUERIES).then_some(count + 1)
            })
            .map_err(|_| {
                io::Error::new(io::ErrorKind::WouldBlock, "HTTP proxy DNS capacity reached")
            })?;
        Ok(Self(counter))
    }
}

impl Drop for ActiveDnsQuery<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Read one line using a fixed byte budget, including any newline. A partial
/// line at EOF is returned so the caller can decide whether EOF is valid.
pub(crate) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    line: &mut Vec<u8>,
    limit: usize,
) -> io::Result<()> {
    line.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(());
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let count = newline.map_or(available.len(), |index| index + 1);
        if count > limit - line.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP proxy line exceeds its byte limit",
            ));
        }
        line.extend_from_slice(&available[..count]);
        reader.consume(count);
        if newline.is_some() {
            return Ok(());
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum HeadReadError {
    #[error("HTTP connection closed before sending a message")]
    Eof,
    #[error("HTTP head timed out")]
    Timeout,
    #[error("HTTP head exceeds its size limit")]
    TooLarge,
    #[error("malformed HTTP head")]
    Malformed,
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub(crate) struct HttpHead {
    pub(crate) start_line: String,
    pub(crate) headers: Vec<String>,
}

pub(crate) async fn read_http_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<HttpHead, HeadReadError> {
    tokio::time::timeout(timeout, read_head(reader, max_bytes))
        .await
        .unwrap_or(Err(HeadReadError::Timeout))
}

async fn read_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<HttpHead, HeadReadError> {
    let mut remaining = max_bytes;
    let mut raw = Vec::new();
    let mut start_line = None;
    let mut headers = Vec::new();
    loop {
        read_bounded_line(reader, &mut raw, remaining.min(MAX_HTTP_LINE_BYTES))
            .await
            .map_err(|err| match err.kind() {
                io::ErrorKind::InvalidData => HeadReadError::TooLarge,
                _ => HeadReadError::Io(err),
            })?;
        if raw.is_empty() && start_line.is_none() {
            return Err(HeadReadError::Eof);
        }
        remaining -= raw.len();
        let bytes = raw.strip_suffix(b"\r\n").ok_or(HeadReadError::Malformed)?;
        let line = std::str::from_utf8(bytes).map_err(|_| HeadReadError::Malformed)?;
        if start_line.is_none() {
            start_line = Some(line.to_string());
        } else if line.is_empty() {
            return Ok(HttpHead {
                start_line: start_line.unwrap_or_default(),
                headers,
            });
        } else {
            if headers.len() == MAX_HTTP_HEADERS {
                return Err(HeadReadError::TooLarge);
            }
            headers.push(line.to_string());
        }
    }
}

pub(crate) fn parse_request_line(line: &str) -> Option<(&str, &str, &str)> {
    let mut parts = line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || !is_token(method)
        || target.is_empty()
        || !target.bytes().all(|byte| byte.is_ascii_graphic())
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return None;
    }
    Some((method, target, version))
}

pub(crate) fn header_field(line: &str) -> Option<(&str, &str)> {
    let (name, value) = line.split_once(':')?;
    if !is_token(name)
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
    {
        return None;
    }
    Some((name, value.trim_matches([' ', '\t'])))
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == 0x60 || b"!#$%&'*+-.^_|~".contains(&byte)
        })
}

pub(crate) fn header_values<'a>(
    headers: &'a [String],
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    headers.iter().filter_map(move |line| {
        let (field, value) = header_field(line)?;
        field.eq_ignore_ascii_case(name).then_some(value)
    })
}

/// Header field names nominated as hop-by-hop via `Connection:` (RFC 9110 §7.6.1).
///
/// Message-framing headers (`Content-Length`, `Transfer-Encoding`) are excluded
/// so a peer cannot desynchronize framing by listing them in `Connection:`.
pub(crate) fn connection_header_tokens(headers: &[String]) -> Vec<String> {
    let mut tokens = Vec::new();
    for value in header_values(headers, "connection") {
        for raw in value.split(',') {
            let token = raw.trim_matches([' ', '\t']);
            if token.is_empty()
                || token.eq_ignore_ascii_case("content-length")
                || token.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            if !tokens
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(token))
            {
                tokens.push(token.to_ascii_lowercase());
            }
        }
    }
    tokens
}

/// Whether `name` is an RFC 9110 hop-by-hop header (excluding `Transfer-Encoding`,
/// which callers validate and forward/reject explicitly) or named in `Connection:`.
pub(crate) fn is_hop_by_hop_header(name: &str, connection_tokens: &[String]) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("upgrade")
        || connection_tokens
            .iter()
            .any(|token| name.eq_ignore_ascii_case(token))
}

/// Drain up to `max_bytes` from `reader` with a short timeout after sending an
/// error response and half-closing the write side, preventing unread client
/// body bytes in `SO_RCVBUF` from triggering a TCP `RST` (`ECONNRESET`) on close.
pub(crate) async fn drain_request_body<R: AsyncReadExt + Unpin>(reader: &mut R, max_bytes: usize) {
    if max_bytes == 0 {
        return;
    }
    let mut limited = reader.take(max_bytes as u64);
    let _ = tokio::time::timeout(
        REJECT_DRAIN_TIMEOUT,
        tokio::io::copy(&mut limited, &mut tokio::io::sink()),
    )
    .await;
}

/// Consume bounded informational responses and return the final response head.
pub(crate) async fn read_final_response<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<(HttpHead, u16), HeadReadError> {
    tokio::time::timeout(timeout, async {
        for _ in 0..=4 {
            let head = read_head(reader, max_bytes).await?;
            let (version, rest) = head
                .start_line
                .split_once(' ')
                .ok_or(HeadReadError::Malformed)?;
            let status = rest.split(' ').next().ok_or(HeadReadError::Malformed)?;
            if !matches!(version, "HTTP/1.0" | "HTTP/1.1")
                || status.len() != 3
                || !status.bytes().all(|byte| byte.is_ascii_digit())
                || head
                    .start_line
                    .bytes()
                    .any(|byte| byte.is_ascii_control() && byte != b'\t')
                || head.headers.iter().any(|line| header_field(line).is_none())
            {
                return Err(HeadReadError::Malformed);
            }
            match status.parse::<u16>() {
                Ok(status @ 200..=599) => return Ok((head, status)),
                Ok(100 | 102..=199) => {}
                _ => return Err(HeadReadError::Malformed),
            }
        }
        Err(HeadReadError::Malformed)
    })
    .await
    .unwrap_or(Err(HeadReadError::Timeout))
}

pub(crate) fn validate_http_destination(url: &Url) -> Result<(), &'static str> {
    if url.scheme() != "http" {
        return Err("upstream target must use http:// (HTTPS upstreams are unsupported)");
    }
    if url.host().is_none() || url.port() == Some(0) {
        return Err("upstream target requires a hostname and a valid port");
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err("upstream target must not contain credentials or a fragment");
    }
    Ok(())
}

pub(crate) fn http_authority(url: &Url) -> &str {
    &url[Position::BeforeHost..Position::AfterPort]
}

pub(crate) fn wants_continue(headers: &[String]) -> Result<bool, ()> {
    let mut wants_continue = false;
    for expectation in header_values(headers, "expect") {
        if !expectation.eq_ignore_ascii_case("100-continue") {
            return Err(());
        }
        wants_continue = true;
    }
    Ok(wants_continue)
}

fn parse_content_length(value: &str) -> Option<u64> {
    let mut agreed = None;
    for part in value.split(',') {
        let token = part.trim_matches([' ', '\t']);
        if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let parsed = token.parse().ok()?;
        if agreed.is_some_and(|previous| previous != parsed) {
            return None;
        }
        agreed = Some(parsed);
    }
    agreed
}

/// Read all Content-Length fields and require agreement on a single value.
pub(crate) fn content_length(headers: &[String]) -> Result<Option<u64>, ()> {
    let mut agreed = None;
    for value in header_values(headers, "content-length") {
        let parsed = parse_content_length(value).ok_or(())?;
        if agreed.is_some_and(|previous| previous != parsed) {
            return Err(());
        }
        agreed = Some(parsed);
    }
    Ok(agreed)
}

/// Relay a finite HTTP body without buffering it. With a Content-Length,
/// stop at the message boundary and detect a premature upstream disconnect.
pub(crate) async fn copy_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    length: Option<u64>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if let Some(length) = length {
        let copied = tokio::io::copy(&mut reader.take(length), writer).await?;
        if copied != length {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete HTTP message body",
            ));
        }
    } else {
        tokio::io::copy(reader, writer).await?;
    }
    Ok(())
}

/// Relay an HTTP response with per-read and per-write deadlines. Keep
/// sending a healthy response even if its total transfer takes longer.
pub(crate) async fn relay_response_body(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    mut length: Option<u64>,
) -> io::Result<()> {
    let mut buffer = [0; MAX_HTTP_LINE_BYTES];
    while length != Some(0) {
        let limit = length
            .unwrap_or(buffer.len() as u64)
            .min(buffer.len() as u64) as usize;
        let count = with_timeout(BODY_TIMEOUT, reader.read(&mut buffer[..limit])).await?;
        if count == 0 {
            return if length.is_some() {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete HTTP response body",
                ))
            } else {
                Ok(())
            };
        }
        with_timeout(WRITE_TIMEOUT, writer.write_all(&buffer[..count])).await?;
        if let Some(bytes_remaining) = &mut length {
            *bytes_remaining -= count as u64;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, BufReader};

    #[test]
    fn http_authority_preserves_ports_and_ipv6_brackets() {
        for (target, authority) in [
            ("http://127.0.0.1:1234/mcp", "127.0.0.1:1234"),
            ("http://[::1]:1234/mcp", "[::1]:1234"),
            ("http://[::1]/mcp", "[::1]"),
        ] {
            let target = Url::parse(target).unwrap();
            validate_http_destination(&target).unwrap();
            assert_eq!(http_authority(&target), authority);
        }
    }

    #[tokio::test]
    async fn incomplete_head_times_out_and_body_copy_requires_completion() {
        let (mut writer, reader) = tokio::io::duplex(1024);
        writer.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
        let mut reader = BufReader::new(reader);
        let error = read_http_head(&mut reader, 1024, Duration::from_millis(20)).await;
        assert!(matches!(error, Err(HeadReadError::Timeout)));

        writer.write_all(b"ok").await.unwrap();
        let mut sink = tokio::io::sink();
        let operation = copy_body(&mut reader, &mut sink, Some(3));
        let error = with_timeout(Duration::from_millis(20), operation)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn dns_work_keeps_its_admission_after_caller_deadline() {
        static WORK: AtomicUsize = AtomicUsize::new(0);
        let permit = ActiveDnsQuery::acquire(&WORK).unwrap();
        let (release, wait_for_release) = std::sync::mpsc::channel::<()>();
        let job = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _ = wait_for_release.recv();
        });
        let error = with_timeout(Duration::from_millis(20), async {
            job.await.map_err(io::Error::other)
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(WORK.load(Ordering::Relaxed), 1);
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while WORK.load(Ordering::Relaxed) != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("DNS work did not release its admission when complete");
    }

    #[tokio::test]
    async fn connection_limit_refuses_excess_and_listener_drop_closes_workers() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(serve_connections(listener, |mut stream, _| async move {
                stream.write_all(b"ready").await.unwrap();
                let mut buffer = [0; 1];
                let _ = stream.read(&mut buffer).await;
            }));

            let mut accepted = Vec::new();
            for _ in 0..MAX_CONNECTIONS {
                let mut client = TcpStream::connect(addr).await.unwrap();
                let mut ready = [0; 5];
                client.read_exact(&mut ready).await.unwrap();
                assert_eq!(&ready, b"ready");
                accepted.push(client);
            }

            let mut excess = TcpStream::connect(addr).await.unwrap();
            let mut response = Vec::new();
            excess.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, OVER_CAPACITY);

            server.abort();
            assert!(server.await.unwrap_err().is_cancelled());
            assert_eq!(accepted[0].read(&mut [0; 1]).await.unwrap(), 0);
        })
        .await
        .expect("HTTP admission and cancellation should finish promptly");
    }
}
