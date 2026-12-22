//! HTTP / SSE MCP proxy guard mode (AGENT-21, milestone v0.9.3).
//!
//! An HTTP reverse-proxy that intercepts MCP JSON-RPC requests over HTTP/SSE,
//! inspecting tool calls (`tools/call`) against runtime policies, blocking
//! unauthorized operations, and sanitizing sensitive secrets from outgoing
//! Server-Sent Event (SSE) streams in real time.

mod audit;
pub(crate) mod forward;
mod response_redaction;
pub(crate) mod server;
pub(crate) mod sse;
pub(crate) mod types;

pub use server::{run_http_sse_proxy, run_http_sse_proxy_with_response_redaction};
pub use types::{HttpAuditEvent, HttpSseProxyConfig, ProxyMetrics};

#[cfg(test)]
mod tests;
