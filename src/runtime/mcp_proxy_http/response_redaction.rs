use std::fmt;
use std::marker::PhantomData;

use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::http_transport::{BODY_TIMEOUT, header_values, with_timeout};
use crate::runtime::redaction::engine::redact_text_cow;

const MAX_RESPONSE_BYTES: u64 = 64 * 1024;

/// Choose an ID for response redaction or reject an unsupported call before forwarding it.
pub(super) fn plan_request(
    body: &[u8],
    request: &Value,
    redact_tools: &[String],
) -> Result<Option<Value>, Value> {
    if redact_tools.is_empty() {
        return Ok(None);
    }

    if let Some(items) = request.as_array() {
        let rejection = if serde_json::from_slice::<Vec<RoutingFields>>(body).is_err() {
            "Ambiguous or invalid JSON-RPC routing fields"
        } else if items.iter().any(|item| selects_tool(item, redact_tools)) {
            "Batch contains a tool that requires HTTP response redaction"
        } else {
            return Ok(None);
        };
        return Err(Value::Array(
            items
                .iter()
                .filter_map(|item| item.get("id"))
                .map(|id| request_error(id, rejection))
                .collect(),
        ));
    }

    // The guard and the upstream must agree on the name and ID of the tool
    // being called. Check duplicate routing fields without copying arguments.
    if request.is_object() && serde_json::from_slice::<RoutingFields>(body).is_err() {
        return Err(request_error(
            &Value::Null,
            "Ambiguous or invalid JSON-RPC routing fields",
        ));
    }
    if !selects_tool(request, redact_tools) {
        return Ok(None);
    }
    match request.get("id") {
        Some(id) if valid_id(id) => Ok(Some(id.clone())),
        Some(_) => Err(request_error(
            &Value::Null,
            "Tool requires a string or integer request ID for HTTP response redaction",
        )),
        None => Err(Value::Array(Vec::new())),
    }
}

fn selects_tool(request: &Value, redact_tools: &[String]) -> bool {
    request.get("method").and_then(Value::as_str) == Some("tools/call")
        && request
            .pointer("/params/name")
            .and_then(Value::as_str)
            .is_some_and(|name| redact_tools.iter().any(|tool| tool == name))
}

fn valid_id(id: &Value) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}

fn request_error(id: &Value, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32600, "message": message}})
}

#[derive(Deserialize)]
struct RoutingFields {
    #[serde(rename = "jsonrpc")]
    _jsonrpc: Option<IgnoredAny>,
    #[serde(rename = "id")]
    _id: Option<IgnoredAny>,
    #[serde(rename = "method")]
    _method: Option<IgnoredAny>,
    #[serde(rename = "params")]
    _params: Option<RoutingParams>,
}

struct RoutingParams;

impl<'de> Deserialize<'de> for RoutingParams {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ParamsVisitor;

        impl<'de> Visitor<'de> for ParamsVisitor {
            type Value = RoutingParams;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object or array of JSON-RPC parameters")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                #[derive(Deserialize)]
                struct NamedParams {
                    #[serde(rename = "name")]
                    _name: Option<IgnoredAny>,
                }
                NamedParams::deserialize(MapAccessDeserializer::new(map))?;
                Ok(RoutingParams)
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                while sequence.next_element::<IgnoredAny>()?.is_some() {}
                Ok(RoutingParams)
            }
        }

        deserializer.deserialize_any(ParamsVisitor)
    }
}

pub(super) enum InspectedBody {
    Original(Vec<u8>),
    Redacted(Vec<u8>),
}

impl InspectedBody {
    pub(super) fn changed_length(&self) -> Option<usize> {
        match self {
            Self::Original(_) => None,
            Self::Redacted(bytes) => Some(bytes.len()),
        }
    }

    pub(super) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Original(bytes) | Self::Redacted(bytes) => bytes,
        }
    }
}

pub(super) async fn inspect_body(
    upstream: &mut (impl AsyncRead + Unpin),
    status: u16,
    headers: &[String],
    length: Option<u64>,
    id: &Value,
) -> Result<InspectedBody, &'static str> {
    let Some(length) = length.filter(|&length| length != 0) else {
        return Err("unsupported_http_response");
    };
    if length > MAX_RESPONSE_BYTES {
        return Err("response_too_large");
    }
    if status != 200 || !supports_transformation(headers) {
        return Err("unsupported_http_response");
    }
    let mut body = vec![0; length as usize];
    with_timeout(BODY_TIMEOUT, upstream.read_exact(&mut body))
        .await
        .map_err(|_| "response_read_failed")?;

    // Typed deserialization rejects ambiguous duplicate keys and fields outside
    // the supported result shape before we can release the original bytes.
    let JsonObject(mut response): JsonObject<TextResponse> =
        serde_json::from_slice(&body).map_err(|_| "unsupported_tool_result")?;
    if response.jsonrpc != "2.0" || response.id != *id {
        return Err("invalid_json_rpc_response");
    }

    let mut changed = false;
    for JsonObject(item) in &mut response.result.0.content {
        let (redacted, redactions) = redact_text_cow(&item.text);
        if !redactions.is_empty() {
            item.text = redacted.into_owned();
            changed = true;
        }
    }
    if !changed {
        return Ok(InspectedBody::Original(body));
    }

    let redacted = serde_json::to_vec(&response).map_err(|_| "response_serialization_failed")?;
    if redacted.len() as u64 > MAX_RESPONSE_BYTES {
        return Err("response_too_large");
    }
    Ok(InspectedBody::Redacted(redacted))
}

fn supports_transformation(headers: &[String]) -> bool {
    let mut content_types = header_values(headers, "content-type");
    let Some(content_type) = content_types.next() else {
        return false;
    };
    let (media_type, parameters) = content_type.split_once(';').unwrap_or((content_type, ""));
    if !media_type.trim().eq_ignore_ascii_case("application/json")
        || content_types.next().is_some()
        || (!parameters.is_empty()
            && !parameters.split_once('=').is_some_and(|(name, value)| {
                name.trim().eq_ignore_ascii_case("charset")
                    && (value.trim().eq_ignore_ascii_case("utf-8")
                        || value.trim().eq_ignore_ascii_case("\"utf-8\""))
            }))
    {
        return false;
    }

    let prohibited_headers = [
        "transfer-encoding",
        "trailer",
        "content-range",
        "content-md5",
        "digest",
        "content-digest",
        "repr-digest",
        "signature",
        "signature-input",
    ];
    !prohibited_headers
        .iter()
        .any(|name| header_values(headers, name).next().is_some())
        && header_values(headers, "content-encoding")
            .all(|value| value.eq_ignore_ascii_case("identity"))
        && !header_values(headers, "cache-control")
            .flat_map(|value| value.split(','))
            .any(|directive| {
                let name = directive
                    .split_once('=')
                    .map_or(directive, |(name, _)| name);
                name.trim().eq_ignore_ascii_case("no-transform")
            })
}

pub(super) fn withheld_response(id: &Value, reason: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32003,
            "message": "AgentShield withheld the result. The upstream tool may already have executed.",
            "data": { "reason": reason, "upstream_may_have_executed": true }
        }
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TextResponse {
    jsonrpc: String,
    id: Value,
    result: JsonObject<TextResult>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TextResult {
    content: Vec<JsonObject<TextContent>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_error: Option<bool>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TextContent {
    #[serde(rename = "type")]
    kind: ContentType,
    text: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum ContentType {
    Text,
}

/// Serde's derived struct visitors also accept positional arrays. MCP requires objects.
#[derive(Serialize)]
#[serde(transparent)]
struct JsonObject<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = JsonObject<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(JsonObject)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}
