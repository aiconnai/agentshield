use std::borrow::Cow;

use once_cell::sync::Lazy;
use regex::Regex;
use serde::de::IgnoredAny;

use super::RedactionKind;
use super::engine::redact_text_cow;
use super::patterns::{TRANSPORT_AWS_SECRET_KEY, TRANSPORT_GENERIC_SECRET_KEY};
use super::types::replacement_for_key_redacted_value;

// Only used after serde has validated the line. Work on original token spans
// so replacing one string cannot round numeric IDs, reorder keys, collapse
// duplicate fields, or change the line ending.
static JSON_TOKEN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#""(?:[^"\\]|\\.)*"|[\[\]{}:,]|[^\s\[\]{},:"]+"#).expect("valid JSON token pattern")
});

const JSON_SCHEMA_KEYWORDS: &[&str] = &[
    "$ref",
    "$schema",
    "additionalProperties",
    "allOf",
    "anyOf",
    "const",
    "default",
    "deprecated",
    "description",
    "enum",
    "examples",
    "format",
    "items",
    "maxLength",
    "maximum",
    "minLength",
    "minimum",
    "not",
    "nullable",
    "oneOf",
    "pattern",
    "properties",
    "readOnly",
    "required",
    "title",
    "type",
    "writeOnly",
];

#[derive(Clone, Copy)]
enum ContainerFrame {
    Object {
        inherited_secret: Option<RedactionKind>,
        expecting_key: bool,
    },
    Array {
        inherited_secret: Option<RedactionKind>,
    },
}

impl ContainerFrame {
    fn inherited_secret(self) -> Option<RedactionKind> {
        match self {
            Self::Object {
                inherited_secret, ..
            }
            | Self::Array { inherited_secret } => inherited_secret,
        }
    }
}

fn decode_string(raw: &str) -> serde_json::Result<Cow<'_, str>> {
    if raw.contains('\\') {
        serde_json::from_str(raw).map(Cow::Owned)
    } else {
        Ok(Cow::Borrowed(&raw[1..raw.len() - 1]))
    }
}

fn scalar_secret_kind(key: &str) -> Option<RedactionKind> {
    if TRANSPORT_AWS_SECRET_KEY.is_match(key) {
        Some(RedactionKind::AwsSecretAccessKey)
    } else if TRANSPORT_GENERIC_SECRET_KEY.is_match(key) {
        Some(RedactionKind::GenericSecret)
    } else {
        None
    }
}

/// Detect JSON Schema property objects such as `{"token": {"type": "string"}}`
/// so schema introspection responses are not mistaken for credential maps while
/// still redacting real nested secret objects (`{"credentials": {"val": "..."}}`).
fn looks_like_json_schema_object(slice_from_brace: &str) -> bool {
    let mut stream =
        serde_json::Deserializer::from_str(slice_from_brace).into_iter::<serde_json::Value>();
    let Some(Ok(serde_json::Value::Object(map))) = stream.next() else {
        return false;
    };
    if map.is_empty() {
        return false;
    }
    let has_schema_anchor = map.contains_key("type") || map.contains_key("$ref");
    has_schema_anchor
        && map
            .keys()
            .all(|k| JSON_SCHEMA_KEYWORDS.contains(&k.as_str()))
}

/// Inspect one downstream stdio line or the payload of one SSE data field.
/// Return the number of masks, not offsets into unrelated decoded strings.
pub(crate) fn redact_transport_line(line: &str) -> (Cow<'_, str>, usize) {
    if !line.trim_start().starts_with(['{', '[', '"'])
        || serde_json::from_str::<IgnoredAny>(line).is_err()
    {
        let (redacted, redactions) = redact_text_cow(line);
        return (redacted, redactions.len());
    }

    let mut output = String::new();
    let mut cursor = 0;
    let mut count = 0;
    let mut stack: Vec<ContainerFrame> = Vec::new();
    let mut pending_value_secret: Option<RedactionKind> = None;

    for token in JSON_TOKEN.find_iter(line) {
        let raw = token.as_str();
        match raw {
            "{" => {
                let effective = pending_value_secret
                    .take()
                    .or_else(|| stack.last().and_then(|f| f.inherited_secret()));
                let inherited_secret = if effective.is_some()
                    && looks_like_json_schema_object(&line[token.start()..])
                {
                    None
                } else {
                    effective
                };
                stack.push(ContainerFrame::Object {
                    inherited_secret,
                    expecting_key: true,
                });
                continue;
            }
            "[" => {
                let inherited_secret = pending_value_secret
                    .take()
                    .or_else(|| stack.last().and_then(|f| f.inherited_secret()));
                stack.push(ContainerFrame::Array { inherited_secret });
                continue;
            }
            "}" | "]" => {
                pending_value_secret = None;
                stack.pop();
                continue;
            }
            ":" => {
                if let Some(ContainerFrame::Object { expecting_key, .. }) = stack.last_mut() {
                    *expecting_key = false;
                }
                continue;
            }
            "," => {
                pending_value_secret = None;
                if let Some(ContainerFrame::Object { expecting_key, .. }) = stack.last_mut() {
                    *expecting_key = true;
                }
                continue;
            }
            _ => {}
        }

        let is_object_key = matches!(
            stack.last(),
            Some(ContainerFrame::Object {
                expecting_key: true,
                ..
            })
        );

        if is_object_key && raw.starts_with('"') {
            let inherited = stack.last().and_then(|f| f.inherited_secret());
            let replacement = match decode_string(raw) {
                Ok(text) => {
                    pending_value_secret = scalar_secret_kind(&text).or(inherited);
                    let (redacted, redactions) = redact_text_cow(&text);
                    if redactions.is_empty() {
                        continue;
                    }
                    count += redactions.len();
                    redacted.into_owned()
                }
                Err(_) => {
                    pending_value_secret = inherited;
                    count += 1;
                    replacement_for_key_redacted_value(RedactionKind::GenericSecret).to_owned()
                }
            };
            output.push_str(&line[cursor..token.start()]);
            output
                .push_str(&serde_json::to_string(&replacement).expect("strings serialize to JSON"));
            cursor = token.end();
            continue;
        }

        // Value token (object value, array element, or top-level scalar).
        let active_secret = pending_value_secret
            .take()
            .or_else(|| stack.last().and_then(|f| f.inherited_secret()));

        let replacement = if let Some(kind) = active_secret {
            if matches!(raw, "null" | "true" | "false" | "\"\"") {
                continue;
            }
            count += 1;
            replacement_for_key_redacted_value(kind).to_owned()
        } else if !raw.starts_with('"') {
            continue;
        } else if let Ok(text) = decode_string(raw) {
            let (redacted, redactions) = redact_text_cow(&text);
            if redactions.is_empty() {
                continue;
            }
            count += redactions.len();
            redacted.into_owned()
        } else {
            // IgnoredAny can skip an unpaired UTF-16 surrogate. Never
            // fall back to inspecting the escaped spelling in that case.
            count += 1;
            replacement_for_key_redacted_value(RedactionKind::GenericSecret).to_owned()
        };
        output.push_str(&line[cursor..token.start()]);
        output.push_str(&serde_json::to_string(&replacement).expect("strings serialize to JSON"));
        cursor = token.end();
    }
    if count == 0 {
        return (Cow::Borrowed(line), 0);
    }
    output.push_str(&line[cursor..]);
    (Cow::Owned(output), count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_each_batch_value_and_preserves_unrelated_bytes() {
        let input = concat!(
            r#"[ { "id":18446744073709551617, "text":"\u00e9\u000apass\u0077ord=\"TEST-ONLY A\"\nend" },"#,
            r#"{"id":"s-2","error":{"message":"first\tsecret=TEST-ONLY-B\nlast"}} ]"#,
            "\r\n"
        );
        let (output, count) = redact_transport_line(input);
        assert_eq!(count, 2);
        assert_eq!(
            output,
            concat!(
                r#"[ { "id":18446744073709551617, "text":"é\npassword=\"[REDACTED:generic_secret]\"\nend" },"#,
                r#"{"id":"s-2","error":{"message":"first\tsecret=[REDACTED:generic_secret]\nlast"}} ]"#,
                "\r\n"
            )
        );
    }

    #[test]
    fn masks_sensitive_fields_without_collapsing_duplicate_keys_or_scrubbing_session_ids() {
        let line = r#"{"token":"TEST-ONLY","token":"A\"B","p\u0077d":123,"aws_secret_access_key":"fake","sessionId":"abc"}"#;
        let (output, count) = redact_transport_line(line);
        assert_eq!(count, 4);
        assert_eq!(
            output,
            r#"{"token":"[REDACTED:generic_secret]","token":"[REDACTED:generic_secret]","p\u0077d":"[REDACTED:generic_secret]","aws_secret_access_key":"[REDACTED:aws_secret_access_key]","sessionId":"abc"}"#
        );
    }

    #[test]
    fn propagates_secret_context_through_nested_containers_and_underscore_prefixes() {
        let line = r#"{"password":["s1",42,null,true],"credentials":{"nested":["a","b"],"flag":false},"DB_PASSWORD":"p1","_PASSWORD":"p2"}"#;
        let (output, count) = redact_transport_line(line);
        assert_eq!(count, 6);
        assert_eq!(
            output,
            r#"{"password":["[REDACTED:generic_secret]","[REDACTED:generic_secret]",null,true],"credentials":{"nested":["[REDACTED:generic_secret]","[REDACTED:generic_secret]"],"flag":false},"DB_PASSWORD":"[REDACTED:generic_secret]","_PASSWORD":"[REDACTED:generic_secret]"}"#
        );
    }

    #[test]
    fn undecodable_json_string_is_withheld_without_changing_its_neighbors() {
        let line = r#"{"text":"\ud800\npassword=TEST-ONLY","id":3}"#;
        let (output, count) = redact_transport_line(line);
        assert_eq!(count, 1);
        assert_eq!(output, r#"{"text":"[REDACTED:generic_secret]","id":3}"#);
    }

    #[test]
    fn respects_text_assignment_boundaries_on_prefixed_field_names() {
        let line = r#"{"x-token":"TEST-ONLY","nested.password":"TEST-ONLY","DB_PASSWORD":"TEST-ONLY","_PASSWORD":"TEST-ONLY","tokenize":"ok","sessionId":"abc"}"#;
        let (output, count) = redact_transport_line(line);
        assert_eq!(count, 4);
        assert_eq!(
            output,
            line.replace("TEST-ONLY", "[REDACTED:generic_secret]")
        );
    }

    #[test]
    fn unchanged_json_is_byte_exact_including_final_line_without_newline() {
        let line =
            r#"  {"id":"\u0061","result":{"token":{"type":"string"},"text":"a\\b\nc","n":1.00}} "#;
        assert!(matches!(redact_transport_line(line), (Cow::Borrowed(s), 0) if s == line));
        let plain = "ordinary status line without secrets\n";
        assert!(matches!(redact_transport_line(plain), (Cow::Borrowed(s), 0) if s == plain));
    }

    #[test]
    fn plain_text_and_invalid_json_keep_existing_text_redaction() {
        for line in [
            "hello password=TEST-ONLY\n",
            "{bad json password=TEST-ONLY\r\n",
            "DB_PASSWORD=TEST-ONLY\n",
            "_PASSWORD=TEST-ONLY\n",
        ] {
            let (output, count) = redact_transport_line(line);
            assert_eq!(count, 1, "line: {line:?}");
            assert_eq!(
                output,
                line.replace("TEST-ONLY", "[REDACTED:generic_secret]")
            );
        }
    }
}
