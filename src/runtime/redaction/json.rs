use serde_json::Value;

use super::engine::redact_text_cow;
use super::types::{Redaction, RedactionKind, replacement_for_key_redacted_value};

pub fn redact_runtime_event(
    event: crate::runtime::RuntimeEvent,
) -> (crate::runtime::RuntimeEvent, Vec<Redaction>) {
    // Destructure exhaustively so a newly-added field is a compile error here
    // rather than a silent redaction bypass (deny-by-default). Non-secret
    // fields are listed explicitly to acknowledge they carry no secrets.
    let crate::runtime::RuntimeEvent {
        schema_version,
        source,
        action,
        mut tool_name,
        mut command,
        mut url,
        mut path,
        mut arguments,
        redacted: _, // never trust the caller-supplied flag; recomputed below.
    } = event;

    let mut redactions = Vec::new();
    redact_optional_string(&mut tool_name, &mut redactions);
    redact_optional_string(&mut command, &mut redactions);
    redact_optional_string(&mut url, &mut redactions);
    redact_optional_string(&mut path, &mut redactions);
    redact_json_strings(&mut arguments, &mut redactions);

    let event = crate::runtime::RuntimeEvent {
        schema_version,
        source,
        action,
        tool_name,
        command,
        url,
        path,
        arguments,
        // Authoritative: reflects what redaction actually did, ignoring any
        // attacker-set input value.
        redacted: !redactions.is_empty(),
    };

    (event, redactions)
}

pub(crate) fn redact_optional_string(value: &mut Option<String>, redactions: &mut Vec<Redaction>) {
    if let Some(text) = value {
        let (redacted, found) = redact_text_cow(text);
        if !found.is_empty() {
            *text = redacted.into_owned();
            redactions.extend(found);
        }
    }
}

/// Maximum JSON nesting depth `redact_json_value` will descend.
///
/// Bounds the recursion so an attacker-controlled, deeply nested `arguments`
/// payload cannot stack-overflow the process. A guard-page overflow is an
/// uncatchable abort, which for the runtime guard is a fail-open (the guard
/// dies instead of redacting), so this limit fails *closed*: at the cap we
/// stop descending and scrub the remaining subtree wholesale via
/// [`redact_overflowed_subtree`] rather than recursing further.
pub(crate) const MAX_JSON_REDACTION_DEPTH: usize = 256;

pub(crate) fn redact_json_strings(value: &mut Value, redactions: &mut Vec<Redaction>) {
    redact_json_value(value, None, 0, redactions);
}

pub(crate) fn redact_json_value(
    value: &mut Value,
    inherited_secret_kind: Option<RedactionKind>,
    depth: usize,
    redactions: &mut Vec<Redaction>,
) {
    if depth >= MAX_JSON_REDACTION_DEPTH {
        // Fail closed: do not recurse past the bound. Scrub any string values
        // in the remaining subtree so nothing leaks, then stop descending.
        redact_overflowed_subtree(value, inherited_secret_kind, redactions);
        return;
    }
    match value {
        Value::String(text) => {
            if let Some(kind) = inherited_secret_kind {
                if !text.is_empty() {
                    let original_len = text.len();
                    *text = replacement_for_key_redacted_value(kind).to_string();
                    redactions.push(Redaction {
                        kind,
                        start: 0,
                        end: original_len,
                    });
                }
            } else {
                let (redacted, found) = redact_text_cow(text);
                if !found.is_empty() {
                    *text = redacted.into_owned();
                    redactions.extend(found);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item, inherited_secret_kind, depth + 1, redactions);
            }
        }
        Value::Object(entries) => {
            for (key, entry) in entries.iter_mut() {
                let secret_kind = secret_kind_for_json_key(key).or(inherited_secret_kind);
                redact_json_value(entry, secret_kind, depth + 1, redactions);
            }
        }
        // A numeric value under a secret-like key (e.g. {"pin": 1234}) is still
        // a secret — replace it with a redacted string so it does not leak.
        Value::Number(_) => redact_secret_scalar(value, inherited_secret_kind, redactions),
        Value::Null | Value::Bool(_) => {}
    }
}

/// Replace a non-string scalar that sits under a secret-like key with a redacted
/// string placeholder. No-op when there is no inherited secret context.
pub(crate) fn redact_secret_scalar(
    value: &mut Value,
    inherited_secret_kind: Option<RedactionKind>,
    redactions: &mut Vec<Redaction>,
) {
    if let Some(kind) = inherited_secret_kind {
        let original_len = value.to_string().len();
        *value = Value::String(replacement_for_key_redacted_value(kind).to_string());
        redactions.push(Redaction {
            kind,
            start: 0,
            end: original_len,
        });
    }
}

/// Scrub every string in `value`'s subtree without recursing, used when the
/// recursion depth bound is hit. Walks the subtree with an explicit stack so a
/// pathologically deep payload cannot overflow the native stack here either.
/// Fails closed: keys with no secret context still get the generic
/// [`redact_text`] pass, and any secret context inherited from above is
/// applied wholesale to descendant strings.
pub(crate) fn redact_overflowed_subtree(
    value: &mut Value,
    inherited_secret_kind: Option<RedactionKind>,
    redactions: &mut Vec<Redaction>,
) {
    let mut stack: Vec<(&mut Value, Option<RedactionKind>)> = vec![(value, inherited_secret_kind)];
    while let Some((node, secret_kind)) = stack.pop() {
        match node {
            Value::String(text) => {
                if let Some(kind) = secret_kind {
                    if !text.is_empty() {
                        let original_len = text.len();
                        *text = replacement_for_key_redacted_value(kind).to_string();
                        redactions.push(Redaction {
                            kind,
                            start: 0,
                            end: original_len,
                        });
                    }
                } else {
                    let (redacted, found) = redact_text_cow(text);
                    if !found.is_empty() {
                        *text = redacted.into_owned();
                        redactions.extend(found);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    stack.push((item, secret_kind));
                }
            }
            Value::Object(entries) => {
                for (key, entry) in entries.iter_mut() {
                    let kind = secret_kind_for_json_key(key).or(secret_kind);
                    stack.push((entry, kind));
                }
            }
            Value::Number(_) => redact_secret_scalar(node, secret_kind, redactions),
            Value::Null | Value::Bool(_) => {}
        }
    }
}

pub(crate) fn secret_kind_for_json_key(key: &str) -> Option<RedactionKind> {
    if eq_compact_ascii_ignore_case(key, b"awssecretaccesskey")
        || eq_compact_ascii_ignore_case(key, b"secretaccesskey")
    {
        return Some(RedactionKind::AwsSecretAccessKey);
    }

    let mut found_generic = eq_compact_ascii_ignore_case(key, b"apikey")
        || eq_compact_ascii_ignore_case(key, b"accesskey")
        || eq_compact_ascii_ignore_case(key, b"privatekey");

    let mut prev2: Option<&str> = None;
    let mut prev1: Option<&str> = None;

    for token in ascii_alnum_tokens(key) {
        if let (Some(p2), Some(p1)) = (prev2, prev1)
            && p2.eq_ignore_ascii_case("secret")
            && p1.eq_ignore_ascii_case("access")
            && token.eq_ignore_ascii_case("key")
        {
            return Some(RedactionKind::AwsSecretAccessKey);
        }

        if !found_generic {
            if let Some(p1) = prev1
                && token.eq_ignore_ascii_case("key")
                && (p1.eq_ignore_ascii_case("api")
                    || p1.eq_ignore_ascii_case("access")
                    || p1.eq_ignore_ascii_case("private"))
            {
                found_generic = true;
            } else if is_generic_secret_token(token) {
                found_generic = true;
            }
        }

        prev2 = prev1;
        prev1 = Some(token);
    }

    found_generic.then_some(RedactionKind::GenericSecret)
}

fn eq_compact_ascii_ignore_case(key: &str, expected_lower: &[u8]) -> bool {
    let mut iter = key.bytes().filter(u8::is_ascii_alphanumeric);
    for &expected in expected_lower {
        match iter.next() {
            Some(byte) if byte.to_ascii_lowercase() == expected => {}
            _ => return false,
        }
    }
    iter.next().is_none()
}

fn ascii_alnum_tokens(key: &str) -> impl Iterator<Item = &str> {
    key.split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
}

fn is_generic_secret_token(token: &str) -> bool {
    [
        "secret",
        "password",
        "passwd",
        "pwd",
        "token",
        "credential",
        "credentials",
        "auth",
        "authorization",
        "bearer",
        "cookie",
        "session",
        "sessionid",
    ]
    .iter()
    .any(|keyword| token.eq_ignore_ascii_case(keyword))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_alloc_secret_key_classifier_matches_expected_kinds() {
        assert_eq!(
            secret_kind_for_json_key("AWS_SECRET_ACCESS_KEY"),
            Some(RedactionKind::AwsSecretAccessKey)
        );
        assert_eq!(
            secret_kind_for_json_key("awsSecretAccessKey"),
            Some(RedactionKind::AwsSecretAccessKey)
        );
        assert_eq!(
            secret_kind_for_json_key("my.secret-access_key"),
            Some(RedactionKind::AwsSecretAccessKey)
        );
        for generic in [
            "apiKey",
            "x-api-key",
            "private_key",
            "access.key",
            "Authorization",
            "user_password",
            "sessionId",
            "cookie",
            "bearer",
            "auth",
            "credentials",
        ] {
            assert_eq!(
                secret_kind_for_json_key(generic),
                Some(RedactionKind::GenericSecret),
                "expected GenericSecret for {generic}"
            );
        }
        for benign in [
            "jsonrpc",
            "method",
            "params",
            "tokenize",
            "author",
            "secretarial",
            "monkey",
            "primary_key",
        ] {
            assert_eq!(
                secret_kind_for_json_key(benign),
                None,
                "unexpected classification for {benign}"
            );
        }
    }
}
