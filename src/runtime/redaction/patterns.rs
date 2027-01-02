use once_cell::sync::Lazy;
use regex::{Regex, RegexSet};

const OPENAI_API_KEY_PAT: &str = r"sk-[A-Za-z0-9_-]{20,}";
const GITHUB_TOKEN_PAT: &str = r"(?:gh[opusr]_|github_pat_)[A-Za-z0-9_]{20,}";
const AWS_ACCESS_KEY_ID_PAT: &str = r"AKIA[0-9A-Z]{16}";

const AWS_KEYS: &str = "aws_secret_access_key|secret_access_key";
const GENERIC_KEYS: &str =
    "api_key|apikey|token|secret|password|passwd|pwd|access_key|private_key|credentials?|auth";

const AWS_SECRET_ACCESS_KEY_VALUE_PAT: &str = r"[A-Za-z0-9/+=]{40}";
const BEARER_TOKEN_PAT: &str = r"Bearer [A-Za-z0-9._~+/=-]{20,}";
// Anchor the first segment to the JWT header prefix `eyJ` (base64url of the
// JSON `{"...`) so arbitrary three-part dotted strings (S3 keys, module
// paths, hostnames) are not redacted as JWTs.
const JWT_TOKEN_PAT: &str = r"\beyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b";
const PEM_PRIVATE_KEY_PAT: &str =
    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----";
const BASIC_AUTH_URL_PAT: &str = r#"(?i)\b(https?://)[^/@\s:]+:[^/@\s]+@([^\s"'<>()]+)"#;
const SLACK_TOKEN_PAT: &str = r"xox[abprs]-[A-Za-z0-9-]{10,}";
const GOOGLE_API_KEY_PAT: &str = r"AIza[A-Za-z0-9_-]{20,}";
const STRIPE_SECRET_KEY_PAT: &str = r"sk_(?:live|test)_[A-Za-z0-9]{16,}";

fn key_value_pattern_str(keys: &str) -> String {
    format!(
        r#"(?i)(["']?(?:\b[A-Za-z0-9_]*_|\b)(?:{keys})\b["']?\s*[:=]\s*)(?:"([^"]*)"|'([^']*)'|([^\s"',}}\];]+))"#,
    )
}

fn key_value_pattern(keys: &str) -> Regex {
    Regex::new(&key_value_pattern_str(keys)).expect("valid secret assignment regex")
}

/// Single-pass DFA prefilter across all 13 secret patterns. Indices match the
/// dispatch table in [`super::engine::redact_text_cow`].
pub(crate) static SECRET_PREFILTER: Lazy<RegexSet> = Lazy::new(|| {
    let aws_kv = key_value_pattern_str(AWS_KEYS);
    let generic_kv = key_value_pattern_str(GENERIC_KEYS);
    RegexSet::new([
        OPENAI_API_KEY_PAT,
        GITHUB_TOKEN_PAT,
        AWS_ACCESS_KEY_ID_PAT,
        aws_kv.as_str(),
        AWS_SECRET_ACCESS_KEY_VALUE_PAT,
        BEARER_TOKEN_PAT,
        JWT_TOKEN_PAT,
        PEM_PRIVATE_KEY_PAT,
        BASIC_AUTH_URL_PAT,
        SLACK_TOKEN_PAT,
        GOOGLE_API_KEY_PAT,
        STRIPE_SECRET_KEY_PAT,
        generic_kv.as_str(),
    ])
    .expect("valid secret prefilter RegexSet")
});

pub(crate) static OPENAI_API_KEY_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(OPENAI_API_KEY_PAT).expect("valid OpenAI API key regex"));

pub(crate) static GITHUB_TOKEN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(GITHUB_TOKEN_PAT).expect("valid GitHub token regex"));

pub(crate) static AWS_ACCESS_KEY_ID_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(AWS_ACCESS_KEY_ID_PAT).expect("valid AWS access key id regex"));

pub(crate) static AWS_SECRET_ACCESS_KEY_RE: Lazy<Regex> = Lazy::new(|| key_value_pattern(AWS_KEYS));
pub(crate) static GENERIC_SECRET_RE: Lazy<Regex> = Lazy::new(|| key_value_pattern(GENERIC_KEYS));

// The wire policy matches the same field names as text assignments, including
// snake_case prefixes such as `DB_PASSWORD` or `_PASSWORD`. Check AWS keys
// separately before generic keys so `aws_secret_access_key` always maps to
// `RedactionKind::AwsSecretAccessKey`.
pub(crate) static TRANSPORT_AWS_SECRET_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(r"(?i)(?:\b[A-Za-z0-9_]*_|\b)(?:{AWS_KEYS})$"))
        .expect("valid transport AWS secret key regex")
});

pub(crate) static TRANSPORT_GENERIC_SECRET_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(r"(?i)(?:\b[A-Za-z0-9_]*_|\b)(?:{GENERIC_KEYS})$"))
        .expect("valid transport generic secret key regex")
});

pub(crate) static AWS_SECRET_ACCESS_KEY_VALUE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(AWS_SECRET_ACCESS_KEY_VALUE_PAT).expect("valid AWS secret access key value regex")
});

pub(crate) static BEARER_TOKEN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(BEARER_TOKEN_PAT).expect("valid bearer token regex"));

pub(crate) static JWT_TOKEN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(JWT_TOKEN_PAT).expect("valid JWT token regex"));

pub(crate) static PEM_PRIVATE_KEY_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(PEM_PRIVATE_KEY_PAT).expect("valid PEM private key regex"));

pub(crate) static BASIC_AUTH_URL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(BASIC_AUTH_URL_PAT).expect("valid basic auth URL regex"));

pub(crate) static SLACK_TOKEN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(SLACK_TOKEN_PAT).expect("valid Slack token regex"));

pub(crate) static GOOGLE_API_KEY_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(GOOGLE_API_KEY_PAT).expect("valid Google API key regex"));

pub(crate) static STRIPE_SECRET_KEY_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(STRIPE_SECRET_KEY_PAT).expect("valid Stripe secret key regex"));
