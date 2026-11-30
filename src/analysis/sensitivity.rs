//! Shared heuristic for classifying variable/header names as credential-shaped.
//!
//! Re-exported from [`crate::semantics`] so adapters, parsers, and analysis share
//! one implementation without introducing module cycles.

pub(crate) use crate::semantics::looks_sensitive_name;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_known_sensitive_names() {
        for name in [
            "API_KEY",
            "PRIVATE_KEY",
            "ENCRYPTION_KEY",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "AUTHORIZATION",
            "CREDENTIAL",
            "CREDENTIALS",
            "PROXY_AUTH_HEADER",
            "CLIENT_AUTH_B64",
        ] {
            assert!(looks_sensitive_name(name), "{name} should be sensitive");
        }
    }

    #[test]
    fn does_not_flag_benign_names() {
        for name in [
            "USERNAME",
            "HOST",
            "PORT",
            "MODEL",
            "TIMEOUT",
            "AUTHOR",
            "AUTHORS",
            "AUTHOR_EMAIL",
            "AUTHORITY",
        ] {
            assert!(
                !looks_sensitive_name(name),
                "{name} should not be sensitive"
            );
        }
    }
}
