use thiserror::Error;

pub type Result<T> = std::result::Result<T, ShieldError>;

#[derive(Error, Debug)]
pub enum ShieldError {
    #[error("Parse error in {file}: {message}")]
    Parse { file: String, message: String },

    #[error("Adapter error ({framework}): {message}")]
    Adapter { framework: String, message: String },

    #[error("No suitable adapter found for directory: {0}")]
    NoAdapter(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Rule error ({rule_id}): {message}")]
    Rule { rule_id: String, message: String },

    #[error("Output error: {0}")]
    Output(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("Verification failed: {0}")]
    VerificationFailed(String),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl ShieldError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::VerificationFailed(_) => 1,
            _ => 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ShieldError;

    #[test]
    fn exit_code_distinguishes_verification_failure_from_other_errors() {
        assert_eq!(
            ShieldError::VerificationFailed("bad signature".into()).exit_code(),
            1
        );
        assert_eq!(ShieldError::Config("bad key".into()).exit_code(), 2);
        assert_eq!(ShieldError::Internal("unexpected".into()).exit_code(), 2);
        assert_eq!(ShieldError::Io(std::io::Error::other("io")).exit_code(), 2);
    }
}
