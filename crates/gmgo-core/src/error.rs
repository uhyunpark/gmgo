use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("vault could not be decrypted (wrong master key or corrupted file)")]
    Decrypt,
    #[error("unsupported vault format version {0}")]
    UnsupportedVersion(u32),
    #[error(
        "invalid name {0:?}: use 1-64 chars of a-z, 0-9, '-', '_' starting with a letter or digit"
    )]
    InvalidName(String),
    #[error("secret {0:?} not found")]
    SecretNotFound(String),
    #[error("token {0:?} not found")]
    TokenNotFound(String),
    #[error("invalid secret config: {0}")]
    InvalidConfig(String),
    #[error("{0}")]
    Backup(String),
    #[error("invalid setting: {0}")]
    InvalidSetting(String),
    #[error("keystore error: {0}")]
    KeyStore(String),
}

pub type Result<T> = std::result::Result<T, Error>;
