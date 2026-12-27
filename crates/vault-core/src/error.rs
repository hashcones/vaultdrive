use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("Hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),

    #[error("Key derivation error: {0}")]
    Kdf(String),

    #[error("Authentication failed (wrong passphrase or corrupted/tampered data)")]
    AuthenticationFailed,

    #[error("Invalid vault format: {0}")]
    InvalidFormat(String),

    #[error("Integrity mismatch for chunk {chunk_index}: {details}")]
    IntegrityMismatch { chunk_index: u32, details: String },

    #[error("Unsafe archive path rejected: {0}")]
    UnsafePath(String),

    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("Operation cancelled by user")]
    Cancelled,

    #[error("Upload/sink error: {0}")]
    Sink(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;
