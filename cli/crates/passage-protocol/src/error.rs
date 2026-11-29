use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("invalid protocol mode: {0}")]
    InvalidMode(u8),

    #[error("invalid QR payload: {0}")]
    InvalidPayload(String),

    #[error("invalid QR URL: {0}")]
    InvalidUrl(String),

    #[error("public key fingerprint mismatch (possible MITM or relay tampering)")]
    FingerprintMismatch,

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, ProtocolError>;
