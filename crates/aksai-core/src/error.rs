use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    #[error("invalid key: {0}")]
    InvalidKey(String),

    #[error("cryptographic error: {0}")]
    CryptoError(String),

    #[error("replay attack detected: expected counter >= {expected}, got {got}")]
    ReplayDetected { expected: u64, got: u64 },

    #[error("invalid packet: {0}")]
    InvalidPacket(String),

    #[error("serialization error: {0}")]
    SerializationError(#[from] bincode::Error),

    #[error("json error: {0}")]
    JsonError(#[from] serde_json::Error),

    #[error("device revoked: {0}")]
    Revoked(String),

    #[error("policy rejected: {0}")]
    PolicyRejected(String),
}
