use thiserror::Error;

/// Unified error type for the Transcendental-Resistant Cryptography suite.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("authentication or integrity check failed: lacunary sea or transcendental tail mismatch")]
    AuthenticationFailed,

    #[error("signature verification failed")]
    InvalidSignature,

    #[error("invalid ciphertext or malformed serialized payload")]
    InvalidCiphertext,

    #[error("invalid key or parameter dimension: {0}")]
    InvalidParameter(&'static str),

    #[error("operating system entropy source failure")]
    EntropyFailure,
}

pub type Result<T> = std::result::Result<T, CryptoError>;
