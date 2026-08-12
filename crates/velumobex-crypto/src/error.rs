//! Crypto-layer errors.

use thiserror::Error;

/// Errors produced by cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Password hashing or verification failed (malformed hash, argon2 error).
    #[error("password operation failed: {0}")]
    Password(String),

    /// Random number generation failed.
    #[error("random generation failed")]
    Random,

    /// Key material was invalid or the wrong length.
    #[error("invalid key material: {0}")]
    InvalidKey(String),

    /// JWT encoding, decoding, or signature verification failed.
    #[error("jwt error: {0}")]
    Jwt(String),

    /// Serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),
}
