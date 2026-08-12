//! Argon2id password hashing and verification.

use crate::error::CryptoError;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;

/// Hashes a password with Argon2id and a random salt.
///
/// Returns the PHC string suitable for durable storage.
///
/// # Errors
///
/// Returns [`CryptoError::Random`] if salt generation fails, or
/// [`CryptoError::Password`] if Argon2 hashing fails.
pub fn hash_password(password: &str) -> Result<String, CryptoError> {
    let salt = random_salt()?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| CryptoError::Password(e.to_string()))
}

fn random_salt() -> Result<SaltString, CryptoError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| CryptoError::Random)?;
    SaltString::encode_b64(&bytes).map_err(|e| CryptoError::Password(e.to_string()))
}

/// Verifies a password against a stored Argon2 PHC hash.
///
/// Returns `Ok(true)` on match, `Ok(false)` on mismatch, and `Err` if the
/// stored hash is malformed or verification cannot run.
///
/// # Errors
///
/// Returns [`CryptoError::Password`] when the hash string is not a valid PHC
/// encoding or Argon2 cannot process it.
pub fn verify_password(password: &str, hash: &str) -> Result<bool, CryptoError> {
    let parsed = PasswordHash::new(hash).map_err(|e| CryptoError::Password(e.to_string()))?;
    match Argon2::default().verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(e) => Err(CryptoError::Password(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_round_trip() {
        let hash = hash_password("correct horse battery staple").expect("hash");
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery staple", &hash).expect("verify"));
    }

    #[test]
    fn wrong_password_fails() {
        let hash = hash_password("secret").expect("hash");
        assert!(!verify_password("not-secret", &hash).expect("verify"));
    }

    #[test]
    fn malformed_hash_errors() {
        assert!(verify_password("x", "not-a-phc-hash").is_err());
    }
}
