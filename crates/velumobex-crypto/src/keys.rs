//! Ed25519 signing keypairs for JWT (`EdDSA`).
//!
//! # Private key storage (Slice 1)
//!
//! Private material is the raw **32-byte seed**. Export with [`SigningKeypair::to_seed`]
//! and restore with [`SigningKeypair::from_seed`]. Operators store the seed on the
//! filesystem (mode `0600`); the durable store only keeps a path + public JWK.

use crate::error::CryptoError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Serialize;
use std::fmt;

/// Ed25519 signing keypair (seed + derived public key).
pub struct SigningKeypair {
    signing: SigningKey,
}

impl fmt::Debug for SigningKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeypair").finish_non_exhaustive()
    }
}

impl SigningKeypair {
    /// Generates a new random Ed25519 keypair.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Random`] if the OS RNG fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| CryptoError::Random)?;
        Ok(Self::from_seed(&seed))
    }

    /// Restores a keypair from a raw 32-byte seed (Slice 1 file format).
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// Exports the raw 32-byte seed for filesystem storage.
    #[must_use]
    pub fn to_seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// Returns the 32-byte public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Returns the verifying (public) key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingPublicKey {
        VerifyingPublicKey {
            key: self.signing.verifying_key(),
        }
    }

    /// Builds a single public JWK (OKP / Ed25519) JSON object with `kid`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Serialization`] if JSON encoding fails.
    pub fn public_jwk(&self, kid: &str) -> Result<String, CryptoError> {
        public_jwk_from_bytes(&self.public_key_bytes(), kid)
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing
    }
}

/// Ed25519 public key used for JWT verification.
#[derive(Clone, Debug)]
pub struct VerifyingPublicKey {
    key: VerifyingKey,
}

impl VerifyingPublicKey {
    /// Builds a verifying key from raw 32-byte public key material.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] if the bytes are not a valid Ed25519 key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        VerifyingKey::from_bytes(bytes)
            .map(|key| Self { key })
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))
    }

    /// Returns the 32-byte public key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    /// Builds a single public JWK (OKP / Ed25519) JSON object with `kid`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Serialization`] if JSON encoding fails.
    pub fn public_jwk(&self, kid: &str) -> Result<String, CryptoError> {
        public_jwk_from_bytes(&self.to_bytes(), kid)
    }

    pub(crate) fn inner(&self) -> &VerifyingKey {
        &self.key
    }
}

#[derive(Serialize)]
struct PublicJwk<'a> {
    kty: &'static str,
    crv: &'static str,
    x: String,
    kid: &'a str,
    alg: &'static str,
    #[serde(rename = "use")]
    use_: &'static str,
}

/// Serializes raw Ed25519 public bytes as a JWK JSON object.
///
/// # Errors
///
/// Returns [`CryptoError::Serialization`] if JSON encoding fails.
pub fn public_jwk_from_bytes(public_key: &[u8; 32], kid: &str) -> Result<String, CryptoError> {
    let jwk = PublicJwk {
        kty: "OKP",
        crv: "Ed25519",
        x: URL_SAFE_NO_PAD.encode(public_key),
        kid,
        alg: "EdDSA",
        use_: "sig",
    };
    serde_json::to_string(&jwk).map_err(|e| CryptoError::Serialization(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_seed_round_trip() {
        let kp = SigningKeypair::generate().expect("generate");
        let seed = kp.to_seed();
        let restored = SigningKeypair::from_seed(&seed);
        assert_eq!(kp.public_key_bytes(), restored.public_key_bytes());
    }

    #[test]
    fn public_jwk_okp_ed25519() {
        let kp = SigningKeypair::generate().expect("generate");
        let jwk = kp.public_jwk("kid-1").expect("jwk");
        let v: serde_json::Value = serde_json::from_str(&jwk).expect("json");
        assert_eq!(v["kty"], "OKP");
        assert_eq!(v["crv"], "Ed25519");
        assert_eq!(v["kid"], "kid-1");
        assert_eq!(v["alg"], "EdDSA");
        assert!(!v["x"].as_str().expect("x").is_empty());
    }
}
