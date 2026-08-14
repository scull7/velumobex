//! JWKS document builder from Ed25519 public keys.

use crate::error::CryptoError;
use crate::keys::{public_jwk_from_bytes, SigningKeypair, VerifyingPublicKey};
use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
struct JwksDocument {
    keys: Vec<Value>,
}

/// Builds a JWKS JSON document containing one OKP/Ed25519 key.
///
/// # Errors
///
/// Returns [`CryptoError::Serialization`] if JSON encoding fails.
pub fn build_jwks(public_key: &[u8; 32], kid: &str) -> Result<String, CryptoError> {
    let jwk_str = public_jwk_from_bytes(public_key, kid)?;
    let jwk: Value =
        serde_json::from_str(&jwk_str).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let doc = JwksDocument { keys: vec![jwk] };
    serde_json::to_string(&doc).map_err(|e| CryptoError::Serialization(e.to_string()))
}

/// Builds a JWKS JSON document from a verifying public key.
///
/// # Errors
///
/// Returns [`CryptoError::Serialization`] if JSON encoding fails.
pub fn build_jwks_from_public(
    public_key: &VerifyingPublicKey,
    kid: &str,
) -> Result<String, CryptoError> {
    build_jwks(&public_key.to_bytes(), kid)
}

/// Builds a JWKS JSON document from a signing keypair's public half.
///
/// # Errors
///
/// Returns [`CryptoError::Serialization`] if JSON encoding fails.
pub fn build_jwks_from_keypair(keypair: &SigningKeypair, kid: &str) -> Result<String, CryptoError> {
    build_jwks(&keypair.public_key_bytes(), kid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SigningKeypair;

    #[test]
    fn jwks_has_okp_ed25519_and_kid() {
        let kp = SigningKeypair::generate().expect("kp");
        let jwks = build_jwks_from_keypair(&kp, "realm-key-1").expect("jwks");
        let v: Value = serde_json::from_str(&jwks).expect("json");
        let key = &v["keys"][0];
        assert_eq!(key["kty"], "OKP");
        assert_eq!(key["crv"], "Ed25519");
        assert_eq!(key["kid"], "realm-key-1");
        assert_eq!(key["alg"], "EdDSA");
        assert!(key.get("x").is_some());
        assert!(key.get("d").is_none());
    }
}
