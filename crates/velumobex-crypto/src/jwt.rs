//! Compact JWT sign/verify with `EdDSA` (Ed25519).
//!
//! Algorithm is locked to `EdDSA`. Tokens with any other `alg` (including `none`)
//! are rejected.

use crate::error::CryptoError;
use crate::keys::{SigningKeypair, VerifyingPublicKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, Verifier};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Standard claims for access and ID tokens (string IDs only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    /// Subject (`sub`).
    pub sub: String,
    /// Issuer (`iss`).
    pub iss: String,
    /// Audience (`aud`).
    pub aud: String,
    /// Expiration time as Unix seconds (`exp`).
    pub exp: u64,
    /// Issued-at time as Unix seconds (`iat`).
    pub iat: u64,
    /// Optional authentication time as Unix seconds (`auth_time`).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub auth_time: Option<u64>,
}

#[derive(Serialize)]
struct JwtHeader<'a> {
    alg: &'static str,
    typ: &'static str,
    kid: &'a str,
}

#[derive(Deserialize)]
struct JwtHeaderCheck {
    alg: String,
}

/// Signs claims as a compact JWT with `alg=EdDSA` and the given `kid`.
///
/// # Errors
///
/// Returns [`CryptoError::Serialization`] or [`CryptoError::Jwt`] on encode failure.
pub fn sign_token(
    claims: &JwtClaims,
    keypair: &SigningKeypair,
    kid: &str,
) -> Result<String, CryptoError> {
    let header = JwtHeader {
        alg: "EdDSA",
        typ: "JWT",
        kid,
    };
    let header_b64 = encode_json(&header)?;
    let payload_b64 = encode_json(claims)?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = keypair.signing_key().sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verifies a compact JWT and returns its claims.
///
/// Rejects: malformed tokens, `alg` other than `EdDSA` (including `none`),
/// bad signatures, and expired tokens (`exp` ≤ now).
///
/// # Errors
///
/// Returns [`CryptoError::Jwt`] for malformed, wrong-algorithm, bad-signature,
/// or expired tokens; [`CryptoError::Serialization`] is not used on the happy path.
pub fn verify_token(
    token: &str,
    public_key: &VerifyingPublicKey,
) -> Result<JwtClaims, CryptoError> {
    let (signing_input, sig_b64) = split_token(token)?;
    let header_b64 = signing_input
        .split('.')
        .next()
        .ok_or_else(|| CryptoError::Jwt("missing header".into()))?;
    reject_non_eddsa(header_b64)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|e| CryptoError::Jwt(format!("bad signature encoding: {e}")))?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|e| CryptoError::Jwt(format!("bad signature length: {e}")))?;
    public_key
        .inner()
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| CryptoError::Jwt("signature verification failed".into()))?;
    let payload_b64 = signing_input
        .split('.')
        .nth(1)
        .ok_or_else(|| CryptoError::Jwt("missing payload".into()))?;
    let claims: JwtClaims = decode_json(payload_b64)?;
    reject_if_expired(&claims)?;
    Ok(claims)
}

fn split_token(token: &str) -> Result<(&str, &str), CryptoError> {
    let mut parts = token.split('.');
    let header = parts
        .next()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| CryptoError::Jwt("missing header".into()))?;
    let payload = parts
        .next()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| CryptoError::Jwt("missing payload".into()))?;
    let signature = parts
        .next()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| CryptoError::Jwt("missing signature".into()))?;
    if parts.next().is_some() {
        return Err(CryptoError::Jwt("too many segments".into()));
    }
    let signing_input_len = header.len() + 1 + payload.len();
    let signing_input = token
        .get(..signing_input_len)
        .ok_or_else(|| CryptoError::Jwt("invalid token layout".into()))?;
    Ok((signing_input, signature))
}

fn reject_non_eddsa(header_b64: &str) -> Result<(), CryptoError> {
    let header: JwtHeaderCheck = decode_json(header_b64)?;
    if header.alg != "EdDSA" {
        return Err(CryptoError::Jwt(format!(
            "unsupported alg: {} (only EdDSA allowed)",
            header.alg
        )));
    }
    Ok(())
}

fn reject_if_expired(claims: &JwtClaims) -> Result<(), CryptoError> {
    let now = unix_now()?;
    if claims.exp <= now {
        return Err(CryptoError::Jwt("token expired".into()));
    }
    Ok(())
}

fn unix_now() -> Result<u64, CryptoError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| CryptoError::Jwt("system clock before unix epoch".into()))
}

fn encode_json<T: Serialize>(value: &T) -> Result<String, CryptoError> {
    let bytes = serde_json::to_vec(value).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn decode_json<T: for<'de> Deserialize<'de>>(b64: &str) -> Result<T, CryptoError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| CryptoError::Jwt(format!("bad base64: {e}")))?;
    serde_json::from_slice(&bytes).map_err(|e| CryptoError::Jwt(format!("bad json: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_claims(exp_offset_secs: i64) -> JwtClaims {
        let now = unix_now().expect("now");
        let exp = if exp_offset_secs >= 0 {
            now.saturating_add(u64::try_from(exp_offset_secs).unwrap_or(u64::MAX))
        } else {
            let lag = u64::try_from(-exp_offset_secs).unwrap_or(u64::MAX);
            now.saturating_sub(lag)
        };
        JwtClaims {
            sub: "void_abc".into(),
            iss: "https://idp.example/realms/app".into(),
            aud: "client_xyz".into(),
            exp,
            iat: now,
            auth_time: Some(now),
        }
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let kp = SigningKeypair::generate().expect("kp");
        let claims = sample_claims(3600);
        let token = sign_token(&claims, &kp, "kid-1").expect("sign");
        let got = verify_token(&token, &kp.verifying_key()).expect("verify");
        assert_eq!(got, claims);
    }

    #[test]
    fn reject_wrong_key() {
        let a = SigningKeypair::generate().expect("a");
        let b = SigningKeypair::generate().expect("b");
        let token = sign_token(&sample_claims(3600), &a, "kid").expect("sign");
        assert!(verify_token(&token, &b.verifying_key()).is_err());
    }

    #[test]
    fn reject_expired() {
        let kp = SigningKeypair::generate().expect("kp");
        let token = sign_token(&sample_claims(-10), &kp, "kid").expect("sign");
        let err = verify_token(&token, &kp.verifying_key()).expect_err("expired");
        assert!(err.to_string().contains("expired"));
    }

    #[test]
    fn reject_garbage() {
        let kp = SigningKeypair::generate().expect("kp");
        let pub_key = kp.verifying_key();
        assert!(verify_token("", &pub_key).is_err());
        assert!(verify_token("not-a-jwt", &pub_key).is_err());
        assert!(verify_token("a.b", &pub_key).is_err());
        assert!(verify_token("....", &pub_key).is_err());
        assert!(verify_token("a.b.c.d", &pub_key).is_err());
    }

    #[test]
    fn reject_alg_none() {
        let kp = SigningKeypair::generate().expect("kp");
        let claims = sample_claims(3600);
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = encode_json(&claims).expect("payload");
        let forged = format!("{header}.{payload}.");
        let err = verify_token(&forged, &kp.verifying_key()).expect_err("alg none");
        assert!(err.to_string().contains("alg") || err.to_string().contains("signature"));
    }

    #[test]
    fn reject_alg_none_with_dummy_sig() {
        let kp = SigningKeypair::generate().expect("kp");
        let claims = sample_claims(3600);
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = encode_json(&claims).expect("payload");
        let dummy_sig = URL_SAFE_NO_PAD.encode([0u8; 64]);
        let forged = format!("{header}.{payload}.{dummy_sig}");
        let err = verify_token(&forged, &kp.verifying_key()).expect_err("alg none");
        assert!(err.to_string().contains("unsupported alg"));
    }

    #[test]
    fn header_contains_eddsa_and_kid() {
        let kp = SigningKeypair::generate().expect("kp");
        let token = sign_token(&sample_claims(60), &kp, "my-kid").expect("sign");
        let header_b64 = token.split('.').next().expect("header");
        let header: serde_json::Value = decode_json(header_b64).expect("json");
        assert_eq!(header["alg"], "EdDSA");
        assert_eq!(header["kid"], "my-kid");
        assert_eq!(header["typ"], "JWT");
    }
}
