//! Opaque refresh-token generation and hash-at-rest helpers.
//!
//! Cleartext tokens are random 32-byte values, base64url-encoded (no pad).
//! Storage hashes are SHA-256 digests encoded as lowercase hex.

use crate::error::CryptoError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Generates a new opaque refresh token.
///
/// Returns `(plaintext, hash_for_storage)`. Store only the hash; return the
/// plaintext to the client once.
///
/// # Errors
///
/// Returns [`CryptoError::Random`] if the OS RNG fails.
pub fn generate_refresh_token() -> Result<(String, String), CryptoError> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|_| CryptoError::Random)?;
    let plaintext = URL_SAFE_NO_PAD.encode(bytes);
    let hash = hash_refresh_token(&plaintext);
    Ok((plaintext, hash))
}

/// Hashes a refresh-token plaintext for durable storage (SHA-256 hex).
#[must_use]
pub fn hash_refresh_token(plaintext: &str) -> String {
    to_hex(&sha256_bytes(plaintext.as_bytes()))
}

/// Verifies a plaintext refresh token against a stored hash (constant-time).
#[must_use]
pub fn verify_refresh_token(plaintext: &str, stored_hash_hex: &str) -> bool {
    let actual = sha256_bytes(plaintext.as_bytes());
    match from_hex_32(stored_hash_hex) {
        Some(expected) => bool::from(actual.ct_eq(&expected)),
        None => false,
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn from_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_hash_verify_round_trip() {
        let (plain, hash) = generate_refresh_token().expect("generate");
        assert!(!plain.is_empty());
        assert_eq!(hash.len(), 64);
        assert!(verify_refresh_token(&plain, &hash));
        assert_eq!(hash_refresh_token(&plain), hash);
    }

    #[test]
    fn wrong_token_fails() {
        let (_plain, hash) = generate_refresh_token().expect("generate");
        assert!(!verify_refresh_token("not-the-token", &hash));
    }

    #[test]
    fn malformed_hash_fails() {
        assert!(!verify_refresh_token("anything", "zz"));
        assert!(!verify_refresh_token("anything", &"0".repeat(63)));
    }
}
