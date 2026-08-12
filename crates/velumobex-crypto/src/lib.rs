//! Cryptographic primitives for Velumobex.
//!
//! Pure helpers only: Argon2id passwords, Ed25519 JWT/JWKS, opaque refresh
//! hashing. No store dependency.

mod error;
mod jwks;
mod jwt;
mod keys;
mod password;
mod pkce;
mod refresh;

pub use error::CryptoError;
pub use jwks::{build_jwks, build_jwks_from_keypair, build_jwks_from_public};
pub use jwt::{sign_token, verify_token, JwtClaims};
pub use keys::{public_jwk_from_bytes, SigningKeypair, VerifyingPublicKey};
pub use password::{hash_password, verify_password};
pub use pkce::{pkce_s256_challenge, verify_pkce_s256};
pub use refresh::{generate_refresh_token, hash_refresh_token, verify_refresh_token};
