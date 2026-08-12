//! Core domain aggregates (in-memory shapes; no persistence).

use crate::id::{ClientId, KeyId, RealmId, SessId, VoidId};
use std::time::SystemTime;

/// Isolation boundary for users, clients, keys, and sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Realm {
    /// Public identifier.
    pub id: RealmId,
    /// Human-readable unique name within the deployment.
    pub name: String,
}

/// End-user / subject principal. Token `sub` is [`VoidId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// Public identifier (`void_…`).
    pub id: VoidId,
    /// Owning realm.
    pub realm_id: RealmId,
    /// Optional login name.
    pub username: Option<String>,
    /// Optional email address.
    pub email: Option<String>,
    /// Placeholder handle for the user's password credential.
    pub credential_handle: Option<String>,
    /// When true, authentication must fail.
    pub disabled: bool,
}

/// OAuth/OIDC client registered in a realm.
///
/// Slice 1 supports public clients only (`public` is always `true` at construction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// Public identifier.
    pub id: ClientId,
    /// Owning realm.
    pub realm_id: RealmId,
    /// Allowed redirect URIs for the authorization code flow.
    pub redirect_uris: Vec<String>,
    /// Whether the client is public (no client secret). Always `true` in slice 1.
    pub public: bool,
}

impl Client {
    /// Builds a public client (the only kind supported in slice 1).
    #[must_use]
    pub fn public(id: ClientId, realm_id: RealmId, redirect_uris: Vec<String>) -> Self {
        Self {
            id,
            realm_id,
            redirect_uris,
            public: true,
        }
    }
}

/// Server-side authentication session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// Public identifier.
    pub id: SessId,
    /// Owning realm.
    pub realm_id: RealmId,
    /// Authenticated subject.
    pub user_id: VoidId,
}

/// Password (or other) credential placeholder.
///
/// Crypto material stays out of this crate; only an opaque hash string is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// Stable handle referenced by [`User::credential_handle`].
    pub handle: String,
    /// Opaque password-hash placeholder (not verified here).
    pub password_hash: String,
}

/// Metadata for a realm signing key (no private key material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKeyMeta {
    /// Public identifier.
    pub id: KeyId,
    /// Owning realm.
    pub realm_id: RealmId,
    /// JWK `kid` published on JWKS.
    pub kid: String,
}

/// Signing key persistence record: public material + filesystem path to private key.
///
/// Private key **bytes** are never stored in the durable store; operators protect
/// the file at [`Self::private_key_path`] (e.g. mode `0600`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKeyRecord {
    /// Public key metadata.
    pub meta: SigningKeyMeta,
    /// Public JWK JSON (or equivalent) published on JWKS.
    pub public_jwk: String,
    /// Filesystem path to private key material (not the key bytes).
    pub private_key_path: String,
}

/// One-time OAuth authorization code (hashed secret only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCode {
    /// Owning realm.
    pub realm_id: RealmId,
    /// Client the code was issued to.
    pub client_id: ClientId,
    /// Subject the code is for.
    pub user_id: VoidId,
    /// Hash of the authorization code (never cleartext).
    pub code_hash: String,
    /// Redirect URI bound at issue time.
    pub redirect_uri: String,
    /// PKCE code challenge.
    pub code_challenge: String,
    /// PKCE method (Slice 1: `S256`).
    pub code_challenge_method: String,
    /// Expiry instant.
    pub expires_at: SystemTime,
    /// Optional session that minted the code.
    pub session_id: Option<SessId>,
}

/// Opaque refresh token record (hashed secret only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshToken {
    /// Owning realm.
    pub realm_id: RealmId,
    /// Client the token was issued to.
    pub client_id: ClientId,
    /// Subject.
    pub user_id: VoidId,
    /// Hash of the refresh token (never cleartext).
    pub token_hash: String,
    /// Expiry instant.
    pub expires_at: SystemTime,
    /// When true, token must be rejected.
    pub revoked: bool,
    /// Optional session bound at issue time.
    pub session_id: Option<SessId>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_public_constructor_forces_public() {
        let client = Client::public(
            ClientId::generate().expect("id"),
            RealmId::generate().expect("realm"),
            vec!["https://app.example/cb".to_owned()],
        );
        assert!(client.public);
    }

    #[test]
    fn user_holds_void_id_as_subject() {
        let user = User {
            id: VoidId::generate().expect("void"),
            realm_id: RealmId::generate().expect("realm"),
            username: Some("alice".to_owned()),
            email: None,
            credential_handle: Some("cred-1".to_owned()),
            disabled: false,
        };
        assert!(user.id.as_str().starts_with("void_"));
        assert!(!user.disabled);
    }
}
