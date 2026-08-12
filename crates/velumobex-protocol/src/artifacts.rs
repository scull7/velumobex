//! Realm-bound session, auth-code, and refresh-token domain services.
//!
//! Store adapters hold hashed secrets only. This module owns clock-based expiry,
//! realm filtering, one-time code take, and refresh revoke/reuse rejection.

use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use velumobex_crypto::{generate_refresh_token, hash_refresh_token, verify_pkce_s256, CryptoError};
use velumobex_domain::{
    Actor, AuthCode, ClientId, Clock, EventKind, EventPayload, IdError, NewEvent, RealmId,
    RefreshToken, SessId, Session, VoidId,
};
use velumobex_store::{Store, StoreError};

/// PKCE method required for Slice 1 authorization codes.
pub const PKCE_S256: &str = "S256";

/// Errors from session / OAuth artifact operations.
#[derive(Debug, Error)]
pub enum ArtifactError {
    /// No matching artifact (or already consumed).
    #[error("artifact not found")]
    NotFound,

    /// Artifact exists but its expiry has passed.
    #[error("artifact expired")]
    Expired,

    /// Refresh token was revoked (including post-consume reuse).
    #[error("refresh token revoked")]
    Revoked,

    /// Artifact realm does not match the requested realm.
    #[error("realm mismatch")]
    RealmMismatch,

    /// Code/token exchange failed grant validation (PKCE, client, redirect).
    #[error("invalid grant")]
    InvalidGrant,

    /// Persistence failure.
    #[error(transparent)]
    Store(#[from] StoreError),

    /// Cryptographic failure.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// Domain id generation failed.
    #[error(transparent)]
    Id(#[from] IdError),
}

/// Inputs for issuing a one-time authorization code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueAuthCode {
    /// Owning realm.
    pub realm_id: RealmId,
    /// Client the code is issued to.
    pub client_id: ClientId,
    /// Subject.
    pub user_id: VoidId,
    /// Redirect URI bound at issue time.
    pub redirect_uri: String,
    /// PKCE S256 code challenge.
    pub code_challenge: String,
    /// Optional session that minted the code.
    pub session_id: Option<SessId>,
    /// Lifetime from issue time.
    pub ttl: Duration,
}

/// Inputs for exchanging an authorization code (full grant checks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeAuthCode {
    /// Owning realm.
    pub realm_id: RealmId,
    /// Authorization code plaintext.
    pub code_plaintext: String,
    /// Client presenting the code.
    pub client_id: ClientId,
    /// Redirect URI presented at token endpoint.
    pub redirect_uri: String,
    /// PKCE code verifier.
    pub code_verifier: String,
}

/// Inputs for issuing an opaque refresh token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRefresh {
    /// Owning realm.
    pub realm_id: RealmId,
    /// Client the token is issued to.
    pub client_id: ClientId,
    /// Subject.
    pub user_id: VoidId,
    /// Optional session bound at issue time.
    pub session_id: Option<SessId>,
    /// Lifetime from issue time.
    pub ttl: Duration,
}

/// Domain service for sessions and OAuth artifacts.
pub struct ArtifactService<S> {
    store: S,
    clock: Arc<dyn Clock + Send + Sync>,
}

fn append_code_rejected(
    uow: &mut dyn velumobex_store::UnitOfWork,
    realm_id: &RealmId,
    reason: &str,
) -> Result<(), StoreError> {
    uow.append_event(NewEvent {
        kind: EventKind::LoginFailed,
        realm_id: Some(realm_id.clone()),
        actor: Actor::System,
        payload: EventPayload::LoginFailed {
            realm_id: realm_id.clone(),
            username: None,
            reason: reason.to_owned(),
        },
    })
    .map(|_| ())
}

/// Internal result that can cross the `StoreError`-only UoW boundary.
enum Gate<T> {
    Ok(T),
    NotFound,
    Expired,
    Revoked,
    RealmMismatch,
    InvalidGrant,
}

impl<T> Gate<T> {
    fn into_result(self) -> Result<T, ArtifactError> {
        match self {
            Self::Ok(v) => Ok(v),
            Self::NotFound => Err(ArtifactError::NotFound),
            Self::Expired => Err(ArtifactError::Expired),
            Self::Revoked => Err(ArtifactError::Revoked),
            Self::RealmMismatch => Err(ArtifactError::RealmMismatch),
            Self::InvalidGrant => Err(ArtifactError::InvalidGrant),
        }
    }
}

impl<S: Store> ArtifactService<S> {
    /// Creates a service over `store` using `clock` for expiry checks.
    #[must_use]
    pub fn new(store: S, clock: Arc<dyn Clock + Send + Sync>) -> Self {
        Self { store, clock }
    }

    /// Creates a `sess_` session bound to `realm_id` and `user_id`.
    ///
    /// # Errors
    ///
    /// Returns store, id, or commit failures.
    pub fn create_session(
        &self,
        realm_id: RealmId,
        user_id: VoidId,
    ) -> Result<SessId, ArtifactError> {
        let id = SessId::generate()?;
        let session = Session {
            id: id.clone(),
            realm_id: realm_id.clone(),
            user_id: user_id.clone(),
        };
        let event = NewEvent {
            kind: EventKind::LoginSucceeded,
            realm_id: Some(realm_id.clone()),
            actor: Actor::User(user_id.clone()),
            payload: EventPayload::LoginSucceeded {
                user_id,
                realm_id,
                session_id: id.clone(),
            },
        };
        self.store.with_uow(|uow| {
            uow.put_session(session)?;
            uow.append_event(event)?;
            Ok(())
        })?;
        Ok(id)
    }

    /// Loads a session when it exists **and** belongs to `realm_id`.
    ///
    /// # Errors
    ///
    /// Returns store failures.
    pub fn get_session(
        &self,
        realm_id: &RealmId,
        id: &SessId,
    ) -> Result<Option<Session>, ArtifactError> {
        self.store
            .with_uow(|uow| {
                let Some(session) = uow.get_session(id)? else {
                    return Ok(None);
                };
                if session.realm_id != *realm_id {
                    return Ok(None);
                }
                Ok(Some(session))
            })
            .map_err(ArtifactError::from)
    }

    /// Deletes a session when it belongs to `realm_id`, revoking its refresh tokens.
    ///
    /// # Errors
    ///
    /// Returns [`ArtifactError::NotFound`] when missing,
    /// [`ArtifactError::RealmMismatch`] when wrong realm, or store failures.
    pub fn delete_session(&self, realm_id: &RealmId, id: &SessId) -> Result<(), ArtifactError> {
        let gate = self.store.with_uow(|uow| {
            let Some(session) = uow.get_session(id)? else {
                return Ok(Gate::NotFound);
            };
            if session.realm_id != *realm_id {
                return Ok(Gate::RealmMismatch);
            }
            uow.revoke_refresh_tokens_for_session(realm_id, id)?;
            uow.delete_session(id)?;
            uow.append_event(NewEvent {
                kind: EventKind::Logout,
                realm_id: Some(realm_id.clone()),
                actor: Actor::User(session.user_id.clone()),
                payload: EventPayload::Logout {
                    user_id: session.user_id,
                    realm_id: realm_id.clone(),
                    session_id: id.clone(),
                },
            })?;
            Ok(Gate::Ok(()))
        })?;
        gate.into_result()
    }

    /// Issues a one-time auth code; returns plaintext once. Stores only the hash.
    ///
    /// # Errors
    ///
    /// Returns crypto, store, or commit failures.
    pub fn issue_auth_code(&self, req: IssueAuthCode) -> Result<String, ArtifactError> {
        let (plaintext, code_hash) = generate_refresh_token()?;
        let expires_at = self.clock.now() + req.ttl;
        let code = AuthCode {
            realm_id: req.realm_id.clone(),
            client_id: req.client_id.clone(),
            user_id: req.user_id.clone(),
            code_hash,
            redirect_uri: req.redirect_uri,
            code_challenge: req.code_challenge,
            code_challenge_method: PKCE_S256.to_owned(),
            expires_at,
            session_id: req.session_id,
        };
        let event = NewEvent {
            kind: EventKind::CodeIssued,
            realm_id: Some(req.realm_id.clone()),
            actor: Actor::User(req.user_id.clone()),
            payload: EventPayload::CodeIssued {
                client_id: req.client_id,
                user_id: req.user_id,
                realm_id: req.realm_id,
            },
        };
        self.store.with_uow(|uow| {
            uow.put_auth_code(code)?;
            uow.append_event(event)?;
            Ok(())
        })?;
        Ok(plaintext)
    }

    /// One-time exchange with realm, client, redirect, expiry, and PKCE S256 checks.
    ///
    /// Replay (second take) yields [`ArtifactError::NotFound`].
    ///
    /// # Errors
    ///
    /// Returns not-found, expired, realm mismatch, invalid grant, or store failures.
    pub fn exchange_auth_code(&self, req: &ExchangeAuthCode) -> Result<AuthCode, ArtifactError> {
        let code_hash = hash_refresh_token(&req.code_plaintext);
        let now = self.clock.now();
        let gate = self.store.with_uow(|uow| {
            let Some(code) = uow.take_auth_code_by_hash(&code_hash)? else {
                return Ok(Gate::NotFound);
            };
            // take() dirties the UoW — every path after a hit must append an event.
            if code.realm_id != req.realm_id {
                append_code_rejected(uow, &code.realm_id, "auth_code_realm_mismatch")?;
                return Ok(Gate::RealmMismatch);
            }
            if code.expires_at <= now {
                append_code_rejected(uow, &req.realm_id, "auth_code_expired")?;
                return Ok(Gate::Expired);
            }
            if code.client_id != req.client_id {
                append_code_rejected(uow, &req.realm_id, "auth_code_client_mismatch")?;
                return Ok(Gate::InvalidGrant);
            }
            if code.redirect_uri != req.redirect_uri {
                append_code_rejected(uow, &req.realm_id, "auth_code_redirect_mismatch")?;
                return Ok(Gate::InvalidGrant);
            }
            if code.code_challenge_method != PKCE_S256
                || !verify_pkce_s256(&req.code_verifier, &code.code_challenge)
            {
                append_code_rejected(uow, &req.realm_id, "auth_code_pkce_failed")?;
                return Ok(Gate::InvalidGrant);
            }
            uow.append_event(NewEvent {
                kind: EventKind::TokenIssued,
                realm_id: Some(req.realm_id.clone()),
                actor: Actor::Client(code.client_id.clone()),
                payload: EventPayload::TokenIssued {
                    client_id: code.client_id.clone(),
                    user_id: code.user_id.clone(),
                    realm_id: req.realm_id.clone(),
                },
            })?;
            Ok(Gate::Ok(code))
        })?;
        gate.into_result()
    }

    /// Issues an opaque refresh token; returns plaintext once. Stores only the hash.
    ///
    /// Does not emit events — callers emit `token_issued` / `token_refreshed` at the
    /// use-case boundary after the full token response is ready.
    ///
    /// # Errors
    ///
    /// Returns crypto, store, or commit failures.
    pub fn issue_refresh(&self, req: IssueRefresh) -> Result<String, ArtifactError> {
        let (plaintext, token_hash) = generate_refresh_token()?;
        let expires_at = self.clock.now() + req.ttl;
        let token = RefreshToken {
            realm_id: req.realm_id.clone(),
            client_id: req.client_id.clone(),
            user_id: req.user_id.clone(),
            token_hash,
            expires_at,
            revoked: false,
            session_id: req.session_id,
        };
        // put_refresh alone is dirty — pair with a no-op-looking event only if needed.
        // Use a TokenIssued with same ids so commit invariant holds when called alone;
        // token endpoint often already emitted via exchange/consume in the same logical
        // flow but a different UoW, so we still need an event here.
        let event = NewEvent {
            kind: EventKind::TokenIssued,
            realm_id: Some(req.realm_id.clone()),
            actor: Actor::Client(req.client_id.clone()),
            payload: EventPayload::TokenIssued {
                client_id: req.client_id,
                user_id: req.user_id,
                realm_id: req.realm_id,
            },
        };
        self.store.with_uow(|uow| {
            uow.put_refresh_token(token)?;
            uow.append_event(event)?;
            Ok(())
        })?;
        Ok(plaintext)
    }

    /// Validates and consumes a refresh token (Slice 1: reject reuse).
    ///
    /// On success the token is revoked so a second consume fails with
    /// [`ArtifactError::Revoked`].
    ///
    /// # Errors
    ///
    /// Returns not-found, realm mismatch, revoked, expired, or store failures.
    pub fn consume_refresh(
        &self,
        realm_id: &RealmId,
        plaintext: &str,
    ) -> Result<RefreshToken, ArtifactError> {
        let token_hash = hash_refresh_token(plaintext);
        let now = self.clock.now();
        let gate = self.store.with_uow(|uow| {
            let Some(token) = uow.get_refresh_token_by_hash(&token_hash)? else {
                return Ok(Gate::NotFound);
            };
            if token.realm_id != *realm_id {
                return Ok(Gate::RealmMismatch);
            }
            if token.revoked {
                return Ok(Gate::Revoked);
            }
            if token.expires_at <= now {
                return Ok(Gate::Expired);
            }
            uow.revoke_refresh_token_by_hash(&token_hash)?;
            uow.append_event(NewEvent {
                kind: EventKind::TokenRefreshed,
                realm_id: Some(realm_id.clone()),
                actor: Actor::Client(token.client_id.clone()),
                payload: EventPayload::TokenRefreshed {
                    client_id: token.client_id.clone(),
                    user_id: token.user_id.clone(),
                    realm_id: realm_id.clone(),
                },
            })?;
            Ok(Gate::Ok(RefreshToken {
                revoked: true,
                ..token
            }))
        })?;
        gate.into_result()
    }

    /// Revokes a refresh token for `realm_id` without consuming it for tokens.
    ///
    /// # Errors
    ///
    /// Returns not-found, realm mismatch, or store failures.
    pub fn revoke_refresh(&self, realm_id: &RealmId, plaintext: &str) -> Result<(), ArtifactError> {
        let token_hash = hash_refresh_token(plaintext);
        let gate = self.store.with_uow(|uow| {
            let Some(token) = uow.get_refresh_token_by_hash(&token_hash)? else {
                return Ok(Gate::NotFound);
            };
            if token.realm_id != *realm_id {
                return Ok(Gate::RealmMismatch);
            }
            if token.revoked {
                return Ok(Gate::Ok(()));
            }
            uow.revoke_refresh_token_by_hash(&token_hash)?;
            uow.append_event(NewEvent {
                kind: EventKind::RefreshRevoked,
                realm_id: Some(realm_id.clone()),
                actor: Actor::User(token.user_id.clone()),
                payload: EventPayload::RefreshRevoked {
                    client_id: token.client_id,
                    user_id: token.user_id,
                    realm_id: realm_id.clone(),
                },
            })?;
            Ok(Gate::Ok(()))
        })?;
        gate.into_result()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};
    use tempfile::TempDir;
    use velumobex_crypto::pkce_s256_challenge;
    use velumobex_domain::time::FakeClock;
    use velumobex_domain::Realm;
    use velumobex_store::SqliteStore;

    fn open_service() -> (TempDir, FakeClock, ArtifactService<SqliteStore>, RealmId) {
        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let fake = FakeClock::new(start);
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(fake.clone());
        let dir = TempDir::new().expect("tempdir");
        let store = SqliteStore::open(dir.path().join("t11.db"), Arc::clone(&clock)).expect("open");
        let realm_id = RealmId::generate().expect("realm");
        store
            .with_uow(|uow| {
                uow.put_realm(Realm {
                    id: realm_id.clone(),
                    name: "app".into(),
                })?;
                uow.append_event(NewEvent {
                    kind: EventKind::RealmCreated,
                    realm_id: Some(realm_id.clone()),
                    actor: Actor::System,
                    payload: EventPayload::RealmCreated {
                        realm_id: realm_id.clone(),
                        name: "app".into(),
                    },
                })?;
                Ok(())
            })
            .expect("seed realm");
        (dir, fake, ArtifactService::new(store, clock), realm_id)
    }

    fn ids() -> (ClientId, VoidId) {
        (
            ClientId::generate().expect("client"),
            VoidId::generate().expect("user"),
        )
    }

    fn issue_code(
        svc: &ArtifactService<SqliteStore>,
        realm_id: &RealmId,
        client_id: ClientId,
        user_id: VoidId,
        challenge: &str,
    ) -> String {
        svc.issue_auth_code(IssueAuthCode {
            realm_id: realm_id.clone(),
            client_id,
            user_id,
            redirect_uri: "https://app.example/cb".into(),
            code_challenge: challenge.to_owned(),
            session_id: None,
            ttl: Duration::from_secs(60),
        })
        .expect("issue")
    }

    #[test]
    fn create_and_get_session_filters_realm() {
        let (_dir, _clock, svc, realm_id) = open_service();
        let (_client, user_id) = ids();
        let sess = svc
            .create_session(realm_id.clone(), user_id.clone())
            .expect("create");
        assert!(sess.as_str().starts_with("sess_"));

        let loaded = svc
            .get_session(&realm_id, &sess)
            .expect("get")
            .expect("some");
        assert_eq!(loaded.user_id, user_id);
        assert_eq!(loaded.realm_id, realm_id);

        let other = RealmId::generate().expect("other");
        assert!(svc.get_session(&other, &sess).expect("get").is_none());
    }

    #[test]
    fn auth_code_exchange_once_then_replay_fails() {
        let (_dir, _clock, svc, realm_id) = open_service();
        let (client_id, user_id) = ids();
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_s256_challenge(verifier);
        let plain = issue_code(
            &svc,
            &realm_id,
            client_id.clone(),
            user_id.clone(),
            &challenge,
        );

        let code = svc
            .exchange_auth_code(&ExchangeAuthCode {
                realm_id: realm_id.clone(),
                code_plaintext: plain.clone(),
                client_id: client_id.clone(),
                redirect_uri: "https://app.example/cb".into(),
                code_verifier: verifier.into(),
            })
            .expect("exchange");
        assert_eq!(code.client_id, client_id);
        assert_eq!(code.user_id, user_id);
        assert_eq!(code.code_challenge_method, PKCE_S256);

        let err = svc
            .exchange_auth_code(&ExchangeAuthCode {
                realm_id: realm_id.clone(),
                code_plaintext: plain,
                client_id,
                redirect_uri: "https://app.example/cb".into(),
                code_verifier: verifier.into(),
            })
            .expect_err("replay");
        assert!(matches!(err, ArtifactError::NotFound));
    }

    #[test]
    fn auth_code_bad_verifier_invalid_grant() {
        let (_dir, _clock, svc, realm_id) = open_service();
        let (client_id, user_id) = ids();
        let challenge = pkce_s256_challenge("good-verifier-aaaaaaaaaaaaaaaaaaaaaaaa");
        let plain = issue_code(&svc, &realm_id, client_id.clone(), user_id, &challenge);
        let err = svc
            .exchange_auth_code(&ExchangeAuthCode {
                realm_id,
                code_plaintext: plain,
                client_id,
                redirect_uri: "https://app.example/cb".into(),
                code_verifier: "wrong-verifier-bbbbbbbbbbbbbbbbbbbbbbbb".into(),
            })
            .expect_err("bad pkce");
        assert!(matches!(err, ArtifactError::InvalidGrant));
    }

    #[test]
    fn auth_code_redirect_mismatch_invalid_grant() {
        let (_dir, _clock, svc, realm_id) = open_service();
        let (client_id, user_id) = ids();
        let verifier = "verifier-cccccccccccccccccccccccccccccccc";
        let plain = issue_code(
            &svc,
            &realm_id,
            client_id.clone(),
            user_id,
            &pkce_s256_challenge(verifier),
        );
        let err = svc
            .exchange_auth_code(&ExchangeAuthCode {
                realm_id,
                code_plaintext: plain,
                client_id,
                redirect_uri: "https://evil.example/cb".into(),
                code_verifier: verifier.into(),
            })
            .expect_err("redirect");
        assert!(matches!(err, ArtifactError::InvalidGrant));
    }

    #[test]
    fn auth_code_expired_via_fake_clock() {
        let (_dir, clock, svc, realm_id) = open_service();
        let (client_id, user_id) = ids();
        let verifier = "verifier-dddddddddddddddddddddddddddddddd";
        let plain = svc
            .issue_auth_code(IssueAuthCode {
                realm_id: realm_id.clone(),
                client_id: client_id.clone(),
                user_id,
                redirect_uri: "https://app.example/cb".into(),
                code_challenge: pkce_s256_challenge(verifier),
                session_id: None,
                ttl: Duration::from_secs(30),
            })
            .expect("issue");

        clock.advance(Duration::from_secs(31));
        let err = svc
            .exchange_auth_code(&ExchangeAuthCode {
                realm_id,
                code_plaintext: plain,
                client_id,
                redirect_uri: "https://app.example/cb".into(),
                code_verifier: verifier.into(),
            })
            .expect_err("expired");
        assert!(matches!(err, ArtifactError::Expired));
    }

    #[test]
    fn auth_code_wrong_realm_rejected() {
        let (_dir, _clock, svc, realm_id) = open_service();
        let (client_id, user_id) = ids();
        let verifier = "verifier-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let plain = issue_code(
            &svc,
            &realm_id,
            client_id.clone(),
            user_id,
            &pkce_s256_challenge(verifier),
        );

        let other = RealmId::generate().expect("other");
        let err = svc
            .exchange_auth_code(&ExchangeAuthCode {
                realm_id: other,
                code_plaintext: plain,
                client_id,
                redirect_uri: "https://app.example/cb".into(),
                code_verifier: verifier.into(),
            })
            .expect_err("wrong realm");
        assert!(matches!(err, ArtifactError::RealmMismatch));
    }

    #[test]
    fn refresh_revoke_then_consume_fails() {
        let (_dir, _clock, svc, realm_id) = open_service();
        let (client_id, user_id) = ids();
        let plain = svc
            .issue_refresh(IssueRefresh {
                realm_id: realm_id.clone(),
                client_id,
                user_id,
                session_id: None,
                ttl: Duration::from_secs(3600),
            })
            .expect("issue");

        svc.revoke_refresh(&realm_id, &plain).expect("revoke");
        let err = svc.consume_refresh(&realm_id, &plain).expect_err("revoked");
        assert!(matches!(err, ArtifactError::Revoked));
    }

    #[test]
    fn refresh_consume_rejects_reuse() {
        let (_dir, _clock, svc, realm_id) = open_service();
        let (client_id, user_id) = ids();
        let plain = svc
            .issue_refresh(IssueRefresh {
                realm_id: realm_id.clone(),
                client_id: client_id.clone(),
                user_id: user_id.clone(),
                session_id: None,
                ttl: Duration::from_secs(3600),
            })
            .expect("issue");

        let first = svc.consume_refresh(&realm_id, &plain).expect("first");
        assert_eq!(first.client_id, client_id);
        assert_eq!(first.user_id, user_id);
        assert!(first.revoked);

        let err = svc.consume_refresh(&realm_id, &plain).expect_err("reuse");
        assert!(matches!(err, ArtifactError::Revoked));
    }

    #[test]
    fn refresh_expired_via_fake_clock() {
        let (_dir, clock, svc, realm_id) = open_service();
        let (client_id, user_id) = ids();
        let plain = svc
            .issue_refresh(IssueRefresh {
                realm_id: realm_id.clone(),
                client_id,
                user_id,
                session_id: None,
                ttl: Duration::from_secs(60),
            })
            .expect("issue");

        clock.advance(Duration::from_secs(61));
        let err = svc.consume_refresh(&realm_id, &plain).expect_err("expired");
        assert!(matches!(err, ArtifactError::Expired));
    }

    #[test]
    fn refresh_wrong_realm_rejected() {
        let (_dir, _clock, svc, realm_id) = open_service();
        let (client_id, user_id) = ids();
        let plain = svc
            .issue_refresh(IssueRefresh {
                realm_id: realm_id.clone(),
                client_id,
                user_id,
                session_id: None,
                ttl: Duration::from_secs(3600),
            })
            .expect("issue");

        let other = RealmId::generate().expect("other");
        let err = svc
            .consume_refresh(&other, &plain)
            .expect_err("wrong realm");
        assert!(matches!(err, ArtifactError::RealmMismatch));
    }
}
