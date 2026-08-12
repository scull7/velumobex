//! SQLite durable backend for the store port.

mod codec;
mod migrate;
mod uow;

use crate::error::StoreError;
use crate::port::{Store, UnitOfWork};
use migrate::migrate;
use rusqlite::{Connection, TransactionBehavior};
use std::path::Path;
use std::sync::{Arc, Mutex};
use uow::{generate_uow_id, SqliteUnitOfWork};
use velumobex_domain::time::Clock;

/// SQLite-backed [`Store`] with connection-scoped units of work.
pub struct SqliteStore {
    conn: Mutex<Connection>,
    clock: Arc<dyn Clock + Send + Sync>,
}

impl SqliteStore {
    /// Opens (or creates) a SQLite database at `path`, runs migrations, and binds `clock`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the file cannot be opened or migrations fail.
    pub fn open(
        path: impl AsRef<Path>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Result<Self, StoreError> {
        let conn = Connection::open(path.as_ref())?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;",
        )?;
        migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            clock,
        })
    }
}

impl Store for SqliteStore {
    fn with_uow<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut dyn UnitOfWork) -> Result<T, StoreError>,
    {
        let mut guard = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;

        let mut uow = SqliteUnitOfWork {
            tx,
            clock: Arc::clone(&self.clock),
            uow_id: generate_uow_id()?,
            dirty: false,
            event_count: 0,
        };

        let result = f(&mut uow);

        match result {
            Ok(value) => {
                if uow.dirty && uow.event_count == 0 {
                    // Drop rolls back the unfinished transaction.
                    drop(uow);
                    return Err(StoreError::EventsRequired);
                }
                uow.tx.commit()?;
                Ok(value)
            }
            Err(err) => {
                // Explicit rollback; drop would also roll back.
                let _ = uow.tx.rollback();
                Err(err)
            }
        }
    }
}

impl Store for Arc<SqliteStore> {
    fn with_uow<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut dyn UnitOfWork) -> Result<T, StoreError>,
    {
        (**self).with_uow(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreError;
    use std::time::{Duration, UNIX_EPOCH};
    use tempfile::TempDir;
    use velumobex_domain::time::FakeClock;
    use velumobex_domain::{
        Actor, AuthCode, Client, ClientId, Credential, EventKind, EventPayload, KeyId, NewEvent,
        Realm, RealmId, RefreshToken, SessId, Session, SigningKeyMeta, SigningKeyRecord, User,
        VoidId,
    };

    fn open_temp(clock: Arc<dyn Clock + Send + Sync>) -> (TempDir, SqliteStore) {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join(format!(
            "velumobex-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let store = SqliteStore::open(&path, clock).expect("open");
        (dir, store)
    }

    fn fixed_clock() -> (FakeClock, Arc<dyn Clock + Send + Sync>) {
        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let fake = FakeClock::new(start);
        let arc: Arc<dyn Clock + Send + Sync> = Arc::new(fake.clone());
        (fake, arc)
    }

    fn sample_realm() -> Realm {
        Realm {
            id: RealmId::generate().expect("id"),
            name: "ops".into(),
        }
    }

    fn realm_created(realm: &Realm) -> NewEvent {
        NewEvent {
            kind: EventKind::RealmCreated,
            realm_id: Some(realm.id.clone()),
            actor: Actor::System,
            payload: EventPayload::RealmCreated {
                realm_id: realm.id.clone(),
                name: realm.name.clone(),
            },
        }
    }

    #[test]
    fn put_realm_with_event_survives_reopen() {
        let (_clock, clock_arc) = fixed_clock();
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("reopen.db");
        let realm = sample_realm();

        {
            let store = SqliteStore::open(&path, Arc::clone(&clock_arc)).expect("open");
            store
                .with_uow(|uow| {
                    uow.put_realm(realm.clone())?;
                    let rec = uow.append_event(realm_created(&realm))?;
                    assert_eq!(rec.kind, EventKind::RealmCreated);
                    assert!(rec.id.as_str().starts_with("evt_"));
                    Ok(())
                })
                .expect("commit");
        }

        let store = SqliteStore::open(&path, clock_arc).expect("reopen");
        store
            .with_uow(|uow| {
                let loaded = uow.get_realm(&realm.id)?.expect("realm");
                assert_eq!(loaded, realm);
                let events = uow.list_events(None, 10)?;
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].kind, EventKind::RealmCreated);
                assert_eq!(
                    events[0].payload,
                    EventPayload::RealmCreated {
                        realm_id: realm.id.clone(),
                        name: realm.name.clone(),
                    }
                );
                Ok(())
            })
            .expect("read");
    }

    #[test]
    fn dirty_without_events_is_rejected() {
        let (_clock, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);
        let realm = sample_realm();

        let err = store
            .with_uow(|uow| {
                uow.put_realm(realm)?;
                Ok(())
            })
            .expect_err("must reject");

        assert!(matches!(err, StoreError::EventsRequired));

        store
            .with_uow(|uow| {
                assert!(uow.is_empty()?);
                Ok(())
            })
            .expect("still empty");
    }

    #[test]
    fn read_only_uow_ok() {
        let (_clock, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);

        store
            .with_uow(|uow| {
                assert!(uow.is_empty()?);
                assert!(uow.get_realm_by_name("missing")?.is_none());
                Ok(())
            })
            .expect("read-only");
    }

    #[test]
    fn event_only_login_failed_ok() {
        let (_clock, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);
        let realm_id = RealmId::generate().expect("realm");

        store
            .with_uow(|uow| {
                let rec = uow.append_event(NewEvent {
                    kind: EventKind::LoginFailed,
                    realm_id: Some(realm_id.clone()),
                    actor: Actor::System,
                    payload: EventPayload::LoginFailed {
                        realm_id: realm_id.clone(),
                        username: Some("alice".into()),
                        reason: "bad_password".into(),
                    },
                })?;
                assert_eq!(rec.kind, EventKind::LoginFailed);
                Ok(())
            })
            .expect("event-only");

        store
            .with_uow(|uow| {
                let events = uow.list_events(None, 10)?;
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].kind, EventKind::LoginFailed);
                Ok(())
            })
            .expect("list");
    }

    #[test]
    fn auth_code_take_is_one_time() {
        let (fake, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);
        let realm = sample_realm();
        let user_id = VoidId::generate().expect("user");
        let client_id = ClientId::generate().expect("client");
        let code = AuthCode {
            realm_id: realm.id.clone(),
            client_id: client_id.clone(),
            user_id: user_id.clone(),
            code_hash: "hash-abc".into(),
            redirect_uri: "https://app.example/cb".into(),
            code_challenge: "challenge".into(),
            code_challenge_method: "S256".into(),
            expires_at: fake.now() + Duration::from_secs(60),
            session_id: None,
        };

        store
            .with_uow(|uow| {
                uow.put_realm(realm.clone())?;
                uow.put_auth_code(code.clone())?;
                uow.append_event(realm_created(&realm))?;
                uow.append_event(NewEvent {
                    kind: EventKind::CodeIssued,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::User(user_id.clone()),
                    payload: EventPayload::CodeIssued {
                        client_id: client_id.clone(),
                        user_id: user_id.clone(),
                        realm_id: realm.id.clone(),
                    },
                })?;
                Ok(())
            })
            .expect("put code");

        store
            .with_uow(|uow| {
                let first = uow.take_auth_code_by_hash("hash-abc")?.expect("first take");
                assert_eq!(first.code_hash, "hash-abc");
                uow.append_event(NewEvent {
                    kind: EventKind::TokenIssued,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::Client(client_id.clone()),
                    payload: EventPayload::TokenIssued {
                        client_id: client_id.clone(),
                        user_id: user_id.clone(),
                        realm_id: realm.id.clone(),
                    },
                })?;
                Ok(())
            })
            .expect("take");

        store
            .with_uow(|uow| {
                assert!(uow.take_auth_code_by_hash("hash-abc")?.is_none());
                Ok(())
            })
            .expect("second take empty");
    }

    #[test]
    fn refresh_token_revoke() {
        let (fake, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);
        let realm = sample_realm();
        let user_id = VoidId::generate().expect("user");
        let client_id = ClientId::generate().expect("client");
        let token = RefreshToken {
            realm_id: realm.id.clone(),
            client_id: client_id.clone(),
            user_id: user_id.clone(),
            token_hash: "refresh-hash".into(),
            expires_at: fake.now() + Duration::from_secs(3600),
            revoked: false,
            session_id: Some(SessId::generate().expect("sess")),
        };

        store
            .with_uow(|uow| {
                uow.put_realm(realm.clone())?;
                uow.put_refresh_token(token.clone())?;
                uow.append_event(realm_created(&realm))?;
                Ok(())
            })
            .expect("put");

        store
            .with_uow(|uow| {
                uow.revoke_refresh_token_by_hash("refresh-hash")?;
                uow.append_event(NewEvent {
                    kind: EventKind::RefreshRevoked,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::User(user_id.clone()),
                    payload: EventPayload::RefreshRevoked {
                        client_id: client_id.clone(),
                        user_id: user_id.clone(),
                        realm_id: realm.id.clone(),
                    },
                })?;
                Ok(())
            })
            .expect("revoke");

        store
            .with_uow(|uow| {
                let loaded = uow
                    .get_refresh_token_by_hash("refresh-hash")?
                    .expect("token");
                assert!(loaded.revoked);
                Ok(())
            })
            .expect("check");
    }

    #[test]
    fn refresh_tokens_revoke_for_session() {
        let (fake, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);
        let realm = sample_realm();
        let other_realm = Realm {
            id: RealmId::generate().expect("other realm"),
            name: "other".into(),
        };
        let user_id = VoidId::generate().expect("user");
        let client_id = ClientId::generate().expect("client");
        let session_id = SessId::generate().expect("sess");
        let other_session = SessId::generate().expect("other sess");
        let expires_at = fake.now() + Duration::from_secs(3600);

        let bound = RefreshToken {
            realm_id: realm.id.clone(),
            client_id: client_id.clone(),
            user_id: user_id.clone(),
            token_hash: "bound-hash".into(),
            expires_at,
            revoked: false,
            session_id: Some(session_id.clone()),
        };
        let other_sess_token = RefreshToken {
            realm_id: realm.id.clone(),
            client_id: client_id.clone(),
            user_id: user_id.clone(),
            token_hash: "other-sess-hash".into(),
            expires_at,
            revoked: false,
            session_id: Some(other_session),
        };
        let other_realm_token = RefreshToken {
            realm_id: other_realm.id.clone(),
            client_id: client_id.clone(),
            user_id: user_id.clone(),
            token_hash: "other-realm-hash".into(),
            expires_at,
            revoked: false,
            session_id: Some(session_id.clone()),
        };

        store
            .with_uow(|uow| {
                uow.put_realm(realm.clone())?;
                uow.put_realm(other_realm.clone())?;
                uow.put_refresh_token(bound)?;
                uow.put_refresh_token(other_sess_token)?;
                uow.put_refresh_token(other_realm_token)?;
                uow.append_event(realm_created(&realm))?;
                Ok(())
            })
            .expect("put");

        store
            .with_uow(|uow| {
                uow.revoke_refresh_tokens_for_session(&realm.id, &session_id)?;
                uow.append_event(NewEvent {
                    kind: EventKind::RefreshRevoked,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::User(user_id.clone()),
                    payload: EventPayload::RefreshRevoked {
                        client_id: client_id.clone(),
                        user_id: user_id.clone(),
                        realm_id: realm.id.clone(),
                    },
                })?;
                Ok(())
            })
            .expect("revoke session");

        store
            .with_uow(|uow| {
                assert!(
                    uow.get_refresh_token_by_hash("bound-hash")?
                        .expect("bound")
                        .revoked
                );
                assert!(
                    !uow.get_refresh_token_by_hash("other-sess-hash")?
                        .expect("other sess")
                        .revoked
                );
                assert!(
                    !uow.get_refresh_token_by_hash("other-realm-hash")?
                        .expect("other realm")
                        .revoked
                );
                Ok(())
            })
            .expect("check");
    }

    #[test]
    fn fake_clock_sets_occurred_at() {
        let (fake, clock_arc) = fixed_clock();
        let expected = fake.now();
        let (_dir, store) = open_temp(clock_arc);
        let realm = sample_realm();

        store
            .with_uow(|uow| {
                uow.put_realm(realm.clone())?;
                let rec = uow.append_event(realm_created(&realm))?;
                assert_eq!(rec.occurred_at, expected);
                Ok(())
            })
            .expect("commit");

        fake.advance(Duration::from_secs(120));
        let later = fake.now();

        store
            .with_uow(|uow| {
                let rec = uow.append_event(NewEvent {
                    kind: EventKind::LoginFailed,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::System,
                    payload: EventPayload::LoginFailed {
                        realm_id: realm.id.clone(),
                        username: None,
                        reason: "locked".into(),
                    },
                })?;
                assert_eq!(rec.occurred_at, later);
                assert_ne!(rec.occurred_at, expected);
                Ok(())
            })
            .expect("second");
    }

    #[test]
    fn multi_entity_atomic_with_shared_uow_id() {
        let (fake, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);
        let realm = sample_realm();
        let user = User {
            id: VoidId::generate().expect("u"),
            realm_id: realm.id.clone(),
            username: Some("alice".into()),
            email: None,
            credential_handle: Some("cred-1".into()),
            disabled: false,
        };
        let client = Client::public(
            ClientId::generate().expect("c"),
            realm.id.clone(),
            vec!["https://app.example/cb".into()],
        );
        let session = Session {
            id: SessId::generate().expect("s"),
            realm_id: realm.id.clone(),
            user_id: user.id.clone(),
        };
        let key = SigningKeyRecord {
            meta: SigningKeyMeta {
                id: KeyId::generate().expect("k"),
                realm_id: realm.id.clone(),
                kid: "kid-1".into(),
            },
            public_jwk: r#"{"kty":"OKP","crv":"Ed25519","x":"abc"}"#.into(),
            private_key_path: "/var/lib/velumobex/keys/realm.pem".into(),
        };

        let uow_id = store
            .with_uow(|uow| {
                uow.put_realm(realm.clone())?;
                uow.put_user(user.clone())?;
                uow.put_client(client.clone())?;
                uow.put_session(session.clone())?;
                uow.put_signing_key(key.clone())?;
                let e1 = uow.append_event(realm_created(&realm))?;
                let e2 = uow.append_event(NewEvent {
                    kind: EventKind::UserCreated,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::System,
                    payload: EventPayload::UserCreated {
                        user_id: user.id.clone(),
                        realm_id: realm.id.clone(),
                    },
                })?;
                assert_eq!(e1.uow_id, e2.uow_id);
                assert!(e1.uow_id.starts_with("uow_"));
                Ok(e1.uow_id)
            })
            .expect("multi");

        store
            .with_uow(|uow| {
                assert_eq!(
                    uow.get_user(&user.id)?.expect("user").username.as_deref(),
                    Some("alice")
                );
                assert_eq!(uow.get_client(&client.id)?.expect("client"), client);
                assert_eq!(uow.get_session(&session.id)?.expect("sess"), session);
                let sk = uow.get_active_signing_key(&realm.id)?.expect("key");
                assert_eq!(sk.private_key_path, key.private_key_path);
                assert!(!sk.public_jwk.contains("BEGIN PRIVATE"));
                let events = uow.list_events(None, 10)?;
                assert_eq!(events.len(), 2);
                assert!(events.iter().all(|e| e.uow_id == uow_id));
                assert_eq!(events[0].occurred_at, fake.now());
                Ok(())
            })
            .expect("verify");
    }

    #[test]
    fn rollback_on_closure_error() {
        let (_clock, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);
        let realm = sample_realm();

        let err = store
            .with_uow(|uow| {
                uow.put_realm(realm.clone())?;
                uow.append_event(realm_created(&realm))?;
                Err::<(), StoreError>(StoreError::InvalidData("force fail".into()))
            })
            .expect_err("err");
        assert!(matches!(err, StoreError::InvalidData(_)));

        store
            .with_uow(|uow| {
                assert!(uow.is_empty()?);
                Ok(())
            })
            .expect("rolled back");
    }

    #[test]
    fn kind_payload_mismatch_rejected() {
        let (_clock, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);
        let realm_id = RealmId::generate().expect("r");

        let err = store
            .with_uow(|uow| {
                uow.append_event(NewEvent {
                    kind: EventKind::Bootstrap,
                    realm_id: Some(realm_id.clone()),
                    actor: Actor::System,
                    payload: EventPayload::Logout {
                        user_id: VoidId::generate().expect("u"),
                        realm_id: realm_id.clone(),
                        session_id: SessId::generate().expect("s"),
                    },
                })?;
                Ok(())
            })
            .expect_err("mismatch");
        assert!(matches!(err, StoreError::KindPayloadMismatch));
    }

    #[test]
    fn remaining_catalog_kinds_append_and_list() {
        let (_clock, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);
        let realm = sample_realm();
        let user = VoidId::generate().expect("u");
        let client = ClientId::generate().expect("c");
        let sess = SessId::generate().expect("s");

        store
            .with_uow(|uow| {
                uow.append_event(NewEvent {
                    kind: EventKind::Bootstrap,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::System,
                    payload: EventPayload::Bootstrap {
                        ops_realm_id: realm.id.clone(),
                    },
                })?;
                uow.append_event(NewEvent {
                    kind: EventKind::ClientCreated,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::System,
                    payload: EventPayload::ClientCreated {
                        client_id: client.clone(),
                        realm_id: realm.id.clone(),
                    },
                })?;
                uow.append_event(NewEvent {
                    kind: EventKind::LoginSucceeded,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::User(user.clone()),
                    payload: EventPayload::LoginSucceeded {
                        user_id: user.clone(),
                        realm_id: realm.id.clone(),
                        session_id: sess.clone(),
                    },
                })?;
                uow.append_event(NewEvent {
                    kind: EventKind::TokenRefreshed,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::Client(client.clone()),
                    payload: EventPayload::TokenRefreshed {
                        client_id: client.clone(),
                        user_id: user.clone(),
                        realm_id: realm.id.clone(),
                    },
                })?;
                uow.append_event(NewEvent {
                    kind: EventKind::Logout,
                    realm_id: Some(realm.id.clone()),
                    actor: Actor::User(user.clone()),
                    payload: EventPayload::Logout {
                        user_id: user.clone(),
                        realm_id: realm.id.clone(),
                        session_id: sess.clone(),
                    },
                })?;
                Ok(())
            })
            .expect("append catalog");

        store
            .with_uow(|uow| {
                let events = uow.list_events(None, 20)?;
                let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
                assert!(kinds.contains(&EventKind::Bootstrap));
                assert!(kinds.contains(&EventKind::ClientCreated));
                assert!(kinds.contains(&EventKind::LoginSucceeded));
                assert!(kinds.contains(&EventKind::TokenRefreshed));
                assert!(kinds.contains(&EventKind::Logout));
                Ok(())
            })
            .expect("list");
    }

    #[test]
    fn credential_put_get_round_trip() {
        let (_clock, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);
        let realm = sample_realm();
        let cred = Credential {
            handle: "cred-handle-1".into(),
            password_hash: "$argon2id$placeholder".into(),
        };

        store
            .with_uow(|uow| {
                uow.put_realm(realm.clone())?;
                uow.put_credential(cred.clone())?;
                uow.append_event(realm_created(&realm))?;
                Ok(())
            })
            .expect("put");

        store
            .with_uow(|uow| {
                let got = uow
                    .get_credential("cred-handle-1")?
                    .expect("credential exists");
                assert_eq!(got.handle, cred.handle);
                assert_eq!(got.password_hash, cred.password_hash);
                Ok(())
            })
            .expect("get");
    }

    #[test]
    fn list_realms_users_clients_scoped_and_ordered() {
        let (_clock, clock_arc) = fixed_clock();
        let (_dir, store) = open_temp(clock_arc);

        let realm_b = Realm {
            id: RealmId::generate().expect("id"),
            name: "beta".into(),
        };
        let realm_a = Realm {
            id: RealmId::generate().expect("id"),
            name: "alpha".into(),
        };
        let user_a = User {
            id: VoidId::generate().expect("id"),
            realm_id: realm_a.id.clone(),
            username: Some("alice".into()),
            email: None,
            credential_handle: None,
            disabled: false,
        };
        let user_b = User {
            id: VoidId::generate().expect("id"),
            realm_id: realm_a.id.clone(),
            username: Some("bob".into()),
            email: None,
            credential_handle: None,
            disabled: false,
        };
        let user_other = User {
            id: VoidId::generate().expect("id"),
            realm_id: realm_b.id.clone(),
            username: Some("other".into()),
            email: None,
            credential_handle: None,
            disabled: false,
        };
        let client_a = Client::public(
            ClientId::generate().expect("id"),
            realm_a.id.clone(),
            vec!["https://a.example/cb".into()],
        );
        let client_b = Client::public(
            ClientId::generate().expect("id"),
            realm_a.id.clone(),
            vec!["https://b.example/cb".into()],
        );
        let client_other = Client::public(
            ClientId::generate().expect("id"),
            realm_b.id.clone(),
            vec!["https://other.example/cb".into()],
        );

        store
            .with_uow(|uow| {
                uow.put_realm(realm_b.clone())?;
                uow.put_realm(realm_a.clone())?;
                uow.put_user(user_b.clone())?;
                uow.put_user(user_a.clone())?;
                uow.put_user(user_other.clone())?;
                uow.put_client(client_b.clone())?;
                uow.put_client(client_a.clone())?;
                uow.put_client(client_other.clone())?;
                uow.append_event(realm_created(&realm_a))?;
                uow.append_event(realm_created(&realm_b))?;
                Ok(())
            })
            .expect("seed");

        store
            .with_uow(|uow| {
                let realms = uow.list_realms()?;
                assert_eq!(realms.len(), 2);
                assert_eq!(realms[0].name, "alpha");
                assert_eq!(realms[1].name, "beta");

                let users = uow.list_users(&realm_a.id)?;
                assert_eq!(users.len(), 2);
                assert!(users.iter().all(|u| u.realm_id == realm_a.id));
                assert!(users[0].id.as_str() <= users[1].id.as_str());

                let clients = uow.list_clients(&realm_a.id)?;
                assert_eq!(clients.len(), 2);
                assert!(clients.iter().all(|c| c.realm_id == realm_a.id));
                assert!(clients[0].id.as_str() <= clients[1].id.as_str());

                assert_eq!(uow.list_users(&realm_b.id)?.len(), 1);
                assert_eq!(uow.list_clients(&realm_b.id)?.len(), 1);
                Ok(())
            })
            .expect("list");
    }
}
