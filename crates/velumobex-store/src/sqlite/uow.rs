//! SQLite-backed unit of work.

use super::codec::{
    decode_actor, decode_payload, decode_string_list, encode_actor, encode_payload,
    encode_string_list, ensure_kind_matches,
};
use crate::error::StoreError;
use crate::port::UnitOfWork;
use rusqlite::{params, OptionalExtension, Transaction};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use velumobex_domain::time::Clock;
use velumobex_domain::{
    AuthCode, Client, ClientId, Credential, EventKind, EventRecord, EvtId, KeyId, NewEvent, Realm,
    RealmId, RefreshToken, SessId, Session, SigningKeyMeta, SigningKeyRecord, User, VoidId,
};

pub(crate) struct SqliteUnitOfWork<'conn> {
    pub(crate) tx: Transaction<'conn>,
    pub(crate) clock: Arc<dyn Clock + Send + Sync>,
    pub(crate) uow_id: String,
    pub(crate) dirty: bool,
    pub(crate) event_count: u32,
}

impl SqliteUnitOfWork<'_> {
    fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    fn map_user_row(
        id_s: String,
        realm_s: String,
        username: Option<String>,
        email: Option<String>,
        credential_handle: Option<String>,
        disabled: i64,
    ) -> Result<User, StoreError> {
        Ok(User {
            id: parse_id(id_s)?,
            realm_id: parse_id(realm_s)?,
            username,
            email,
            credential_handle,
            disabled: disabled != 0,
        })
    }

    fn query_user(
        &mut self,
        sql: &str,
        p1: &str,
        p2: Option<&str>,
    ) -> Result<Option<User>, StoreError> {
        let mapped = |row: &rusqlite::Row<'_>| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, i64>(5)?,
            ))
        };
        let row = match p2 {
            Some(p2) => self.tx.query_row(sql, params![p1, p2], mapped).optional()?,
            None => self.tx.query_row(sql, params![p1], mapped).optional()?,
        };
        row.map(
            |(id_s, realm_s, username, email, credential_handle, disabled)| {
                Self::map_user_row(id_s, realm_s, username, email, credential_handle, disabled)
            },
        )
        .transpose()
    }
}

impl UnitOfWork for SqliteUnitOfWork<'_> {
    fn is_empty(&mut self) -> Result<bool, StoreError> {
        let count: i64 = self.tx.query_row(
            "SELECT
                (SELECT COUNT(*) FROM realms) +
                (SELECT COUNT(*) FROM events)",
            [],
            |row| row.get(0),
        )?;
        Ok(count == 0)
    }

    fn put_realm(&mut self, realm: Realm) -> Result<(), StoreError> {
        self.mark_dirty();
        self.tx.execute(
            "INSERT INTO realms (id, name) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET name = excluded.name",
            params![realm.id.as_str(), realm.name],
        )?;
        Ok(())
    }

    fn get_realm(&mut self, id: &RealmId) -> Result<Option<Realm>, StoreError> {
        let row = self
            .tx
            .query_row(
                "SELECT id, name FROM realms WHERE id = ?1",
                params![id.as_str()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        row.map(|(id_s, name)| {
            Ok(Realm {
                id: parse_id(id_s)?,
                name,
            })
        })
        .transpose()
    }

    fn get_realm_by_name(&mut self, name: &str) -> Result<Option<Realm>, StoreError> {
        let row = self
            .tx
            .query_row(
                "SELECT id, name FROM realms WHERE name = ?1",
                params![name],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        row.map(|(id_s, name)| {
            Ok(Realm {
                id: parse_id(id_s)?,
                name,
            })
        })
        .transpose()
    }

    fn list_realms(&mut self) -> Result<Vec<Realm>, StoreError> {
        let mut stmt = self
            .tx
            .prepare("SELECT id, name FROM realms ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id_s, name) = row?;
            out.push(Realm {
                id: parse_id(id_s)?,
                name,
            });
        }
        Ok(out)
    }

    fn put_user(&mut self, user: User) -> Result<(), StoreError> {
        self.mark_dirty();
        self.tx.execute(
            "INSERT INTO users (id, realm_id, username, email, credential_handle, disabled)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                realm_id = excluded.realm_id,
                username = excluded.username,
                email = excluded.email,
                credential_handle = excluded.credential_handle,
                disabled = excluded.disabled",
            params![
                user.id.as_str(),
                user.realm_id.as_str(),
                user.username,
                user.email,
                user.credential_handle,
                i64::from(user.disabled),
            ],
        )?;
        Ok(())
    }

    fn get_user(&mut self, id: &VoidId) -> Result<Option<User>, StoreError> {
        self.query_user(
            "SELECT id, realm_id, username, email, credential_handle, disabled
             FROM users WHERE id = ?1",
            id.as_str(),
            None,
        )
    }

    fn find_user_by_username(
        &mut self,
        realm_id: &RealmId,
        username: &str,
    ) -> Result<Option<User>, StoreError> {
        self.query_user(
            "SELECT id, realm_id, username, email, credential_handle, disabled
             FROM users WHERE realm_id = ?1 AND username = ?2",
            realm_id.as_str(),
            Some(username),
        )
    }

    fn find_user_by_email(
        &mut self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, StoreError> {
        self.query_user(
            "SELECT id, realm_id, username, email, credential_handle, disabled
             FROM users WHERE realm_id = ?1 AND email = ?2 LIMIT 1",
            realm_id.as_str(),
            Some(email),
        )
    }

    fn list_users(&mut self, realm_id: &RealmId) -> Result<Vec<User>, StoreError> {
        let mut stmt = self.tx.prepare(
            "SELECT id, realm_id, username, email, credential_handle, disabled
             FROM users WHERE realm_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![realm_id.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id_s, realm_s, username, email, credential_handle, disabled) = row?;
            out.push(Self::map_user_row(
                id_s,
                realm_s,
                username,
                email,
                credential_handle,
                disabled,
            )?);
        }
        Ok(out)
    }

    fn put_credential(&mut self, credential: Credential) -> Result<(), StoreError> {
        self.mark_dirty();
        self.tx.execute(
            "INSERT INTO credentials (handle, password_hash) VALUES (?1, ?2)
             ON CONFLICT(handle) DO UPDATE SET password_hash = excluded.password_hash",
            params![credential.handle, credential.password_hash],
        )?;
        Ok(())
    }

    fn get_credential(&mut self, handle: &str) -> Result<Option<Credential>, StoreError> {
        self.tx
            .query_row(
                "SELECT handle, password_hash FROM credentials WHERE handle = ?1",
                params![handle],
                |row| {
                    Ok(Credential {
                        handle: row.get(0)?,
                        password_hash: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    fn put_client(&mut self, client: Client) -> Result<(), StoreError> {
        self.mark_dirty();
        let uris = encode_string_list(&client.redirect_uris);
        self.tx.execute(
            "INSERT INTO clients (id, realm_id, redirect_uris, public)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                realm_id = excluded.realm_id,
                redirect_uris = excluded.redirect_uris,
                public = excluded.public",
            params![
                client.id.as_str(),
                client.realm_id.as_str(),
                uris,
                i64::from(client.public),
            ],
        )?;
        Ok(())
    }

    fn get_client(&mut self, id: &ClientId) -> Result<Option<Client>, StoreError> {
        let row = self
            .tx
            .query_row(
                "SELECT id, realm_id, redirect_uris, public FROM clients WHERE id = ?1",
                params![id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(id_s, realm_s, uris_raw, public)| {
            Ok(Client {
                id: parse_id(id_s)?,
                realm_id: parse_id(realm_s)?,
                redirect_uris: decode_string_list(&uris_raw)?,
                public: public != 0,
            })
        })
        .transpose()
    }

    fn list_clients(&mut self, realm_id: &RealmId) -> Result<Vec<Client>, StoreError> {
        let mut stmt = self.tx.prepare(
            "SELECT id, realm_id, redirect_uris, public
             FROM clients WHERE realm_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![realm_id.as_str()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id_s, realm_s, uris_raw, public) = row?;
            out.push(Client {
                id: parse_id(id_s)?,
                realm_id: parse_id(realm_s)?,
                redirect_uris: decode_string_list(&uris_raw)?,
                public: public != 0,
            });
        }
        Ok(out)
    }

    fn put_session(&mut self, session: Session) -> Result<(), StoreError> {
        self.mark_dirty();
        self.tx.execute(
            "INSERT INTO sessions (id, realm_id, user_id) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
                realm_id = excluded.realm_id,
                user_id = excluded.user_id",
            params![
                session.id.as_str(),
                session.realm_id.as_str(),
                session.user_id.as_str(),
            ],
        )?;
        Ok(())
    }

    fn get_session(&mut self, id: &SessId) -> Result<Option<Session>, StoreError> {
        let row = self
            .tx
            .query_row(
                "SELECT id, realm_id, user_id FROM sessions WHERE id = ?1",
                params![id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(id_s, realm_s, user_s)| {
            Ok(Session {
                id: parse_id(id_s)?,
                realm_id: parse_id(realm_s)?,
                user_id: parse_id(user_s)?,
            })
        })
        .transpose()
    }

    fn delete_session(&mut self, id: &SessId) -> Result<(), StoreError> {
        self.mark_dirty();
        self.tx
            .execute("DELETE FROM sessions WHERE id = ?1", params![id.as_str()])?;
        Ok(())
    }

    fn put_auth_code(&mut self, code: AuthCode) -> Result<(), StoreError> {
        self.mark_dirty();
        let expires_at_ms = system_time_to_ms(code.expires_at)?;
        let session_id = code.session_id.as_ref().map(SessId::as_str);
        self.tx.execute(
            "INSERT INTO auth_codes (
                code_hash, realm_id, client_id, user_id, redirect_uri,
                code_challenge, code_challenge_method, expires_at_ms, session_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(code_hash) DO UPDATE SET
                realm_id = excluded.realm_id,
                client_id = excluded.client_id,
                user_id = excluded.user_id,
                redirect_uri = excluded.redirect_uri,
                code_challenge = excluded.code_challenge,
                code_challenge_method = excluded.code_challenge_method,
                expires_at_ms = excluded.expires_at_ms,
                session_id = excluded.session_id",
            params![
                code.code_hash,
                code.realm_id.as_str(),
                code.client_id.as_str(),
                code.user_id.as_str(),
                code.redirect_uri,
                code.code_challenge,
                code.code_challenge_method,
                expires_at_ms,
                session_id,
            ],
        )?;
        Ok(())
    }

    fn take_auth_code_by_hash(&mut self, code_hash: &str) -> Result<Option<AuthCode>, StoreError> {
        let row = self
            .tx
            .query_row(
                "SELECT code_hash, realm_id, client_id, user_id, redirect_uri,
                        code_challenge, code_challenge_method, expires_at_ms, session_id
                 FROM auth_codes WHERE code_hash = ?1",
                params![code_hash],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, Option<String>>(8)?,
                    ))
                },
            )
            .optional()?;

        let code = match row {
            None => None,
            Some((
                code_hash_val,
                realm_s,
                client_s,
                user_s,
                redirect_uri,
                code_challenge,
                code_challenge_method,
                expires_at_ms,
                session_raw,
            )) => Some(AuthCode {
                code_hash: code_hash_val,
                realm_id: parse_id(realm_s)?,
                client_id: parse_id(client_s)?,
                user_id: parse_id(user_s)?,
                redirect_uri,
                code_challenge,
                code_challenge_method,
                expires_at: ms_to_system_time(expires_at_ms),
                session_id: session_raw.map(parse_id).transpose()?,
            }),
        };

        if code.is_some() {
            self.mark_dirty();
            self.tx.execute(
                "DELETE FROM auth_codes WHERE code_hash = ?1",
                params![code_hash],
            )?;
        }
        Ok(code)
    }

    fn put_refresh_token(&mut self, token: RefreshToken) -> Result<(), StoreError> {
        self.mark_dirty();
        let expires_at_ms = system_time_to_ms(token.expires_at)?;
        let session_id = token.session_id.as_ref().map(SessId::as_str);
        self.tx.execute(
            "INSERT INTO refresh_tokens (
                token_hash, realm_id, client_id, user_id, expires_at_ms, revoked, session_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(token_hash) DO UPDATE SET
                realm_id = excluded.realm_id,
                client_id = excluded.client_id,
                user_id = excluded.user_id,
                expires_at_ms = excluded.expires_at_ms,
                revoked = excluded.revoked,
                session_id = excluded.session_id",
            params![
                token.token_hash,
                token.realm_id.as_str(),
                token.client_id.as_str(),
                token.user_id.as_str(),
                expires_at_ms,
                i64::from(token.revoked),
                session_id,
            ],
        )?;
        Ok(())
    }

    fn get_refresh_token_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<RefreshToken>, StoreError> {
        let row = self
            .tx
            .query_row(
                "SELECT token_hash, realm_id, client_id, user_id, expires_at_ms, revoked, session_id
                 FROM refresh_tokens WHERE token_hash = ?1",
                params![token_hash],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, Option<String>>(6)?,
                    ))
                },
            )
            .optional()?;
        row.map(
            |(token_hash, realm_s, client_s, user_s, expires_at_ms, revoked, session_raw)| {
                Ok(RefreshToken {
                    token_hash,
                    realm_id: parse_id(realm_s)?,
                    client_id: parse_id(client_s)?,
                    user_id: parse_id(user_s)?,
                    expires_at: ms_to_system_time(expires_at_ms),
                    revoked: revoked != 0,
                    session_id: session_raw.map(parse_id).transpose()?,
                })
            },
        )
        .transpose()
    }

    fn revoke_refresh_token_by_hash(&mut self, token_hash: &str) -> Result<(), StoreError> {
        self.mark_dirty();
        self.tx.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?1",
            params![token_hash],
        )?;
        Ok(())
    }

    fn revoke_refresh_tokens_for_session(
        &mut self,
        realm_id: &RealmId,
        session_id: &SessId,
    ) -> Result<(), StoreError> {
        self.mark_dirty();
        self.tx.execute(
            "UPDATE refresh_tokens SET revoked = 1
             WHERE realm_id = ?1 AND session_id = ?2 AND revoked = 0",
            params![realm_id.as_str(), session_id.as_str()],
        )?;
        Ok(())
    }

    fn put_signing_key(&mut self, record: SigningKeyRecord) -> Result<(), StoreError> {
        self.mark_dirty();
        self.tx.execute(
            "UPDATE signing_keys SET active = 0 WHERE realm_id = ?1",
            params![record.meta.realm_id.as_str()],
        )?;
        self.tx.execute(
            "INSERT INTO signing_keys (id, realm_id, kid, public_jwk, private_key_path, active)
             VALUES (?1, ?2, ?3, ?4, ?5, 1)
             ON CONFLICT(id) DO UPDATE SET
                realm_id = excluded.realm_id,
                kid = excluded.kid,
                public_jwk = excluded.public_jwk,
                private_key_path = excluded.private_key_path,
                active = 1",
            params![
                record.meta.id.as_str(),
                record.meta.realm_id.as_str(),
                record.meta.kid,
                record.public_jwk,
                record.private_key_path,
            ],
        )?;
        Ok(())
    }

    fn get_active_signing_key(
        &mut self,
        realm_id: &RealmId,
    ) -> Result<Option<SigningKeyRecord>, StoreError> {
        let row = self
            .tx
            .query_row(
                "SELECT id, realm_id, kid, public_jwk, private_key_path
                 FROM signing_keys
                 WHERE realm_id = ?1 AND active = 1
                 LIMIT 1",
                params![realm_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(id_s, realm_s, kid, public_jwk, private_key_path)| {
            Ok(SigningKeyRecord {
                meta: SigningKeyMeta {
                    id: parse_id(id_s)?,
                    realm_id: parse_id(realm_s)?,
                    kid,
                },
                public_jwk,
                private_key_path,
            })
        })
        .transpose()
    }

    fn append_event(&mut self, event: NewEvent) -> Result<EventRecord, StoreError> {
        ensure_kind_matches(event.kind, &event.payload)?;

        let id = EvtId::generate()?;
        let occurred_at = self.clock.now();
        let occurred_at_ms = system_time_to_ms(occurred_at)?;
        let (actor_type, actor_id) = encode_actor(&event.actor);
        let payload_json = encode_payload(&event.payload);
        let realm_id = event.realm_id.as_ref().map(RealmId::as_str);

        self.tx.execute(
            "INSERT INTO events (
                id, kind, realm_id, actor_type, actor_id, payload_json, occurred_at_ms, uow_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id.as_str(),
                event.kind.as_str(),
                realm_id,
                actor_type,
                actor_id,
                payload_json,
                occurred_at_ms,
                self.uow_id,
            ],
        )?;

        self.event_count = self.event_count.saturating_add(1);

        Ok(EventRecord {
            id,
            kind: event.kind,
            realm_id: event.realm_id,
            actor: event.actor,
            payload: event.payload,
            occurred_at,
            uow_id: self.uow_id.clone(),
        })
    }

    fn list_events(
        &mut self,
        after: Option<&EvtId>,
        limit: u32,
    ) -> Result<Vec<EventRecord>, StoreError> {
        let after_seq: i64 = match after {
            Some(id) => self
                .tx
                .query_row(
                    "SELECT seq FROM events WHERE id = ?1",
                    params![id.as_str()],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or(0),
            None => 0,
        };

        let mut stmt = self.tx.prepare(
            "SELECT id, kind, realm_id, actor_type, actor_id, payload_json, occurred_at_ms, uow_id
             FROM events
             WHERE seq > ?1
             ORDER BY seq ASC
             LIMIT ?2",
        )?;

        let rows = stmt.query_map(params![after_seq, i64::from(limit)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (id_s, kind_s, realm_s, actor_type, actor_id, payload_json, occurred_at_ms, uow_id) =
                row?;
            let kind = EventKind::from_str(&kind_s)?;
            let payload = decode_payload(&payload_json)?;
            ensure_kind_matches(kind, &payload)?;
            out.push(EventRecord {
                id: parse_id(id_s)?,
                kind,
                realm_id: realm_s.map(parse_id).transpose()?,
                actor: decode_actor(&actor_type, actor_id.as_deref())?,
                payload,
                occurred_at: ms_to_system_time(occurred_at_ms),
                uow_id,
            });
        }
        Ok(out)
    }
}

fn parse_id<T: FromStr<Err = velumobex_domain::IdError>>(raw: String) -> Result<T, StoreError> {
    T::from_str(&raw).map_err(StoreError::from)
}

fn system_time_to_ms(t: SystemTime) -> Result<i64, StoreError> {
    t.duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::InvalidData("timestamp before unix epoch".into()))
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn ms_to_system_time(ms: i64) -> SystemTime {
    if ms >= 0 {
        UNIX_EPOCH + Duration::from_millis(ms as u64)
    } else {
        UNIX_EPOCH - Duration::from_millis((-ms) as u64)
    }
}

/// Generates a stable uow id (not an `evt_` prefix).
pub(crate) fn generate_uow_id() -> Result<String, StoreError> {
    let body = KeyId::generate()?;
    let stripped = body
        .as_str()
        .strip_prefix(KeyId::PREFIX)
        .unwrap_or(body.as_str());
    Ok(format!("uow_{stripped}"))
}
