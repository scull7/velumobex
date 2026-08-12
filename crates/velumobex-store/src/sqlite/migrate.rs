//! Hand-rolled SQLite schema migrations.

use crate::error::StoreError;
use rusqlite::Connection;

const CURRENT_VERSION: i32 = 1;

/// Applies pending migrations up to [`CURRENT_VERSION`].
pub(crate) fn migrate(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER NOT NULL
        );",
    )?;

    let version = current_version(conn)?;
    if version < 1 {
        migrate_v1(conn)?;
        set_version(conn, 1)?;
    }

    let final_version = current_version(conn)?;
    if final_version != CURRENT_VERSION {
        return Err(StoreError::InvalidData(format!(
            "unexpected schema version {final_version}, expected {CURRENT_VERSION}"
        )));
    }
    Ok(())
}

fn current_version(conn: &Connection) -> Result<i32, StoreError> {
    let mut stmt = conn.prepare("SELECT version FROM schema_version LIMIT 1")?;
    let mut rows = stmt.query([])?;
    match rows.next()? {
        Some(row) => Ok(row.get(0)?),
        None => Ok(0),
    }
}

fn set_version(conn: &Connection, version: i32) -> Result<(), StoreError> {
    conn.execute("DELETE FROM schema_version", [])?;
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        [version],
    )?;
    Ok(())
}

fn migrate_v1(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "
        CREATE TABLE realms (
            id   TEXT PRIMARY KEY NOT NULL,
            name TEXT NOT NULL UNIQUE
        );

        CREATE TABLE users (
            id                TEXT PRIMARY KEY NOT NULL,
            realm_id          TEXT NOT NULL REFERENCES realms(id),
            username          TEXT,
            email             TEXT,
            credential_handle TEXT,
            disabled          INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX idx_users_realm_username
            ON users(realm_id, username)
            WHERE username IS NOT NULL;

        CREATE TABLE credentials (
            handle        TEXT PRIMARY KEY NOT NULL,
            password_hash TEXT NOT NULL
        );

        CREATE TABLE clients (
            id            TEXT PRIMARY KEY NOT NULL,
            realm_id      TEXT NOT NULL REFERENCES realms(id),
            redirect_uris TEXT NOT NULL,
            public        INTEGER NOT NULL
        );

        CREATE TABLE sessions (
            id       TEXT PRIMARY KEY NOT NULL,
            realm_id TEXT NOT NULL REFERENCES realms(id),
            user_id  TEXT NOT NULL
        );

        CREATE TABLE auth_codes (
            code_hash              TEXT PRIMARY KEY NOT NULL,
            realm_id               TEXT NOT NULL,
            client_id              TEXT NOT NULL,
            user_id                TEXT NOT NULL,
            redirect_uri           TEXT NOT NULL,
            code_challenge         TEXT NOT NULL,
            code_challenge_method  TEXT NOT NULL,
            expires_at_ms          INTEGER NOT NULL,
            session_id             TEXT
        );

        CREATE TABLE refresh_tokens (
            token_hash    TEXT PRIMARY KEY NOT NULL,
            realm_id      TEXT NOT NULL,
            client_id     TEXT NOT NULL,
            user_id       TEXT NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            revoked       INTEGER NOT NULL,
            session_id    TEXT
        );

        CREATE TABLE signing_keys (
            id                TEXT PRIMARY KEY NOT NULL,
            realm_id          TEXT NOT NULL,
            kid               TEXT NOT NULL,
            public_jwk        TEXT NOT NULL,
            private_key_path  TEXT NOT NULL,
            active            INTEGER NOT NULL
        );
        CREATE INDEX idx_signing_keys_realm_active
            ON signing_keys(realm_id, active);

        CREATE TABLE events (
            seq            INTEGER PRIMARY KEY AUTOINCREMENT,
            id             TEXT NOT NULL UNIQUE,
            kind           TEXT NOT NULL,
            realm_id       TEXT,
            actor_type     TEXT NOT NULL,
            actor_id       TEXT,
            payload_json   TEXT NOT NULL,
            occurred_at_ms INTEGER NOT NULL,
            uow_id         TEXT NOT NULL
        );
        CREATE INDEX idx_events_seq ON events(seq);
        ",
    )?;
    Ok(())
}
