//! Persistence port: unit-of-work store with mandatory domain events.
//!
//! # Atomicity contract (SQLite and future Redis)
//!
//! All state mutations and [`UnitOfWork::append_event`] calls performed inside a
//! single [`Store::with_uow`] closure MUST commit or roll back together.
//!
//! - **SQLite**: one connection-scoped `BEGIN IMMEDIATE` … `COMMIT`/`ROLLBACK`.
//! - **Redis (T-15)**: the same traits; atomicity via `MULTI`/`EXEC` (or a
//!   documented equivalent such as a Lua script that applies the full write set).
//!   Domain code and these trait shapes MUST NOT need redesign for Redis.
//!
//! Commit rejects a **dirty** UoW (any state write) that appended **zero** events
//! ([`StoreError::EventsRequired`](crate::StoreError::EventsRequired)).
//! Read-only and event-only UoWs are allowed.
//!
//! There is no public write API outside [`UnitOfWork`].

use crate::error::StoreError;
use velumobex_domain::{
    AuthCode, Client, ClientId, Credential, EventRecord, EvtId, NewEvent, Realm, RealmId,
    RefreshToken, SessId, Session, SigningKeyRecord, User, VoidId,
};

/// Durable store entry point. Opens a unit of work, runs the closure, commits or rolls back.
pub trait Store: Send + Sync {
    /// Runs `f` inside a unit of work.
    ///
    /// On `Ok`, commits if the dirty∩events invariant holds; on `Err`, rolls back.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] from the closure, commit invariant, or backend.
    fn with_uow<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut dyn UnitOfWork) -> Result<T, StoreError>;
}

/// Mutable handle to one atomic unit of work.
///
/// Implementations track whether any state mutator ran and how many events were
/// appended; commit enforces the mandatory-event invariant.
pub trait UnitOfWork {
    // --- meta ---

    /// Returns whether the durable store has no realm/event bootstrap data yet.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn is_empty(&mut self) -> Result<bool, StoreError>;

    // --- realms ---

    /// Inserts or replaces a realm.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn put_realm(&mut self, realm: Realm) -> Result<(), StoreError>;

    /// Loads a realm by id.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn get_realm(&mut self, id: &RealmId) -> Result<Option<Realm>, StoreError>;

    /// Loads a realm by unique name.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn get_realm_by_name(&mut self, name: &str) -> Result<Option<Realm>, StoreError>;

    /// Lists all realms, ordered by name ascending.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn list_realms(&mut self) -> Result<Vec<Realm>, StoreError>;

    // --- users + credentials ---

    /// Inserts or replaces a user.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn put_user(&mut self, user: User) -> Result<(), StoreError>;

    /// Loads a user by id.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn get_user(&mut self, id: &VoidId) -> Result<Option<User>, StoreError>;

    /// Finds a user by realm-scoped username.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn find_user_by_username(
        &mut self,
        realm_id: &RealmId,
        username: &str,
    ) -> Result<Option<User>, StoreError>;

    /// Finds a user by realm-scoped email (exact match).
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn find_user_by_email(
        &mut self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, StoreError>;

    /// Lists users in a realm, ordered by id ascending.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn list_users(&mut self, realm_id: &RealmId) -> Result<Vec<User>, StoreError>;

    /// Inserts or replaces a credential by handle.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn put_credential(&mut self, credential: Credential) -> Result<(), StoreError>;

    /// Loads a credential by handle.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn get_credential(&mut self, handle: &str) -> Result<Option<Credential>, StoreError>;

    // --- clients ---

    /// Inserts or replaces a client.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn put_client(&mut self, client: Client) -> Result<(), StoreError>;

    /// Loads a client by id.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn get_client(&mut self, id: &ClientId) -> Result<Option<Client>, StoreError>;

    /// Lists clients in a realm, ordered by id ascending.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn list_clients(&mut self, realm_id: &RealmId) -> Result<Vec<Client>, StoreError>;

    // --- sessions ---

    /// Inserts or replaces a session.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn put_session(&mut self, session: Session) -> Result<(), StoreError>;

    /// Loads a session by id.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn get_session(&mut self, id: &SessId) -> Result<Option<Session>, StoreError>;

    /// Deletes a session by id (no-op if missing).
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn delete_session(&mut self, id: &SessId) -> Result<(), StoreError>;

    // --- auth codes ---

    /// Inserts or replaces an auth code record (hashed code only).
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn put_auth_code(&mut self, code: AuthCode) -> Result<(), StoreError>;

    /// Atomically loads and deletes an auth code by hash (one-time use).
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn take_auth_code_by_hash(&mut self, code_hash: &str) -> Result<Option<AuthCode>, StoreError>;

    // --- refresh tokens ---

    /// Inserts or replaces a refresh token record (hashed token only).
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn put_refresh_token(&mut self, token: RefreshToken) -> Result<(), StoreError>;

    /// Loads a refresh token by hash.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn get_refresh_token_by_hash(
        &mut self,
        token_hash: &str,
    ) -> Result<Option<RefreshToken>, StoreError>;

    /// Marks a refresh token revoked by hash (no-op if missing).
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn revoke_refresh_token_by_hash(&mut self, token_hash: &str) -> Result<(), StoreError>;

    /// Marks all refresh tokens for `realm_id` + `session_id` revoked (no-op if none).
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn revoke_refresh_tokens_for_session(
        &mut self,
        realm_id: &RealmId,
        session_id: &SessId,
    ) -> Result<(), StoreError>;

    // --- signing keys ---

    /// Inserts or replaces a signing key record and marks it active for its realm.
    ///
    /// Private key bytes are never stored — only [`SigningKeyRecord::private_key_path`].
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn put_signing_key(&mut self, record: SigningKeyRecord) -> Result<(), StoreError>;

    /// Returns the active signing key record for a realm, if any.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn get_active_signing_key(
        &mut self,
        realm_id: &RealmId,
    ) -> Result<Option<SigningKeyRecord>, StoreError>;

    // --- events ---

    /// Appends a domain event; assigns `id`, `occurred_at` (from clock), and `uow_id`.
    ///
    /// # Errors
    ///
    /// Returns backend errors or [`StoreError::KindPayloadMismatch`].
    fn append_event(&mut self, event: NewEvent) -> Result<EventRecord, StoreError>;

    /// Lists events after an optional id, oldest-first, up to `limit`.
    ///
    /// # Errors
    ///
    /// Returns backend errors.
    fn list_events(
        &mut self,
        after: Option<&EvtId>,
        limit: u32,
    ) -> Result<Vec<EventRecord>, StoreError>;
}
