//! One-time empty-store bootstrap of the `ops` realm and admin bearer.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use thiserror::Error;
use velumobex_crypto::{
    generate_refresh_token, hash_refresh_token, verify_refresh_token, CryptoError, SigningKeypair,
};
use velumobex_domain::{
    Actor, Credential, EventKind, EventPayload, KeyId, NewEvent, Realm, RealmId, SigningKeyMeta,
    SigningKeyRecord, User, VoidId,
};
use velumobex_store::{Store, StoreError};

/// Distinguished ops realm name created at bootstrap.
pub const OPS_REALM_NAME: &str = "ops";

/// Credential handle for the one-time bootstrap admin bearer (hash at rest).
pub const BOOTSTRAP_BEARER_HANDLE: &str = "ops-bootstrap-bearer";

/// Username for the bootstrap admin user in the ops realm.
pub const BOOTSTRAP_ADMIN_USERNAME: &str = "admin";

/// Errors from bootstrap orchestration.
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// Store already has bootstrap data; force re-bootstrap is refused.
    #[error("store already initialized; refusing re-bootstrap")]
    AlreadyInitialized,

    /// Ops realm is missing from a non-empty store.
    #[error("ops realm `{OPS_REALM_NAME}` not found in initialized store")]
    OpsRealmMissing,

    /// Persistence failure.
    #[error(transparent)]
    Store(#[from] StoreError),

    /// Cryptographic failure.
    #[error(transparent)]
    Crypto(#[from] CryptoError),

    /// Filesystem failure writing keys or directories.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Domain id generation failed.
    #[error(transparent)]
    Id(#[from] velumobex_domain::IdError),
}

/// Result of a successful first-time bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshBootstrap {
    /// Plaintext bootstrap bearer — print once; never store or log elsewhere.
    pub printed_bearer: String,
    /// Ops realm id.
    pub ops_realm_id: RealmId,
    /// Bootstrap admin user id (`void_…`).
    pub admin_user_id: VoidId,
    /// Active ops signing key id.
    pub signing_key_id: KeyId,
    /// Filesystem path to the private seed (mode `0600` on Unix).
    pub private_key_path: PathBuf,
}

/// Outcome of [`ensure_bootstrapped`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapOutcome {
    /// Store was empty and bootstrap ran.
    Fresh(FreshBootstrap),
    /// Store was already initialized; no changes.
    AlreadyInitialized {
        /// Existing ops realm id.
        ops_realm_id: RealmId,
    },
}

/// Ensures the store is bootstrapped: runs once on empty, skips when non-empty.
///
/// # Errors
///
/// Returns [`BootstrapError`] on store, crypto, or IO failures. A non-empty store
/// without an `ops` realm yields [`BootstrapError::OpsRealmMissing`].
pub fn ensure_bootstrapped(
    store: &impl Store,
    data_dir: &Path,
) -> Result<BootstrapOutcome, BootstrapError> {
    let empty = store.with_uow(|uow| uow.is_empty())?;
    if empty {
        run_bootstrap(store, data_dir).map(BootstrapOutcome::Fresh)
    } else {
        let ops_realm_id = load_ops_realm_id(store)?;
        Ok(BootstrapOutcome::AlreadyInitialized { ops_realm_id })
    }
}

/// Forces bootstrap; errors with a stable message if the store is not empty.
///
/// # Errors
///
/// Returns [`BootstrapError::AlreadyInitialized`] when the store is non-empty.
pub fn force_bootstrap(
    store: &impl Store,
    data_dir: &Path,
) -> Result<FreshBootstrap, BootstrapError> {
    let empty = store.with_uow(|uow| uow.is_empty())?;
    if !empty {
        return Err(BootstrapError::AlreadyInitialized);
    }
    run_bootstrap(store, data_dir)
}

/// Verifies a presented bootstrap admin bearer against the stored hash.
///
/// # Errors
///
/// Returns store errors when the credential cannot be loaded.
pub fn verify_bootstrap_bearer(
    store: &impl Store,
    presented: &str,
) -> Result<bool, BootstrapError> {
    store
        .with_uow(|uow| {
            let Some(cred) = uow.get_credential(BOOTSTRAP_BEARER_HANDLE)? else {
                return Ok(false);
            };
            Ok(verify_refresh_token(presented, &cred.password_hash))
        })
        .map_err(BootstrapError::from)
}

fn load_ops_realm_id(store: &impl Store) -> Result<RealmId, BootstrapError> {
    let found = store.with_uow(|uow| uow.get_realm_by_name(OPS_REALM_NAME))?;
    found.map(|r| r.id).ok_or(BootstrapError::OpsRealmMissing)
}

fn run_bootstrap(store: &impl Store, data_dir: &Path) -> Result<FreshBootstrap, BootstrapError> {
    let ops_realm_id = RealmId::generate()?;
    let admin_user_id = VoidId::generate()?;
    let signing_key_id = KeyId::generate()?;
    let kid = signing_key_id.as_str().to_owned();

    let keypair = SigningKeypair::generate()?;
    let public_jwk = keypair.public_jwk(&kid)?;
    let private_key_path = write_private_seed(data_dir, &signing_key_id, &keypair.to_seed())?;

    let (printed_bearer, bearer_hash) = generate_refresh_token()?;
    // Ensure hash helper stays aligned with generate (defense in depth).
    debug_assert_eq!(hash_refresh_token(&printed_bearer), bearer_hash);

    let realm = Realm {
        id: ops_realm_id.clone(),
        name: OPS_REALM_NAME.to_owned(),
    };
    let admin = User {
        id: admin_user_id.clone(),
        realm_id: ops_realm_id.clone(),
        username: Some(BOOTSTRAP_ADMIN_USERNAME.to_owned()),
        email: None,
        credential_handle: Some(BOOTSTRAP_BEARER_HANDLE.to_owned()),
        disabled: false,
    };
    let credential = Credential {
        handle: BOOTSTRAP_BEARER_HANDLE.to_owned(),
        password_hash: bearer_hash,
    };
    let signing_key = SigningKeyRecord {
        meta: SigningKeyMeta {
            id: signing_key_id.clone(),
            realm_id: ops_realm_id.clone(),
            kid,
        },
        public_jwk,
        private_key_path: private_key_path.to_string_lossy().into_owned(),
    };
    let event = NewEvent {
        kind: EventKind::Bootstrap,
        realm_id: Some(ops_realm_id.clone()),
        actor: Actor::System,
        payload: EventPayload::Bootstrap {
            ops_realm_id: ops_realm_id.clone(),
        },
    };

    let commit = store.with_uow(|uow| {
        // Re-check emptiness inside the UoW to reduce races.
        if !uow.is_empty()? {
            return Ok(false);
        }
        uow.put_realm(realm)?;
        uow.put_user(admin)?;
        uow.put_credential(credential)?;
        uow.put_signing_key(signing_key)?;
        uow.append_event(event)?;
        Ok(true)
    })?;

    if !commit {
        return Err(BootstrapError::AlreadyInitialized);
    }

    Ok(FreshBootstrap {
        printed_bearer,
        ops_realm_id,
        admin_user_id,
        signing_key_id,
        private_key_path,
    })
}

fn write_private_seed(
    data_dir: &Path,
    key_id: &KeyId,
    seed: &[u8; 32],
) -> Result<PathBuf, BootstrapError> {
    let keys_dir = data_dir.join("keys");
    fs::create_dir_all(&keys_dir)?;
    let path = keys_dir.join(format!("{}.seed", key_id.as_str()));
    write_mode_600(&path, seed)?;
    Ok(path)
}

fn write_mode_600(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};
    use tempfile::TempDir;
    use velumobex_domain::time::{Clock, FakeClock};
    use velumobex_store::SqliteStore;

    fn open_store(dir: &TempDir) -> SqliteStore {
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FakeClock::new(
            UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));
        let db = dir.path().join("test.db");
        SqliteStore::open(db, clock).expect("open store")
    }

    #[test]
    fn empty_store_bootstraps_once() {
        let dir = TempDir::new().expect("tempdir");
        let store = open_store(&dir);

        let outcome = ensure_bootstrapped(&store, dir.path()).expect("bootstrap");
        let fresh = match outcome {
            BootstrapOutcome::Fresh(f) => f,
            BootstrapOutcome::AlreadyInitialized { .. } => panic!("expected fresh"),
        };

        assert!(!fresh.printed_bearer.is_empty());
        assert!(fresh.private_key_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&fresh.private_key_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        store
            .with_uow(|uow| {
                assert!(!uow.is_empty()?);
                let realm = uow.get_realm_by_name(OPS_REALM_NAME)?.expect("ops realm");
                assert_eq!(realm.id, fresh.ops_realm_id);
                let key = uow
                    .get_active_signing_key(&fresh.ops_realm_id)?
                    .expect("signing key");
                assert_eq!(key.meta.id, fresh.signing_key_id);
                assert!(!key.public_jwk.is_empty());
                let admin = uow.get_user(&fresh.admin_user_id)?.expect("admin");
                assert_eq!(admin.username.as_deref(), Some(BOOTSTRAP_ADMIN_USERNAME));
                let cred = uow
                    .get_credential(BOOTSTRAP_BEARER_HANDLE)?
                    .expect("bearer cred");
                assert_eq!(
                    cred.password_hash,
                    hash_refresh_token(&fresh.printed_bearer)
                );
                assert!(!cred.password_hash.contains(&fresh.printed_bearer));

                let events = uow.list_events(None, 10)?;
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].kind, EventKind::Bootstrap);
                let debug = format!("{:?}", events[0].payload);
                assert!(!debug.contains(&fresh.printed_bearer));
                assert!(!debug.to_lowercase().contains("bearer"));
                assert!(!debug.contains("password"));
                Ok(())
            })
            .expect("verify state");

        assert!(verify_bootstrap_bearer(&store, &fresh.printed_bearer).expect("verify"));
        assert!(!verify_bootstrap_bearer(&store, "wrong-token").expect("verify wrong"));
    }

    #[test]
    fn second_ensure_skips_without_new_bearer() {
        let dir = TempDir::new().expect("tempdir");
        let store = open_store(&dir);

        let first = ensure_bootstrapped(&store, dir.path()).expect("first");
        let BootstrapOutcome::Fresh(fresh) = first else {
            panic!("expected fresh");
        };

        let second = ensure_bootstrapped(&store, dir.path()).expect("second");
        match second {
            BootstrapOutcome::AlreadyInitialized { ops_realm_id } => {
                assert_eq!(ops_realm_id, fresh.ops_realm_id);
            }
            BootstrapOutcome::Fresh(_) => panic!("must not re-bootstrap"),
        }

        store
            .with_uow(|uow| {
                let events = uow.list_events(None, 10)?;
                assert_eq!(events.len(), 1);
                Ok(())
            })
            .expect("single event");
    }

    #[test]
    fn force_bootstrap_refuses_non_empty() {
        let dir = TempDir::new().expect("tempdir");
        let store = open_store(&dir);
        force_bootstrap(&store, dir.path()).expect("first force");

        let err = force_bootstrap(&store, dir.path()).expect_err("second force");
        assert!(matches!(err, BootstrapError::AlreadyInitialized));
        assert_eq!(
            err.to_string(),
            "store already initialized; refusing re-bootstrap"
        );
    }

    #[test]
    fn reopen_store_finds_ops_realm() {
        let dir = TempDir::new().expect("tempdir");
        let db = dir.path().join("reopen.db");
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FakeClock::new(
            UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        ));

        let ops_id = {
            let store = SqliteStore::open(&db, Arc::clone(&clock)).expect("open");
            let fresh = force_bootstrap(&store, dir.path()).expect("bootstrap");
            fresh.ops_realm_id
        };

        let store = SqliteStore::open(&db, clock).expect("reopen");
        store
            .with_uow(|uow| {
                let realm = uow.get_realm_by_name(OPS_REALM_NAME)?.expect("ops");
                assert_eq!(realm.id, ops_id);
                Ok(())
            })
            .expect("read");
    }
}
