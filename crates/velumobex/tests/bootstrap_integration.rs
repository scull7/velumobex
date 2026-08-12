//! Integration tests for empty vs non-empty bootstrap.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};
use tempfile::TempDir;
use velumobex::bootstrap::{
    ensure_bootstrapped, force_bootstrap, verify_bootstrap_bearer, BootstrapError,
    BootstrapOutcome, BOOTSTRAP_BEARER_HANDLE, OPS_REALM_NAME,
};
use velumobex_domain::time::{Clock, FakeClock};
use velumobex_domain::{EventKind, EventPayload};
use velumobex_store::{SqliteStore, Store};

fn open_store(dir: &TempDir) -> SqliteStore {
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FakeClock::new(
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    ));
    SqliteStore::open(dir.path().join("velumobex.db"), clock).expect("open")
}

#[test]
fn empty_store_bootstraps_and_event_has_no_secret() {
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);

    let BootstrapOutcome::Fresh(fresh) =
        ensure_bootstrapped(&store, dir.path()).expect("bootstrap")
    else {
        panic!("expected fresh bootstrap");
    };

    assert!(!fresh.printed_bearer.is_empty());
    assert!(verify_bootstrap_bearer(&store, &fresh.printed_bearer).expect("verify"));

    store
        .with_uow(|uow| {
            assert!(!uow.is_empty()?);
            let realm = uow.get_realm_by_name(OPS_REALM_NAME)?.expect("ops");
            assert_eq!(realm.id, fresh.ops_realm_id);

            let cred = uow
                .get_credential(BOOTSTRAP_BEARER_HANDLE)?
                .expect("credential");
            assert!(!cred.password_hash.is_empty());
            assert!(!cred.password_hash.contains(&fresh.printed_bearer));

            let events = uow.list_events(None, 10)?;
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].kind, EventKind::Bootstrap);
            assert_eq!(
                events[0].payload,
                EventPayload::Bootstrap {
                    ops_realm_id: fresh.ops_realm_id.clone(),
                }
            );
            let debug = format!("{:?}", events[0].payload);
            assert!(!debug.contains(&fresh.printed_bearer));
            assert!(!debug.to_lowercase().contains("bearer"));
            Ok(())
        })
        .expect("inspect");
}

#[test]
fn second_ensure_no_new_bearer_force_errors() {
    let dir = TempDir::new().expect("tempdir");
    let store = open_store(&dir);

    let first = force_bootstrap(&store, dir.path()).expect("first");
    let second = ensure_bootstrapped(&store, dir.path()).expect("second ensure");
    match second {
        BootstrapOutcome::AlreadyInitialized { ops_realm_id } => {
            assert_eq!(ops_realm_id, first.ops_realm_id);
        }
        BootstrapOutcome::Fresh(_) => panic!("must not print a second bearer"),
    }

    let err = force_bootstrap(&store, dir.path()).expect_err("force");
    assert!(matches!(err, BootstrapError::AlreadyInitialized));
    assert_eq!(
        err.to_string(),
        "store already initialized; refusing re-bootstrap"
    );

    store
        .with_uow(|uow| {
            assert_eq!(uow.list_events(None, 10)?.len(), 1);
            Ok(())
        })
        .expect("one event");
}

#[test]
fn reopen_finds_ops_realm_by_name() {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("reopen.db");
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FakeClock::new(
        UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    ));

    let ops_id = {
        let store = SqliteStore::open(&db, Arc::clone(&clock)).expect("open");
        force_bootstrap(&store, dir.path())
            .expect("bootstrap")
            .ops_realm_id
    };

    let store = SqliteStore::open(&db, clock).expect("reopen");
    store
        .with_uow(|uow| {
            let realm = uow.get_realm_by_name(OPS_REALM_NAME)?.expect("ops");
            assert_eq!(realm.id, ops_id);
            assert!(uow.get_active_signing_key(&ops_id)?.is_some());
            Ok(())
        })
        .expect("read");
}
