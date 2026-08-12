//! Shared state for the admin HTTP router.

use std::path::PathBuf;
use std::sync::Arc;
use velumobex_store::SqliteStore;

/// Handles injected into the admin router (composition root owns construction).
#[derive(Clone)]
pub struct AdminState {
    /// Durable store.
    pub store: Arc<SqliteStore>,
    /// Data directory (signing key seeds under `keys/`).
    pub data_dir: PathBuf,
}
