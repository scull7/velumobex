//! Shared state for the protocol HTTP router.

use std::path::PathBuf;
use std::sync::Arc;
use velumobex_domain::time::Clock;
use velumobex_store::SqliteStore;

/// Handles injected into the protocol router (composition root owns construction).
#[derive(Clone)]
pub struct ProtocolState {
    /// Durable store.
    pub store: Arc<SqliteStore>,
    /// Clock for artifact expiry and JWT `iat`/`exp`.
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// Public base URL (drives Secure cookie flag and `iss`).
    pub public_base_url: String,
    /// Data directory (signing key seed files under `keys/`).
    pub data_dir: PathBuf,
}
