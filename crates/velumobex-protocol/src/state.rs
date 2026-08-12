//! Shared state for the protocol HTTP router.

use std::sync::Arc;
use velumobex_store::SqliteStore;

/// Handles injected into the protocol router (composition root owns construction).
#[derive(Clone)]
pub struct ProtocolState {
    /// Durable store.
    pub store: Arc<SqliteStore>,
    /// Public base URL (drives Secure cookie flag when scheme is https).
    pub public_base_url: String,
}
