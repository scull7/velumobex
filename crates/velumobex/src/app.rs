//! HTTP application router and process wiring helpers.

use crate::bootstrap::{ensure_bootstrapped, BootstrapOutcome};
use crate::config::Config;
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;
use velumobex_admin::AdminState;
use velumobex_domain::time::{Clock, SystemClock};
use velumobex_observability::{new_request_id, span_request};
use velumobex_protocol::ProtocolState;
use velumobex_store::SqliteStore;

/// Errors starting or wiring the HTTP server process.
#[derive(Debug, Error)]
pub enum ServeError {
    /// Configuration or store open failed.
    #[error("{0}")]
    Setup(String),

    /// Bootstrap step failed.
    #[error("bootstrap failed: {0}")]
    Bootstrap(String),

    /// Failed to bind the listen address.
    #[error("failed to bind {addr}: {source}")]
    Bind {
        /// Address that failed to bind.
        addr: SocketAddr,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },

    /// Server runtime failure.
    #[error("server error: {0}")]
    Runtime(String),
}

/// Builds the application router (health + admin + protocol).
pub fn app(admin_state: AdminState, protocol_state: ProtocolState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .merge(velumobex_admin::router(admin_state))
        .merge(velumobex_protocol::router(protocol_state))
}

async fn healthz() -> (StatusCode, &'static str) {
    let request_id = new_request_id().unwrap_or_else(|_| "unknown".to_owned());
    let _span = span_request(&request_id).entered();
    tracing::info!(request_id = %request_id, "healthz");
    (StatusCode::OK, "ok")
}

/// Opens the SQLite store at the configured path, creating parent dirs as needed.
///
/// # Errors
///
/// Returns [`ServeError::Setup`] when directories or the store cannot be opened.
pub fn open_store(
    sqlite_path: &Path,
) -> Result<(SqliteStore, Arc<dyn Clock + Send + Sync>), ServeError> {
    if let Some(parent) = sqlite_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ServeError::Setup(e.to_string()))?;
    }
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SystemClock);
    let store = SqliteStore::open(sqlite_path, Arc::clone(&clock))
        .map_err(|e| ServeError::Setup(e.to_string()))?;
    Ok((store, clock))
}

/// Runs empty-store bootstrap when needed; prints the one-time bearer on first start.
///
/// # Errors
///
/// Returns [`ServeError::Bootstrap`] on bootstrap failure.
pub fn run_bootstrap_step(store: &SqliteStore, data_dir: &Path) -> Result<(), ServeError> {
    std::fs::create_dir_all(data_dir).map_err(|e| ServeError::Bootstrap(e.to_string()))?;
    match ensure_bootstrapped(store, data_dir).map_err(|e| ServeError::Bootstrap(e.to_string()))? {
        BootstrapOutcome::Fresh(fresh) => {
            // Print once to stdout only — never via tracing (structured logs may be collected).
            println!("BOOTSTRAP_BEARER={}", fresh.printed_bearer);
            tracing::info!(
                ops_realm_id = %fresh.ops_realm_id,
                admin_user_id = %fresh.admin_user_id,
                "bootstrap completed"
            );
        }
        BootstrapOutcome::AlreadyInitialized { ops_realm_id } => {
            tracing::info!(%ops_realm_id, "store already initialized; skipping bootstrap");
        }
    }
    Ok(())
}

/// Builds admin + protocol state from config after opening the store and bootstrapping.
///
/// # Errors
///
/// Propagates store open and bootstrap failures.
pub fn prepare_app_state(config: &Config) -> Result<(AdminState, ProtocolState), ServeError> {
    let (store, clock) = open_store(&config.store.sqlite_path)?;
    run_bootstrap_step(&store, &config.data_dir)?;
    let store = Arc::new(store);
    let admin_state = AdminState {
        store: Arc::clone(&store),
        data_dir: config.data_dir.clone(),
    };
    let protocol_state = ProtocolState {
        store,
        clock,
        public_base_url: config.public_base_url.clone(),
        data_dir: config.data_dir.clone(),
    };
    Ok((admin_state, protocol_state))
}

/// Builds [`AdminState`] from config after opening the store and bootstrapping.
///
/// # Errors
///
/// Propagates store open and bootstrap failures.
pub fn prepare_admin_state(config: &Config) -> Result<AdminState, ServeError> {
    prepare_app_state(config).map(|(admin, _)| admin)
}

/// Serves the application until the process is stopped.
///
/// # Errors
///
/// Returns bind or runtime failures.
pub async fn serve(config: &Config, addr: SocketAddr) -> Result<(), ServeError> {
    let (admin_state, protocol_state) = prepare_app_state(config)?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|source| ServeError::Bind { addr, source })?;
    tracing::info!(%addr, public_base_url = %config.public_base_url, "listening");
    axum::serve(listener, app(admin_state, protocol_state))
        .await
        .map_err(|e| ServeError::Runtime(e.to_string()))
}

/// Serves on an ephemeral port and returns the bound address (for tests).
///
/// # Errors
///
/// Returns bind failures.
pub async fn serve_ephemeral(
    admin_state: AdminState,
    protocol_state: ProtocolState,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), ServeError> {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .map_err(|source| ServeError::Bind {
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            source,
        })?;
    let addr = listener.local_addr().map_err(|source| ServeError::Bind {
        addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        source,
    })?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app(admin_state, protocol_state)).await;
    });
    Ok((addr, handle))
}
