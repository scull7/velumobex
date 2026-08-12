//! Velumobex HTTP server entrypoint.

use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use velumobex::bootstrap::{ensure_bootstrapped, BootstrapOutcome};
use velumobex::config::load_config;
use velumobex_domain::time::{Clock, SystemClock};
use velumobex_observability::{new_request_id, span_request, ObservabilityConfig};
use velumobex_store::SqliteStore;

/// Keeps workspace crate edges live under the dependency law.
fn link_workspace_crates() {
    assert!(velumobex_admin::domain_linked());
    assert!(velumobex_protocol::domain_linked());
}

/// Builds the application router.
pub fn app() -> Router {
    Router::new().route("/healthz", get(healthz))
}

async fn healthz() -> (StatusCode, &'static str) {
    let request_id = new_request_id().unwrap_or_else(|_| "unknown".to_owned());
    let _span = span_request(&request_id).entered();
    tracing::info!(request_id = %request_id, "healthz");
    (StatusCode::OK, "ok")
}

fn open_store(sqlite_path: &Path) -> Result<SqliteStore, Box<dyn std::error::Error>> {
    if let Some(parent) = sqlite_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SystemClock);
    Ok(SqliteStore::open(sqlite_path, clock)?)
}

fn run_bootstrap_step(
    store: &SqliteStore,
    data_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    match ensure_bootstrapped(store, data_dir)? {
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

#[tokio::main]
async fn main() {
    let config = load_config(None).unwrap_or_else(|err| {
        eprintln!("config error: {err}");
        std::process::exit(1);
    });

    // Prefer RUST_LOG; otherwise seed from config.log.level.
    if std::env::var_os("RUST_LOG").is_none() {
        std::env::set_var("RUST_LOG", &config.log.level);
    }

    let _obs =
        velumobex_observability::init(ObservabilityConfig::default()).expect("observability init");

    link_workspace_crates();

    let store = open_store(&config.store.sqlite_path).unwrap_or_else(|err| {
        eprintln!("store open failed: {err}");
        std::process::exit(1);
    });

    if let Err(err) = run_bootstrap_step(&store, &config.data_dir) {
        eprintln!("bootstrap failed: {err}");
        std::process::exit(1);
    }

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|err| {
            eprintln!("failed to bind {addr}: {err}");
            std::process::exit(1);
        });
    tracing::info!(%addr, public_base_url = %config.public_base_url, "listening");
    axum::serve(listener, app()).await.expect("server error");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_returns_ok() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::OK);

        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert_eq!(&body[..], b"ok");
    }

    #[tokio::test]
    async fn healthz_live_http_returns_ok() {
        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local addr");

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            axum::serve(listener, app())
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await
                .expect("server error");
        });

        let response = reqwest::get(format!("http://{addr}/healthz"))
            .await
            .expect("http get");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(response.text().await.expect("body"), "ok");

        let _ = shutdown_tx.send(());
        server.await.expect("server join");
    }
}
