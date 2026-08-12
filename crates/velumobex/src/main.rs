//! Velumobex HTTP server entrypoint.

use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use std::net::SocketAddr;
use velumobex_observability::{new_request_id, span_request, ObservabilityConfig};

/// Builds the application router.
pub fn app() -> Router {
    Router::new().route("/healthz", get(healthz))
}

/// Keeps workspace crate edges live under the dependency law.
fn link_workspace_crates() {
    assert!(velumobex_admin::domain_linked());
    assert!(velumobex_protocol::domain_linked());
    let _ = std::any::type_name::<velumobex_store::SqliteStore>();
    let _: velumobex_domain::time::SystemClock = velumobex_domain::time::SystemClock;
    let _: velumobex_crypto::Placeholder = velumobex_crypto::Placeholder;
}

async fn healthz() -> (StatusCode, &'static str) {
    let request_id = new_request_id().unwrap_or_else(|_| "unknown".to_owned());
    let _span = span_request(&request_id).entered();
    tracing::info!(request_id = %request_id, "healthz");
    (StatusCode::OK, "ok")
}

#[tokio::main]
async fn main() {
    let _obs =
        velumobex_observability::init(ObservabilityConfig::default()).expect("observability init");

    link_workspace_crates();

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind 127.0.0.1:8080");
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
