//! Bootstrap admin bearer authentication for admin routes.

use crate::error::AdminError;
use crate::state::AdminState;
use axum::extract::Request;
use axum::extract::State;
use axum::middleware::Next;
use axum::response::Response;
use velumobex_crypto::verify_refresh_token;
use velumobex_store::Store;

/// Credential handle for the one-time bootstrap admin bearer (hash at rest).
///
/// Must match `velumobex::bootstrap::BOOTSTRAP_BEARER_HANDLE`.
pub const BOOTSTRAP_BEARER_HANDLE: &str = "ops-bootstrap-bearer";

/// Verifies a presented bootstrap admin bearer against the stored hash.
///
/// # Errors
///
/// Returns [`AdminError`] when the credential cannot be loaded.
pub fn verify_bootstrap_bearer(store: &impl Store, presented: &str) -> Result<bool, AdminError> {
    store
        .with_uow(|uow| {
            let Some(cred) = uow.get_credential(BOOTSTRAP_BEARER_HANDLE)? else {
                return Ok(false);
            };
            Ok(verify_refresh_token(presented, &cred.password_hash))
        })
        .map_err(AdminError::from)
}

/// Axum middleware: require `Authorization: Bearer <bootstrap-token>`.
pub async fn require_bootstrap_bearer(
    State(state): State<AdminState>,
    request: Request,
    next: Next,
) -> Result<Response, AdminError> {
    let token = extract_bearer(request.headers())?;
    let store = state.store.clone();
    let ok = tokio::task::spawn_blocking(move || verify_bootstrap_bearer(store.as_ref(), &token))
        .await
        .map_err(|e| AdminError::Internal(e.to_string()))??;
    if !ok {
        return Err(AdminError::Unauthorized);
    }
    Ok(next.run(request).await)
}

fn extract_bearer(headers: &axum::http::HeaderMap) -> Result<String, AdminError> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .ok_or(AdminError::Unauthorized)?
        .to_str()
        .map_err(|_| AdminError::Unauthorized)?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .ok_or(AdminError::Unauthorized)?
        .trim();
    if token.is_empty() {
        return Err(AdminError::Unauthorized);
    }
    Ok(token.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;
    use axum::http::HeaderValue;

    #[test]
    fn extract_bearer_accepts_standard_header() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer secret-token"),
        );
        assert_eq!(extract_bearer(&headers).expect("ok"), "secret-token");
    }

    #[test]
    fn extract_bearer_rejects_missing_or_empty() {
        let headers = HeaderMap::new();
        assert!(matches!(
            extract_bearer(&headers),
            Err(AdminError::Unauthorized)
        ));

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer "),
        );
        assert!(matches!(
            extract_bearer(&headers),
            Err(AdminError::Unauthorized)
        ));

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Basic abc"),
        );
        assert!(matches!(
            extract_bearer(&headers),
            Err(AdminError::Unauthorized)
        ));
    }
}
