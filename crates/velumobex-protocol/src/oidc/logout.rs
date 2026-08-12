//! End-session / logout.

use super::{ensure_realm_exists, parse_realm_id, run_blocking};
use crate::artifacts::ArtifactService;
use crate::error::ProtocolError;
use crate::login::{build_set_cookie, cookie_from_headers, cookie_secure, SESSION_COOKIE};
use crate::state::ProtocolState;
use axum::extract::{Path, Query, State};
use axum::http::header::{HeaderMap, HeaderValue, SET_COOKIE};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Form;
use serde::Deserialize;
use std::str::FromStr;
use std::sync::Arc;
use velumobex_domain::SessId;

#[derive(Debug, Default, Deserialize)]
pub struct LogoutParams {
    pub refresh_token: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
}

/// `GET /{realm_id}/logout`
pub async fn logout_get(
    State(state): State<ProtocolState>,
    Path(realm_id): Path<String>,
    Query(params): Query<LogoutParams>,
    headers: HeaderMap,
) -> Result<Response, ProtocolError> {
    let cookie = cookie_from_headers(&headers, SESSION_COOKIE);
    run_blocking(move || handle_logout(&state, &realm_id, params, cookie.as_deref())).await
}

/// `POST /{realm_id}/logout`
pub async fn logout_post(
    State(state): State<ProtocolState>,
    Path(realm_id): Path<String>,
    headers: HeaderMap,
    Form(params): Form<LogoutParams>,
) -> Result<Response, ProtocolError> {
    let cookie = cookie_from_headers(&headers, SESSION_COOKIE);
    run_blocking(move || handle_logout(&state, &realm_id, params, cookie.as_deref())).await
}

fn handle_logout(
    state: &ProtocolState,
    realm_id_raw: &str,
    params: LogoutParams,
    session_cookie: Option<&str>,
) -> Result<Response, ProtocolError> {
    let realm_id = parse_realm_id(realm_id_raw)?;
    ensure_realm_exists(state, &realm_id)?;

    let svc = ArtifactService::new(Arc::clone(&state.store), Arc::clone(&state.clock));

    if let Some(refresh) = params.refresh_token.as_deref().filter(|s| !s.is_empty()) {
        // Best-effort revoke; missing token is not an error at logout.
        let _ = svc.revoke_refresh(&realm_id, refresh);
    }

    if let Some(raw) = session_cookie.filter(|s| !s.is_empty()) {
        if let Ok(sess_id) = SessId::from_str(raw) {
            let _ = svc.delete_session(&realm_id, &sess_id);
        }
    }

    let secure = cookie_secure(&state.public_base_url);
    let clear = clear_session_cookie(realm_id.as_str(), secure);
    let mut response = if let Some(uri) = params
        .post_logout_redirect_uri
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        // Only allow relative paths (same policy as login return_to).
        if crate::login::is_safe_relative_path(uri) {
            let mut r = axum::response::Redirect::temporary(uri).into_response();
            *r.status_mut() = StatusCode::FOUND;
            r
        } else {
            StatusCode::NO_CONTENT.into_response()
        }
    } else {
        StatusCode::NO_CONTENT.into_response()
    };

    if let Ok(value) = HeaderValue::from_str(&clear) {
        response.headers_mut().append(SET_COOKIE, value);
    }
    Ok(response)
}

fn clear_session_cookie(realm_id: &str, secure: bool) -> String {
    let base = build_set_cookie(SESSION_COOKIE, "", realm_id, true, secure);
    format!("{base}; Max-Age=0")
}
