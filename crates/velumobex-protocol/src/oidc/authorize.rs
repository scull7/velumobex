//! Authorization endpoint (code + PKCE S256).

use super::validate::{
    validate_authorize_request, AuthorizeInput, AuthorizeValidation, ValidatedAuthorize,
};
use super::{ensure_realm_exists, parse_realm_id, run_blocking};
use crate::artifacts::{ArtifactService, IssueAuthCode};
use crate::error::ProtocolError;
use crate::login::{cookie_from_headers, SESSION_COOKIE};
use crate::state::ProtocolState;
use axum::extract::{Path, Query, State};
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use velumobex_domain::{ClientId, RealmId, SessId};
use velumobex_store::Store;

const AUTH_CODE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Deserialize)]
pub struct AuthorizeParams {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
}

impl From<AuthorizeParams> for AuthorizeInput {
    fn from(p: AuthorizeParams) -> Self {
        Self {
            response_type: p.response_type,
            client_id: p.client_id,
            redirect_uri: p.redirect_uri,
            scope: p.scope,
            state: p.state,
            code_challenge: p.code_challenge,
            code_challenge_method: p.code_challenge_method,
            nonce: p.nonce,
        }
    }
}

/// `GET /{realm_id}/authorize`
pub async fn authorize_get(
    State(state): State<ProtocolState>,
    Path(realm_id): Path<String>,
    Query(params): Query<AuthorizeParams>,
    headers: HeaderMap,
) -> Result<Response, ProtocolError> {
    let cookie = cookie_from_headers(&headers, SESSION_COOKIE);
    let original_uri = authorize_request_uri(&realm_id, &params);
    run_blocking(move || {
        handle_authorize(
            &state,
            &realm_id,
            params.into(),
            cookie.as_deref(),
            &original_uri,
        )
    })
    .await
}

/// `POST /{realm_id}/authorize`
pub async fn authorize_post(
    State(state): State<ProtocolState>,
    Path(realm_id): Path<String>,
    headers: HeaderMap,
    Form(params): Form<AuthorizeParams>,
) -> Result<Response, ProtocolError> {
    let cookie = cookie_from_headers(&headers, SESSION_COOKIE);
    let original_uri = authorize_request_uri(&realm_id, &params);
    run_blocking(move || {
        handle_authorize(
            &state,
            &realm_id,
            params.into(),
            cookie.as_deref(),
            &original_uri,
        )
    })
    .await
}

fn handle_authorize(
    state: &ProtocolState,
    realm_id_raw: &str,
    input: AuthorizeInput,
    session_cookie: Option<&str>,
    original_authorize_uri: &str,
) -> Result<Response, ProtocolError> {
    let realm_id = parse_realm_id(realm_id_raw)?;
    ensure_realm_exists(state, &realm_id)?;

    let client = load_client(state, input.client_id.as_deref())?;
    match validate_authorize_request(&input, client.as_ref(), &realm_id) {
        AuthorizeValidation::NonRedirectable(err) => Err(err),
        AuthorizeValidation::Redirectable {
            redirect_uri,
            state: st,
            error,
            description,
        } => Ok(error_redirect(
            &redirect_uri,
            st.as_deref(),
            error,
            description,
        )),
        AuthorizeValidation::Ok(validated) => complete_authorize(
            state,
            &realm_id,
            validated,
            session_cookie,
            original_authorize_uri,
        ),
    }
}

fn complete_authorize(
    state: &ProtocolState,
    realm_id: &RealmId,
    validated: ValidatedAuthorize,
    session_cookie: Option<&str>,
    original_authorize_uri: &str,
) -> Result<Response, ProtocolError> {
    let Some(sess_raw) = session_cookie.filter(|s| !s.is_empty()) else {
        return Ok(login_redirect(realm_id.as_str(), original_authorize_uri));
    };
    let Ok(sess_id) = SessId::from_str(sess_raw) else {
        return Ok(login_redirect(realm_id.as_str(), original_authorize_uri));
    };

    let svc = artifacts(state);
    let Some(session) = svc
        .get_session(realm_id, &sess_id)
        .map_err(ProtocolError::from)?
    else {
        return Ok(login_redirect(realm_id.as_str(), original_authorize_uri));
    };

    let code = svc
        .issue_auth_code(IssueAuthCode {
            realm_id: realm_id.clone(),
            client_id: validated.client_id.clone(),
            user_id: session.user_id,
            redirect_uri: validated.redirect_uri.clone(),
            code_challenge: validated.code_challenge.clone(),
            session_id: Some(session.id),
            ttl: AUTH_CODE_TTL,
        })
        .map_err(ProtocolError::from)?;
    Ok(code_redirect(
        &validated.redirect_uri,
        &code,
        validated.state.as_deref(),
    ))
}

fn artifacts(state: &ProtocolState) -> ArtifactService<Arc<velumobex_store::SqliteStore>> {
    ArtifactService::new(Arc::clone(&state.store), Arc::clone(&state.clock))
}

fn load_client(
    state: &ProtocolState,
    client_id_raw: Option<&str>,
) -> Result<Option<velumobex_domain::Client>, ProtocolError> {
    let Some(raw) = client_id_raw.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Ok(id) = ClientId::from_str(raw) else {
        return Ok(None);
    };
    state
        .store
        .with_uow(|uow| uow.get_client(&id))
        .map_err(ProtocolError::from)
}

fn login_redirect(realm_id: &str, return_to: &str) -> Response {
    let encoded = urlencoding_encode(return_to);
    let loc = format!("/{realm_id}/login?return_to={encoded}");
    let mut response = Redirect::temporary(&loc).into_response();
    *response.status_mut() = axum::http::StatusCode::FOUND;
    response
}

fn code_redirect(redirect_uri: &str, code: &str, state: Option<&str>) -> Response {
    let mut loc = append_query(redirect_uri, "code", code);
    if let Some(st) = state {
        loc = append_query(&loc, "state", st);
    }
    let mut response = Redirect::temporary(&loc).into_response();
    *response.status_mut() = axum::http::StatusCode::FOUND;
    response
}

fn error_redirect(
    redirect_uri: &str,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> Response {
    let mut loc = append_query(redirect_uri, "error", error);
    loc = append_query(&loc, "error_description", description);
    if let Some(st) = state {
        loc = append_query(&loc, "state", st);
    }
    let mut response = Redirect::temporary(&loc).into_response();
    *response.status_mut() = axum::http::StatusCode::FOUND;
    response
}

fn append_query(url: &str, key: &str, value: &str) -> String {
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}{key}={}", urlencoding_encode(value))
}

fn urlencoding_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn authorize_request_uri(realm_id: &str, params: &AuthorizeParams) -> String {
    let mut q = Vec::new();
    push_q(&mut q, "response_type", params.response_type.as_deref());
    push_q(&mut q, "client_id", params.client_id.as_deref());
    push_q(&mut q, "redirect_uri", params.redirect_uri.as_deref());
    push_q(&mut q, "scope", params.scope.as_deref());
    push_q(&mut q, "state", params.state.as_deref());
    push_q(&mut q, "code_challenge", params.code_challenge.as_deref());
    push_q(
        &mut q,
        "code_challenge_method",
        params.code_challenge_method.as_deref(),
    );
    push_q(&mut q, "nonce", params.nonce.as_deref());
    format!("/{realm_id}/authorize?{}", q.join("&"))
}

fn push_q(q: &mut Vec<String>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        q.push(format!("{key}={}", urlencoding_encode(v)));
    }
}
