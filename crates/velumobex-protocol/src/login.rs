//! Password login: minimal HTML form, CSRF, session cookie, resume via `return_to`.

use crate::error::ProtocolError;
use crate::state::ProtocolState;
use axum::extract::{Path, Query, State};
use axum::http::header::{HeaderMap, HeaderValue, SET_COOKIE};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;
use std::str::FromStr;
use velumobex_crypto::{generate_refresh_token, verify_password};
use velumobex_domain::{
    Actor, EventKind, EventPayload, NewEvent, RealmId, SessId, Session, User, VoidId,
};
use velumobex_store::Store;

/// Session cookie name (partitioned by `Path=/{realm_id}`).
pub const SESSION_COOKIE: &str = "vmx_sess";
/// CSRF double-submit cookie name (partitioned by `Path=/{realm_id}`).
pub const CSRF_COOKIE: &str = "vmx_csrf";

const GENERIC_LOGIN_ERROR: &str = "Invalid username or password";
const BAD_CREDENTIALS: &str = "bad_credentials";

// --- pure helpers -----------------------------------------------------------

/// Returns a safe relative path for post-login redirect (blocks open redirects).
#[must_use]
pub fn safe_return_to(raw: Option<&str>) -> &str {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) if is_safe_relative_path(s) => s,
        _ => "/",
    }
}

/// `true` when `path` is a same-origin relative path (starts with `/`, not `//`).
#[must_use]
pub fn is_safe_relative_path(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//") && !path.contains('\\') && !path.contains('\0')
}

/// Whether session cookies should set the `Secure` attribute.
#[must_use]
pub fn cookie_secure(public_base_url: &str) -> bool {
    public_base_url
        .trim()
        .to_ascii_lowercase()
        .starts_with("https://")
}

/// Builds a `Set-Cookie` value for realm-scoped cookies.
#[must_use]
pub fn build_set_cookie(
    name: &str,
    value: &str,
    realm_id: &str,
    http_only: bool,
    secure: bool,
) -> String {
    let mut cookie = format!("{name}={value}; Path=/{realm_id}; SameSite=Lax");
    if http_only {
        cookie.push_str("; HttpOnly");
    }
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Reads a cookie value from a `Cookie` header map.
#[must_use]
pub fn cookie_from_headers(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    raw.split(';').map(str::trim).find_map(|part| {
        let (k, v) = part.split_once('=')?;
        (k.trim() == name).then(|| v.trim().to_owned())
    })
}

/// Renders the minimal login HTML form.
#[must_use]
pub fn render_login_form(
    realm_id: &str,
    csrf: &str,
    return_to: &str,
    error: Option<&str>,
) -> String {
    let error_html = error.map_or(String::new(), |msg| {
        format!(r#"<p class="error">{}</p>"#, escape_html(msg))
    });
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Login</title></head>
<body>
<form method="post" action="/{realm}/login">
<input type="hidden" name="csrf" value="{csrf}"/>
<input type="hidden" name="return_to" value="{return_to}"/>
<label>Username or email <input name="username" autocomplete="username" required/></label>
<label>Password <input type="password" name="password" autocomplete="current-password" required/></label>
<button type="submit">Sign in</button>
{error_html}
</form>
</body>
</html>
"#,
        realm = escape_html(realm_id),
        csrf = escape_html(csrf),
        return_to = escape_html(return_to),
        error_html = error_html,
    )
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

// --- request types ----------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub csrf: String,
    pub username: String,
    pub password: String,
    pub return_to: Option<String>,
}

// --- handlers ---------------------------------------------------------------

/// `GET /{realm_id}/login`
pub async fn get_login(
    State(state): State<ProtocolState>,
    Path(realm_id): Path<String>,
    Query(query): Query<LoginQuery>,
) -> Result<Response, ProtocolError> {
    let return_to = safe_return_to(query.return_to.as_deref()).to_owned();
    let outcome = run_blocking(move || prepare_login_page(&state, &realm_id, &return_to)).await?;
    Ok(login_page_response(outcome))
}

/// `POST /{realm_id}/login`
pub async fn post_login(
    State(state): State<ProtocolState>,
    Path(realm_id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Result<Response, ProtocolError> {
    let csrf_cookie = cookie_from_headers(&headers, CSRF_COOKIE);
    run_blocking(move || complete_login(&state, &realm_id, csrf_cookie.as_deref(), form)).await
}

async fn run_blocking<T, F>(f: F) -> Result<T, ProtocolError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ProtocolError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ProtocolError::Internal(e.to_string()))?
}

// --- use-cases --------------------------------------------------------------

struct LoginPage {
    realm_id: String,
    csrf: String,
    return_to: String,
    error: Option<String>,
    secure: bool,
}

fn prepare_login_page(
    state: &ProtocolState,
    realm_id_raw: &str,
    return_to: &str,
) -> Result<LoginPage, ProtocolError> {
    let realm_id = parse_realm_id(realm_id_raw)?;
    ensure_realm_exists(state, &realm_id)?;
    let (csrf, _) = generate_refresh_token()?;
    Ok(LoginPage {
        realm_id: realm_id.to_string(),
        csrf,
        return_to: return_to.to_owned(),
        error: None,
        secure: cookie_secure(&state.public_base_url),
    })
}

fn complete_login(
    state: &ProtocolState,
    realm_id_raw: &str,
    csrf_cookie: Option<&str>,
    form: LoginForm,
) -> Result<Response, ProtocolError> {
    let realm_id = parse_realm_id(realm_id_raw)?;
    ensure_realm_exists(state, &realm_id)?;

    if !csrf_ok(csrf_cookie, &form.csrf) {
        return Err(ProtocolError::Forbidden);
    }

    let return_to = safe_return_to(form.return_to.as_deref()).to_owned();
    let login_id = form.username.trim().to_owned();
    let secure = cookie_secure(&state.public_base_url);

    // Password is never logged or placed in events — only used for verify.
    match authenticate(state, &realm_id, &login_id, &form.password)? {
        AuthOutcome::Success { user_id } => {
            let sess_id = create_session(state, &realm_id, &user_id)?;
            Ok(success_redirect(
                realm_id.as_ref(),
                sess_id.as_str(),
                &return_to,
                secure,
            ))
        }
        AuthOutcome::Failed { username } => {
            emit_login_failed(state, &realm_id, username, BAD_CREDENTIALS)?;
            let (csrf, _) = generate_refresh_token()?;
            Ok(login_page_response(LoginPage {
                realm_id: realm_id.to_string(),
                csrf,
                return_to,
                error: Some(GENERIC_LOGIN_ERROR.to_owned()),
                secure,
            }))
        }
    }
}

enum AuthOutcome {
    Success { user_id: VoidId },
    Failed { username: Option<String> },
}

fn authenticate(
    state: &ProtocolState,
    realm_id: &RealmId,
    login_id: &str,
    password: &str,
) -> Result<AuthOutcome, ProtocolError> {
    if login_id.is_empty() || password.is_empty() {
        return Ok(AuthOutcome::Failed { username: None });
    }

    let user = find_user_for_login(state, realm_id, login_id)?;
    let Some(user) = user else {
        return Ok(AuthOutcome::Failed {
            username: Some(login_id.to_owned()),
        });
    };

    if user.disabled {
        return Ok(AuthOutcome::Failed {
            username: Some(login_id.to_owned()),
        });
    }

    let Some(handle) = user.credential_handle.as_deref() else {
        return Ok(AuthOutcome::Failed {
            username: Some(login_id.to_owned()),
        });
    };

    let Some(cred) = state.store.with_uow(|uow| uow.get_credential(handle))? else {
        return Ok(AuthOutcome::Failed {
            username: Some(login_id.to_owned()),
        });
    };

    // Malformed stored hash → failed credentials (no client-visible detail).
    let matched = verify_password(password, &cred.password_hash).unwrap_or(false);
    if matched {
        Ok(AuthOutcome::Success { user_id: user.id })
    } else {
        Ok(AuthOutcome::Failed {
            username: Some(login_id.to_owned()),
        })
    }
}

fn find_user_for_login(
    state: &ProtocolState,
    realm_id: &RealmId,
    login_id: &str,
) -> Result<Option<User>, ProtocolError> {
    state
        .store
        .with_uow(|uow| {
            if let Some(user) = uow.find_user_by_username(realm_id, login_id)? {
                return Ok(Some(user));
            }
            uow.find_user_by_email(realm_id, login_id)
        })
        .map_err(ProtocolError::from)
}

fn create_session(
    state: &ProtocolState,
    realm_id: &RealmId,
    user_id: &VoidId,
) -> Result<SessId, ProtocolError> {
    let id = SessId::generate()?;
    let session = Session {
        id: id.clone(),
        realm_id: realm_id.clone(),
        user_id: user_id.clone(),
    };
    let event = NewEvent {
        kind: EventKind::LoginSucceeded,
        realm_id: Some(realm_id.clone()),
        actor: Actor::User(user_id.clone()),
        payload: EventPayload::LoginSucceeded {
            user_id: user_id.clone(),
            realm_id: realm_id.clone(),
            session_id: id.clone(),
        },
    };
    state.store.with_uow(|uow| {
        uow.put_session(session)?;
        uow.append_event(event)?;
        Ok(())
    })?;
    Ok(id)
}

fn emit_login_failed(
    state: &ProtocolState,
    realm_id: &RealmId,
    username: Option<String>,
    reason: &str,
) -> Result<(), ProtocolError> {
    let event = NewEvent {
        kind: EventKind::LoginFailed,
        realm_id: Some(realm_id.clone()),
        actor: Actor::System,
        payload: EventPayload::LoginFailed {
            realm_id: realm_id.clone(),
            username,
            reason: reason.to_owned(),
        },
    };
    state
        .store
        .with_uow(|uow| {
            uow.append_event(event)?;
            Ok(())
        })
        .map_err(ProtocolError::from)
}

fn ensure_realm_exists(state: &ProtocolState, realm_id: &RealmId) -> Result<(), ProtocolError> {
    let found = state
        .store
        .with_uow(|uow| uow.get_realm(realm_id))
        .map_err(ProtocolError::from)?;
    if found.is_none() {
        return Err(ProtocolError::NotFound);
    }
    Ok(())
}

fn parse_realm_id(raw: &str) -> Result<RealmId, ProtocolError> {
    RealmId::from_str(raw).map_err(|_| ProtocolError::NotFound)
}

fn csrf_ok(cookie: Option<&str>, form_token: &str) -> bool {
    match cookie {
        Some(c) if !c.is_empty() && !form_token.is_empty() => c == form_token,
        _ => false,
    }
}

fn login_page_response(page: LoginPage) -> Response {
    let body = render_login_form(
        &page.realm_id,
        &page.csrf,
        &page.return_to,
        page.error.as_deref(),
    );
    let set_cookie = build_set_cookie(CSRF_COOKIE, &page.csrf, &page.realm_id, true, page.secure);
    let mut response = (StatusCode::OK, Html(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&set_cookie) {
        response.headers_mut().append(SET_COOKIE, value);
    }
    response
}

fn success_redirect(realm_id: &str, sess_id: &str, return_to: &str, secure: bool) -> Response {
    let set_cookie = build_set_cookie(SESSION_COOKIE, sess_id, realm_id, true, secure);
    let mut response = Redirect::to(return_to).into_response();
    // Redirect defaults to 303 in axum — ensure 302 per AC.
    *response.status_mut() = StatusCode::FOUND;
    if let Ok(value) = HeaderValue::from_str(&set_cookie) {
        response.headers_mut().append(SET_COOKIE, value);
    }
    response
}

#[cfg(test)]
mod pure_tests {
    use super::*;

    #[test]
    fn safe_return_to_blocks_open_redirect() {
        assert_eq!(safe_return_to(Some("/ok")), "/ok");
        assert_eq!(safe_return_to(Some("//evil.example")), "/");
        assert_eq!(safe_return_to(Some("https://evil.example")), "/");
        assert_eq!(safe_return_to(Some("/a/b?x=1")), "/a/b?x=1");
        assert_eq!(safe_return_to(None), "/");
    }

    #[test]
    fn cookie_secure_from_https_base() {
        assert!(cookie_secure("https://idp.example"));
        assert!(!cookie_secure("http://127.0.0.1:8080"));
    }

    #[test]
    fn build_set_cookie_flags() {
        let c = build_set_cookie("vmx_sess", "sess_x", "realm_a", true, true);
        assert!(c.contains("HttpOnly"));
        assert!(c.contains("Secure"));
        assert!(c.contains("Path=/realm_a"));
        assert!(c.contains("SameSite=Lax"));
    }

    #[test]
    fn render_contains_csrf_and_escapes() {
        let html = render_login_form("realm_1", "tok&en", "/next", Some(r#"boom<script>"#));
        assert!(html.contains(r#"name="csrf" value="tok&amp;en""#));
        assert!(html.contains("boom&lt;script&gt;"));
        assert!(!html.contains("<script>"));
    }
}
