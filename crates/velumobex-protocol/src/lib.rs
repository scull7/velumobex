//! Public protocol HTTP surface for Velumobex (login + OIDC).
//!
//! # Path scheme (locked)
//!
//! All OIDC endpoints are realm-scoped under `/{realm_id}/...`:
//! - `GET /{realm_id}/.well-known/openid-configuration`
//! - `GET /{realm_id}/jwks.json`
//! - `GET|POST /{realm_id}/authorize`
//! - `POST /{realm_id}/token`
//! - `GET /{realm_id}/userinfo`
//! - `GET|POST /{realm_id}/logout`
//! - `GET|POST /{realm_id}/login`
//!
//! `iss` = `{public_base_url}/{realm_id}` (base URL trailing slashes stripped).

mod artifacts;
mod error;
mod login;
mod oidc;
mod state;

pub use artifacts::{
    ArtifactError, ArtifactService, ExchangeAuthCode, IssueAuthCode, IssueRefresh, PKCE_S256,
};
pub use error::{OAuthErrorBody, ProtocolError};
pub use login::{
    build_set_cookie, cookie_from_headers, cookie_secure, is_safe_relative_path, render_login_form,
    safe_return_to, CSRF_COOKIE, SESSION_COOKIE,
};
pub use state::ProtocolState;

use axum::routing::{get, post};
use axum::Router;

/// Builds the realm-scoped protocol router (login + OIDC).
pub fn router(state: ProtocolState) -> Router {
    Router::new()
        .route(
            "/{realm_id}/login",
            get(login::get_login).post(login::post_login),
        )
        .route(
            "/{realm_id}/.well-known/openid-configuration",
            get(oidc::discovery),
        )
        .route("/{realm_id}/jwks.json", get(oidc::jwks))
        .route(
            "/{realm_id}/authorize",
            get(oidc::authorize_get).post(oidc::authorize_post),
        )
        .route("/{realm_id}/token", post(oidc::token))
        .route("/{realm_id}/userinfo", get(oidc::userinfo))
        .route(
            "/{realm_id}/logout",
            get(oidc::logout_get).post(oidc::logout_post),
        )
        .with_state(state)
}

#[cfg(test)]
mod login_tests;

#[cfg(test)]
mod oidc_tests;
