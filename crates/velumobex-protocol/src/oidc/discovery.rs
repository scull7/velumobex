//! OpenID Provider metadata (discovery).

use super::{ensure_realm_exists, issuer_url, parse_realm_id, run_blocking};
use crate::error::ProtocolError;
use crate::state::ProtocolState;
use axum::extract::{Path, State};
use axum::Json;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: String,
    pub end_session_endpoint: String,
    pub response_types_supported: &'static [&'static str],
    pub grant_types_supported: &'static [&'static str],
    pub code_challenge_methods_supported: &'static [&'static str],
    pub subject_types_supported: &'static [&'static str],
    pub id_token_signing_alg_values_supported: &'static [&'static str],
    pub scopes_supported: &'static [&'static str],
    pub token_endpoint_auth_methods_supported: &'static [&'static str],
}

/// `GET /{realm_id}/.well-known/openid-configuration`
pub async fn discovery(
    State(state): State<ProtocolState>,
    Path(realm_id): Path<String>,
) -> Result<Json<DiscoveryDocument>, ProtocolError> {
    run_blocking(move || {
        let id = parse_realm_id(&realm_id)?;
        ensure_realm_exists(&state, &id)?;
        let iss = issuer_url(&state.public_base_url, id.as_str());
        Ok(Json(DiscoveryDocument {
            authorization_endpoint: format!("{iss}/authorize"),
            token_endpoint: format!("{iss}/token"),
            jwks_uri: format!("{iss}/jwks.json"),
            userinfo_endpoint: format!("{iss}/userinfo"),
            end_session_endpoint: format!("{iss}/logout"),
            issuer: iss,
            response_types_supported: &["code"],
            grant_types_supported: &["authorization_code", "refresh_token"],
            code_challenge_methods_supported: &["S256"],
            subject_types_supported: &["public"],
            id_token_signing_alg_values_supported: &["EdDSA"],
            scopes_supported: &["openid", "profile"],
            token_endpoint_auth_methods_supported: &["none"],
        }))
    })
    .await
}
