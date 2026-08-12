//! UserInfo endpoint (Bearer access token).

use super::token::load_realm_signing_key;
use super::{ensure_realm_exists, issuer_url, parse_realm_id, run_blocking};
use crate::error::ProtocolError;
use crate::state::ProtocolState;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};
use velumobex_crypto::verify_token;
use velumobex_store::Store;

/// `GET /{realm_id}/userinfo`
pub async fn userinfo(
    State(state): State<ProtocolState>,
    Path(realm_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ProtocolError> {
    run_blocking(move || handle_userinfo(&state, &realm_id, &headers)).await
}

fn handle_userinfo(
    state: &ProtocolState,
    realm_id_raw: &str,
    headers: &HeaderMap,
) -> Result<Json<Value>, ProtocolError> {
    let realm_id = parse_realm_id(realm_id_raw)?;
    ensure_realm_exists(state, &realm_id)?;

    let token = bearer_token(headers)
        .ok_or_else(|| ProtocolError::invalid_token("missing bearer token"))?;

    let (keypair, _kid) = load_realm_signing_key(state, &realm_id)?;
    let claims = verify_token(token, &keypair.verifying_key())
        .map_err(|_| ProtocolError::invalid_token("invalid access token"))?;

    let expected_iss = issuer_url(&state.public_base_url, realm_id.as_str());
    if claims.iss != expected_iss {
        return Err(ProtocolError::invalid_token("issuer mismatch"));
    }

    // Optional profile claims when user exists.
    let mut body = json!({ "sub": claims.sub });
    if let Ok(Some(user)) = load_user(state, &claims.sub) {
        if user.realm_id == realm_id {
            if let Some(username) = user.username {
                body["preferred_username"] = json!(username);
            }
            if let Some(email) = user.email {
                body["email"] = json!(email);
            }
        }
    }

    Ok(Json(body))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn load_user(
    state: &ProtocolState,
    sub: &str,
) -> Result<Option<velumobex_domain::User>, ProtocolError> {
    use std::str::FromStr;
    use velumobex_domain::VoidId;
    let Ok(id) = VoidId::from_str(sub) else {
        return Ok(None);
    };
    state
        .store
        .with_uow(|uow| uow.get_user(&id))
        .map_err(ProtocolError::from)
}
