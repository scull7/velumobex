//! Token endpoint: authorization_code + refresh_token.

use super::{
    ensure_realm_exists, issuer_url, parse_client_id, parse_realm_id, run_blocking, unix_secs,
};
use crate::artifacts::{ArtifactService, ExchangeAuthCode, IssueRefresh};
use crate::error::ProtocolError;
use crate::state::ProtocolState;
use axum::extract::{Path, State};
use axum::Form;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use velumobex_crypto::{sign_token, JwtClaims, SigningKeypair};
use velumobex_domain::{Client, ClientId, RealmId, SessId, VoidId};
use velumobex_store::Store;

const ACCESS_TTL_SECS: u64 = 3600;
const REFRESH_TTL: Duration = Duration::from_secs(60 * 60 * 24 * 30);

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub refresh_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

/// `POST /{realm_id}/token`
pub async fn token(
    State(state): State<ProtocolState>,
    Path(realm_id): Path<String>,
    Form(form): Form<TokenForm>,
) -> Result<Json<TokenResponse>, ProtocolError> {
    run_blocking(move || handle_token(&state, &realm_id, form)).await
}

fn handle_token(
    state: &ProtocolState,
    realm_id_raw: &str,
    form: TokenForm,
) -> Result<Json<TokenResponse>, ProtocolError> {
    let realm_id = parse_realm_id(realm_id_raw)?;
    ensure_realm_exists(state, &realm_id)?;

    let grant = form.grant_type.as_deref().unwrap_or("");
    match grant {
        "authorization_code" => authorization_code_grant(state, &realm_id, &form),
        "refresh_token" => refresh_token_grant(state, &realm_id, &form),
        "" => Err(ProtocolError::invalid_request("grant_type required")),
        _ => Err(ProtocolError::oauth(
            axum::http::StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            Some(format!("unsupported grant_type: {grant}")),
        )),
    }
}

fn authorization_code_grant(
    state: &ProtocolState,
    realm_id: &RealmId,
    form: &TokenForm,
) -> Result<Json<TokenResponse>, ProtocolError> {
    let client_id = require_client_id(form)?;
    let code = form
        .code
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("code required"))?;
    let redirect_uri = form
        .redirect_uri
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("redirect_uri required"))?;
    let code_verifier = form
        .code_verifier
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("code_verifier required"))?;

    let client = load_client_in_realm(state, realm_id, &client_id)?;
    if !client.public {
        return Err(ProtocolError::unauthorized_client(
            "confidential clients not supported",
        ));
    }

    let svc = artifacts(state);
    let auth_code = svc.exchange_auth_code(&ExchangeAuthCode {
        realm_id: realm_id.clone(),
        code_plaintext: code.to_owned(),
        client_id: client_id.clone(),
        redirect_uri: redirect_uri.to_owned(),
        code_verifier: code_verifier.to_owned(),
    })?;

    mint_token_set(
        state,
        realm_id,
        &client_id,
        &auth_code.user_id,
        auth_code.session_id,
        true,
    )
}

fn refresh_token_grant(
    state: &ProtocolState,
    realm_id: &RealmId,
    form: &TokenForm,
) -> Result<Json<TokenResponse>, ProtocolError> {
    let client_id = require_client_id(form)?;
    let refresh = form
        .refresh_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("refresh_token required"))?;

    let client = load_client_in_realm(state, realm_id, &client_id)?;
    if !client.public {
        return Err(ProtocolError::unauthorized_client(
            "confidential clients not supported",
        ));
    }

    let svc = artifacts(state);
    let old = svc.consume_refresh(realm_id, refresh)?;
    if old.client_id != client_id {
        return Err(ProtocolError::invalid_grant("client mismatch"));
    }

    mint_token_set(
        state,
        realm_id,
        &client_id,
        &old.user_id,
        old.session_id,
        true,
    )
}

fn mint_token_set(
    state: &ProtocolState,
    realm_id: &RealmId,
    client_id: &ClientId,
    user_id: &VoidId,
    session_id: Option<SessId>,
    include_id_token: bool,
) -> Result<Json<TokenResponse>, ProtocolError> {
    let (keypair, kid) = load_realm_signing_key(state, realm_id)?;
    let now = state.clock.now();
    let iat = unix_secs(now);
    let exp = iat.saturating_add(ACCESS_TTL_SECS);
    let iss = issuer_url(&state.public_base_url, realm_id.as_str());

    let access_claims = JwtClaims {
        sub: user_id.to_string(),
        iss: iss.clone(),
        aud: client_id.to_string(),
        exp,
        iat,
        auth_time: None,
    };
    let access_token = sign_token(&access_claims, &keypair, &kid)?;

    let id_token = if include_id_token {
        let id_claims = JwtClaims {
            sub: user_id.to_string(),
            iss,
            aud: client_id.to_string(),
            exp,
            iat,
            auth_time: None,
        };
        Some(sign_token(&id_claims, &keypair, &kid)?)
    } else {
        None
    };

    let refresh_token = artifacts(state).issue_refresh(IssueRefresh {
        realm_id: realm_id.clone(),
        client_id: client_id.clone(),
        user_id: user_id.clone(),
        session_id,
        ttl: REFRESH_TTL,
    })?;

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: ACCESS_TTL_SECS,
        refresh_token,
        id_token,
    }))
}

fn artifacts(state: &ProtocolState) -> ArtifactService<Arc<velumobex_store::SqliteStore>> {
    ArtifactService::new(Arc::clone(&state.store), Arc::clone(&state.clock))
}

fn require_client_id(form: &TokenForm) -> Result<ClientId, ProtocolError> {
    let raw = form
        .client_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::invalid_request("client_id required"))?;
    parse_client_id(raw)
}

fn load_client_in_realm(
    state: &ProtocolState,
    realm_id: &RealmId,
    client_id: &ClientId,
) -> Result<Client, ProtocolError> {
    let client = state
        .store
        .with_uow(|uow| uow.get_client(client_id))?
        .ok_or_else(|| ProtocolError::invalid_client("unknown client"))?;
    if client.realm_id != *realm_id {
        return Err(ProtocolError::invalid_client("client not in realm"));
    }
    Ok(client)
}

pub(crate) fn load_realm_signing_key(
    state: &ProtocolState,
    realm_id: &RealmId,
) -> Result<(SigningKeypair, String), ProtocolError> {
    let record = state
        .store
        .with_uow(|uow| uow.get_active_signing_key(realm_id))?
        .ok_or_else(|| ProtocolError::Internal("no active signing key".into()))?;
    let bytes = std::fs::read(&record.private_key_path)?;
    if bytes.len() != 32 {
        return Err(ProtocolError::Internal(format!(
            "signing key seed must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok((SigningKeypair::from_seed(&seed), record.meta.kid))
}
