//! Realm JWKS endpoint.

use super::{ensure_realm_exists, parse_realm_id, run_blocking};
use crate::error::ProtocolError;
use crate::state::ProtocolState;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use velumobex_store::Store;

/// `GET /{realm_id}/jwks.json`
pub async fn jwks(
    State(state): State<ProtocolState>,
    Path(realm_id): Path<String>,
) -> Result<Response, ProtocolError> {
    run_blocking(move || {
        let id = parse_realm_id(&realm_id)?;
        ensure_realm_exists(&state, &id)?;
        let record = state
            .store
            .with_uow(|uow| uow.get_active_signing_key(&id))?
            .ok_or_else(|| ProtocolError::Internal("no active signing key".into()))?;
        let jwk: Value = serde_json::from_str(&record.public_jwk)
            .map_err(|e| ProtocolError::Internal(e.to_string()))?;
        let doc = json!({ "keys": [jwk] });
        Ok(Json(doc).into_response())
    })
    .await
}
