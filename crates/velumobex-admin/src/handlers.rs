//! Thin Axum handlers for admin routes.

use crate::dto::{
    ClientResponse, CreateClientRequest, CreateRealmRequest, CreateUserRequest, RealmResponse,
    UserResponse,
};
use crate::error::AdminError;
use crate::service;
use crate::state::AdminState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;

/// `POST /admin/v1/realms`
pub async fn create_realm(
    State(state): State<AdminState>,
    Json(body): Json<CreateRealmRequest>,
) -> Result<(StatusCode, Json<RealmResponse>), AdminError> {
    let response = run_blocking(move || service::create_realm(&state, body)).await?;
    Ok((StatusCode::CREATED, Json(response)))
}

/// `GET /admin/v1/realms`
pub async fn list_realms(
    State(state): State<AdminState>,
) -> Result<Json<Vec<RealmResponse>>, AdminError> {
    let response = run_blocking(move || service::list_realms(&state)).await?;
    Ok(Json(response))
}

/// `GET /admin/v1/realms/{realm_id}`
pub async fn get_realm(
    State(state): State<AdminState>,
    Path(realm_id): Path<String>,
) -> Result<Json<RealmResponse>, AdminError> {
    let response = run_blocking(move || service::get_realm(&state, &realm_id)).await?;
    Ok(Json(response))
}

/// `POST /admin/v1/realms/{realm_id}/users`
pub async fn create_user(
    State(state): State<AdminState>,
    Path(realm_id): Path<String>,
    Json(body): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<UserResponse>), AdminError> {
    let response = run_blocking(move || service::create_user(&state, &realm_id, body)).await?;
    Ok((StatusCode::CREATED, Json(response)))
}

/// `GET /admin/v1/realms/{realm_id}/users`
pub async fn list_users(
    State(state): State<AdminState>,
    Path(realm_id): Path<String>,
) -> Result<Json<Vec<UserResponse>>, AdminError> {
    let response = run_blocking(move || service::list_users(&state, &realm_id)).await?;
    Ok(Json(response))
}

/// `GET /admin/v1/realms/{realm_id}/users/{user_id}`
pub async fn get_user(
    State(state): State<AdminState>,
    Path((realm_id, user_id)): Path<(String, String)>,
) -> Result<Json<UserResponse>, AdminError> {
    let response = run_blocking(move || service::get_user(&state, &realm_id, &user_id)).await?;
    Ok(Json(response))
}

/// `POST /admin/v1/realms/{realm_id}/clients`
pub async fn create_client(
    State(state): State<AdminState>,
    Path(realm_id): Path<String>,
    Json(body): Json<CreateClientRequest>,
) -> Result<(StatusCode, Json<ClientResponse>), AdminError> {
    let response = run_blocking(move || service::create_client(&state, &realm_id, body)).await?;
    Ok((StatusCode::CREATED, Json(response)))
}

/// `GET /admin/v1/realms/{realm_id}/clients`
pub async fn list_clients(
    State(state): State<AdminState>,
    Path(realm_id): Path<String>,
) -> Result<Json<Vec<ClientResponse>>, AdminError> {
    let response = run_blocking(move || service::list_clients(&state, &realm_id)).await?;
    Ok(Json(response))
}

/// `GET /admin/v1/realms/{realm_id}/clients/{client_id}`
pub async fn get_client(
    State(state): State<AdminState>,
    Path((realm_id, client_id)): Path<(String, String)>,
) -> Result<Json<ClientResponse>, AdminError> {
    let response = run_blocking(move || service::get_client(&state, &realm_id, &client_id)).await?;
    Ok(Json(response))
}

async fn run_blocking<T, F>(f: F) -> Result<T, AdminError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, AdminError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| AdminError::Internal(e.to_string()))?
}
