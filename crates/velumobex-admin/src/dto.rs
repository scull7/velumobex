//! Request and response JSON shapes for admin routes.

use serde::{Deserialize, Serialize};

/// `POST /admin/v1/realms` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRealmRequest {
    /// Human-readable unique realm name.
    pub name: String,
}

/// Realm JSON response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealmResponse {
    /// Public realm id.
    pub id: String,
    /// Realm name.
    pub name: String,
}

/// `POST /admin/v1/realms/{realm_id}/users` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserRequest {
    /// Optional login name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional email.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Initial password (hashed at rest; never returned).
    pub password: String,
}

/// User JSON response (never includes password).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserResponse {
    /// Public user id (`void_…`).
    pub id: String,
    /// Owning realm id.
    pub realm_id: String,
    /// Optional username.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional email.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Whether the user is disabled.
    pub disabled: bool,
}

/// `POST /admin/v1/realms/{realm_id}/clients` body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateClientRequest {
    /// Allowed redirect URIs (required, non-empty).
    pub redirect_uris: Vec<String>,
}

/// Public client JSON response (no client secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientResponse {
    /// Public client id.
    pub id: String,
    /// Owning realm id.
    pub realm_id: String,
    /// Allowed redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Always `true` in slice 1.
    pub public: bool,
}
