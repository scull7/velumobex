//! HTTP client for the Admin API (no store access).

use crate::cli::error::CliError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use velumobex_admin::{
    ClientResponse, CreateClientRequest, CreateRealmRequest, CreateUserRequest, ErrorBody,
    RealmResponse, UserResponse,
};

/// Default base URL when none is supplied.
pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:8080";

/// Probe path segment used by whoami (expects 404 when authenticated).
const WHOAMI_PROBE_REALM: &str = "realm_cli_whoami_probe";

/// Thin Admin API HTTP client.
#[derive(Debug, Clone)]
pub struct AdminClient {
    base_url: String,
    bearer: Option<String>,
    http: reqwest::Client,
}

/// Result of `GET /healthz` (bootstrap / liveness).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapStatus {
    /// Whether the health endpoint responded OK.
    pub ok: bool,
    /// Raw body text from the health endpoint.
    pub body: String,
}

/// Result of verifying the configured admin bearer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Whoami {
    /// Whether the bearer was accepted by the Admin API.
    pub authenticated: bool,
    /// Auth mechanism in use for Slice 1.
    pub auth: String,
}

impl AdminClient {
    /// Builds a client for `base_url` with an optional bearer.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::Http`] when the underlying reqwest client cannot be built.
    pub fn new(base_url: impl Into<String>, bearer: Option<String>) -> Result<Self, CliError> {
        let http = reqwest::Client::builder()
            .build()
            .map_err(|e| CliError::Http(e.to_string()))?;
        Ok(Self {
            base_url: trim_trailing_slash(base_url.into()),
            bearer,
            http,
        })
    }

    /// `GET /healthz` — no authentication required.
    ///
    /// # Errors
    ///
    /// Returns transport or non-success status errors.
    pub async fn bootstrap_status(&self) -> Result<BootstrapStatus, CliError> {
        let url = format!("{}/healthz", self.base_url);
        let response = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| CliError::Http(e.to_string()))?;
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| CliError::Http(e.to_string()))?;
        if !status.is_success() {
            return Err(api_error(status.as_u16(), body, None));
        }
        Ok(BootstrapStatus {
            ok: true,
            body: body.trim().to_owned(),
        })
    }

    /// Verifies the bearer is accepted by the Admin API.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::MissingBearer`] or unauthorized/transport errors.
    pub async fn whoami(&self) -> Result<Whoami, CliError> {
        self.require_bearer()?;
        let url = format!("{}/admin/v1/realms/{WHOAMI_PROBE_REALM}", self.base_url);
        let response = self.authed_get(&url).await?;
        let status = response.status();
        if status.as_u16() == 401 {
            let body = response
                .text()
                .await
                .map_err(|e| CliError::Http(e.to_string()))?;
            return Err(parse_api_error(401, body));
        }
        // 404 (or any non-401) means the bearer was accepted.
        if status.as_u16() == 404 || status.is_success() {
            return Ok(Whoami {
                authenticated: true,
                auth: "bootstrap_bearer".to_owned(),
            });
        }
        let body = response
            .text()
            .await
            .map_err(|e| CliError::Http(e.to_string()))?;
        Err(parse_api_error(status.as_u16(), body))
    }

    /// `POST /admin/v1/realms`
    ///
    /// # Errors
    ///
    /// Returns auth, validation, or transport errors.
    pub async fn create_realm(&self, name: &str) -> Result<RealmResponse, CliError> {
        self.require_bearer()?;
        let url = format!("{}/admin/v1/realms", self.base_url);
        self.post_json(
            &url,
            &CreateRealmRequest {
                name: name.to_owned(),
            },
        )
        .await
    }

    /// `GET /admin/v1/realms/{realm_id}`
    ///
    /// # Errors
    ///
    /// Returns auth, not-found, or transport errors.
    pub async fn get_realm(&self, realm_id: &str) -> Result<RealmResponse, CliError> {
        self.require_bearer()?;
        let url = format!("{}/admin/v1/realms/{realm_id}", self.base_url);
        self.get_json(&url).await
    }

    /// `GET /admin/v1/realms`
    ///
    /// # Errors
    ///
    /// Returns auth or transport errors.
    pub async fn list_realms(&self) -> Result<Vec<RealmResponse>, CliError> {
        self.require_bearer()?;
        let url = format!("{}/admin/v1/realms", self.base_url);
        self.get_json(&url).await
    }

    /// `POST /admin/v1/realms/{realm_id}/users`
    ///
    /// # Errors
    ///
    /// Returns auth, validation, or transport errors.
    pub async fn create_user(
        &self,
        realm_id: &str,
        username: Option<String>,
        email: Option<String>,
        password: &str,
    ) -> Result<UserResponse, CliError> {
        self.require_bearer()?;
        let url = format!("{}/admin/v1/realms/{realm_id}/users", self.base_url);
        self.post_json(
            &url,
            &CreateUserRequest {
                username,
                email,
                password: password.to_owned(),
            },
        )
        .await
    }

    /// `GET /admin/v1/realms/{realm_id}/users/{user_id}`
    ///
    /// # Errors
    ///
    /// Returns auth, not-found, or transport errors.
    pub async fn get_user(&self, realm_id: &str, user_id: &str) -> Result<UserResponse, CliError> {
        self.require_bearer()?;
        let url = format!(
            "{}/admin/v1/realms/{realm_id}/users/{user_id}",
            self.base_url
        );
        self.get_json(&url).await
    }

    /// `GET /admin/v1/realms/{realm_id}/users`
    ///
    /// # Errors
    ///
    /// Returns auth, not-found, or transport errors.
    pub async fn list_users(&self, realm_id: &str) -> Result<Vec<UserResponse>, CliError> {
        self.require_bearer()?;
        let url = format!("{}/admin/v1/realms/{realm_id}/users", self.base_url);
        self.get_json(&url).await
    }

    /// `POST /admin/v1/realms/{realm_id}/clients`
    ///
    /// # Errors
    ///
    /// Returns auth, validation, or transport errors.
    pub async fn create_client(
        &self,
        realm_id: &str,
        redirect_uris: Vec<String>,
    ) -> Result<ClientResponse, CliError> {
        self.require_bearer()?;
        let url = format!("{}/admin/v1/realms/{realm_id}/clients", self.base_url);
        self.post_json(&url, &CreateClientRequest { redirect_uris })
            .await
    }

    /// `GET /admin/v1/realms/{realm_id}/clients/{client_id}`
    ///
    /// # Errors
    ///
    /// Returns auth, not-found, or transport errors.
    pub async fn get_client(
        &self,
        realm_id: &str,
        client_id: &str,
    ) -> Result<ClientResponse, CliError> {
        self.require_bearer()?;
        let url = format!(
            "{}/admin/v1/realms/{realm_id}/clients/{client_id}",
            self.base_url
        );
        self.get_json(&url).await
    }

    /// `GET /admin/v1/realms/{realm_id}/clients`
    ///
    /// # Errors
    ///
    /// Returns auth, not-found, or transport errors.
    pub async fn list_clients(&self, realm_id: &str) -> Result<Vec<ClientResponse>, CliError> {
        self.require_bearer()?;
        let url = format!("{}/admin/v1/realms/{realm_id}/clients", self.base_url);
        self.get_json(&url).await
    }

    fn require_bearer(&self) -> Result<&str, CliError> {
        self.bearer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(CliError::MissingBearer)
    }

    async fn get_json<T: DeserializeOwned>(&self, url: &str) -> Result<T, CliError> {
        let response = self.authed_get(url).await?;
        decode_json_response(response).await
    }

    async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        body: &B,
    ) -> Result<T, CliError> {
        let mut req = self.http.post(url).json(body);
        if let Some(token) = self.bearer.as_deref() {
            req = req.bearer_auth(token);
        }
        let response = req
            .send()
            .await
            .map_err(|e| CliError::Http(e.to_string()))?;
        decode_json_response(response).await
    }

    async fn authed_get(&self, url: &str) -> Result<reqwest::Response, CliError> {
        let mut req = self.http.get(url);
        if let Some(token) = self.bearer.as_deref() {
            req = req.bearer_auth(token);
        }
        req.send().await.map_err(|e| CliError::Http(e.to_string()))
    }
}

async fn decode_json_response<T: DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, CliError> {
    let status = response.status();
    let bytes = response
        .bytes()
        .await
        .map_err(|e| CliError::Http(e.to_string()))?;
    if !status.is_success() {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        return Err(parse_api_error(status.as_u16(), text));
    }
    serde_json::from_slice(&bytes).map_err(|e| CliError::ResponseJson(e.to_string()))
}

fn parse_api_error(status: u16, body: String) -> CliError {
    let parsed = serde_json::from_str::<ErrorBody>(&body).ok();
    api_error(status, body, parsed)
}

fn api_error(status: u16, body: String, parsed: Option<ErrorBody>) -> CliError {
    let display = parsed
        .as_ref()
        .map(|p| format!("{}: {}", p.error, p.message))
        .unwrap_or(body.clone());
    CliError::Api {
        status,
        body: display,
        parsed,
    }
}

fn trim_trailing_slash(mut url: String) -> String {
    while url.ends_with('/') {
        url.pop();
    }
    url
}
