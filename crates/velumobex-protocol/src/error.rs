//! Protocol HTTP errors (HTML login + OAuth JSON).

use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use thiserror::Error;
use velumobex_crypto::CryptoError;
use velumobex_domain::IdError;
use velumobex_store::StoreError;

use crate::artifacts::ArtifactError;

/// OAuth 2.0 token/endpoint error body (not admin shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OAuthErrorBody {
    /// OAuth error code (`invalid_request`, `invalid_grant`, …).
    pub error: String,
    /// Human-readable detail.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

/// Protocol HTTP and use-case errors.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// CSRF token missing or mismatched.
    #[error("forbidden")]
    Forbidden,

    /// Realm or resource not found.
    #[error("not found")]
    NotFound,

    /// OAuth error returned as JSON (token, userinfo, non-redirectable authorize).
    #[error("{error}")]
    OAuth {
        /// HTTP status.
        status: StatusCode,
        /// OAuth `error` code.
        error: String,
        /// Optional description.
        description: Option<String>,
    },

    /// Unexpected internal failure.
    #[error("internal error")]
    Internal(String),
}

impl ProtocolError {
    /// Builds an OAuth JSON error.
    #[must_use]
    pub fn oauth(status: StatusCode, error: &str, description: impl Into<Option<String>>) -> Self {
        Self::OAuth {
            status,
            error: error.to_owned(),
            description: description.into(),
        }
    }

    /// `invalid_request` with 400.
    #[must_use]
    pub fn invalid_request(description: &str) -> Self {
        Self::oauth(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some(description.to_owned()),
        )
    }

    /// `invalid_grant` with 400.
    #[must_use]
    pub fn invalid_grant(description: &str) -> Self {
        Self::oauth(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some(description.to_owned()),
        )
    }

    /// `invalid_client` with 400.
    #[must_use]
    pub fn invalid_client(description: &str) -> Self {
        Self::oauth(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            Some(description.to_owned()),
        )
    }

    /// `unauthorized_client` with 400.
    #[must_use]
    pub fn unauthorized_client(description: &str) -> Self {
        Self::oauth(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            Some(description.to_owned()),
        )
    }

    /// Bearer challenge for userinfo.
    #[must_use]
    pub fn invalid_token(description: &str) -> Self {
        Self::oauth(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            Some(description.to_owned()),
        )
    }
}

impl IntoResponse for ProtocolError {
    fn into_response(self) -> Response {
        match self {
            Self::Forbidden => {
                (StatusCode::FORBIDDEN, Html("Forbidden".to_owned())).into_response()
            }
            Self::NotFound => (StatusCode::NOT_FOUND, Html("Not found".to_owned())).into_response(),
            Self::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("Internal server error".to_owned()),
            )
                .into_response(),
            Self::OAuth {
                status,
                error,
                description,
            } => {
                let body = OAuthErrorBody {
                    error,
                    error_description: description,
                };
                (status, Json(body)).into_response()
            }
        }
    }
}

impl From<StoreError> for ProtocolError {
    fn from(value: StoreError) -> Self {
        Self::Internal(value.to_string())
    }
}

impl From<CryptoError> for ProtocolError {
    fn from(value: CryptoError) -> Self {
        Self::Internal(value.to_string())
    }
}

impl From<IdError> for ProtocolError {
    fn from(value: IdError) -> Self {
        Self::Internal(value.to_string())
    }
}

impl From<ArtifactError> for ProtocolError {
    fn from(value: ArtifactError) -> Self {
        match value {
            ArtifactError::NotFound | ArtifactError::Expired | ArtifactError::Revoked => {
                Self::invalid_grant("invalid or expired grant")
            }
            ArtifactError::RealmMismatch | ArtifactError::InvalidGrant => {
                Self::invalid_grant("invalid grant")
            }
            ArtifactError::Store(e) => Self::Internal(e.to_string()),
            ArtifactError::Crypto(e) => Self::Internal(e.to_string()),
            ArtifactError::Id(e) => Self::Internal(e.to_string()),
        }
    }
}

impl From<std::io::Error> for ProtocolError {
    fn from(value: std::io::Error) -> Self {
        Self::Internal(value.to_string())
    }
}
