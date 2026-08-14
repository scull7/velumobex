//! Stable JSON error responses for the admin HTTP surface.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use velumobex_crypto::CryptoError;
use velumobex_domain::IdError;
use velumobex_store::StoreError;

/// Machine-stable JSON body for admin API errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Stable error code (snake_case).
    pub error: String,
    /// Human-readable message.
    pub message: String,
}

/// Admin HTTP and use-case errors.
#[derive(Debug, Error)]
pub enum AdminError {
    /// Missing or invalid bootstrap bearer.
    #[error("unauthorized")]
    Unauthorized,

    /// Client sent an invalid request.
    #[error("{0}")]
    BadRequest(String),

    /// Resource missing or not visible in the requested realm.
    #[error("not found")]
    NotFound,

    /// Resource already exists (e.g. duplicate realm name).
    #[error("{0}")]
    Conflict(String),

    /// Unexpected internal failure.
    #[error("internal error")]
    Internal(String),
}

impl AdminError {
    /// Stable wire `error` code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::BadRequest(_) => "bad_request",
            Self::NotFound => "not_found",
            Self::Conflict(_) => "conflict",
            Self::Internal(_) => "internal",
        }
    }

    fn status(&self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn body(&self) -> ErrorBody {
        ErrorBody {
            error: self.code().to_owned(),
            message: self.to_string(),
        }
    }
}

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        (self.status(), Json(self.body())).into_response()
    }
}

impl From<StoreError> for AdminError {
    fn from(value: StoreError) -> Self {
        match &value {
            StoreError::Database(msg) if is_unique_violation(msg) => {
                Self::Conflict("resource already exists".to_owned())
            }
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<CryptoError> for AdminError {
    fn from(value: CryptoError) -> Self {
        Self::Internal(value.to_string())
    }
}

impl From<IdError> for AdminError {
    fn from(value: IdError) -> Self {
        Self::BadRequest(value.to_string())
    }
}

impl From<std::io::Error> for AdminError {
    fn from(value: std::io::Error) -> Self {
        Self::Internal(value.to_string())
    }
}

fn is_unique_violation(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("unique") || lower.contains("constraint failed")
}
