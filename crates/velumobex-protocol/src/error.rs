//! Protocol HTTP errors (HTML login surface).

use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use thiserror::Error;
use velumobex_crypto::CryptoError;
use velumobex_domain::IdError;
use velumobex_store::StoreError;

/// Protocol HTTP and use-case errors.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// CSRF token missing or mismatched.
    #[error("forbidden")]
    Forbidden,

    /// Realm or resource not found.
    #[error("not found")]
    NotFound,

    /// Unexpected internal failure.
    #[error("internal error")]
    Internal(String),
}

impl ProtocolError {
    fn status(&self) -> StatusCode {
        match self {
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for ProtocolError {
    fn into_response(self) -> Response {
        let status = self.status();
        let body = match self {
            Self::Forbidden => "Forbidden",
            Self::NotFound => "Not found",
            Self::Internal(_) => "Internal server error",
        };
        (status, Html(body.to_owned())).into_response()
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
