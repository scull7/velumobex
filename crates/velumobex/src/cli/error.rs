//! CLI-layer errors (HTTP client + local credential helpers).

use thiserror::Error;
use velumobex_admin::ErrorBody;

/// Errors from CLI admin commands and local helpers.
#[derive(Debug, Error)]
pub enum CliError {
    /// Missing bootstrap bearer after resolution (--bearer, env, credentials file).
    #[error(
        "missing admin bearer; pass --bearer, set VELUMOBEX_ADMIN_BEARER, or run `admin login`"
    )]
    MissingBearer,

    /// Admin API returned an error status with a JSON body.
    #[error("{status}: {body}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// Stable admin error body when present.
        body: String,
        /// Parsed error body when JSON matched.
        parsed: Option<ErrorBody>,
    },

    /// HTTP transport failure.
    #[error("http error: {0}")]
    Http(String),

    /// Response body was not valid JSON for the expected type.
    #[error("invalid response json: {0}")]
    ResponseJson(String),

    /// Local filesystem error (credentials file).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Local credentials file had invalid content.
    #[error("invalid credentials file: {0}")]
    Credentials(String),

    /// Process configuration failed (serve path).
    #[error("config error: {0}")]
    Config(String),

    /// Server setup/runtime failed (serve path).
    #[error("{0}")]
    Serve(String),
}

impl CliError {
    /// Process exit code for this error.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Api { status, .. } if *status == 401 => 2,
            Self::MissingBearer => 2,
            Self::Api { .. } => 1,
            Self::Http(_)
            | Self::ResponseJson(_)
            | Self::Io(_)
            | Self::Credentials(_)
            | Self::Config(_)
            | Self::Serve(_) => 1,
        }
    }

    /// True when the failure is missing/invalid admin auth.
    #[must_use]
    pub fn is_unauthorized(&self) -> bool {
        matches!(self, Self::MissingBearer | Self::Api { status: 401, .. })
    }
}
