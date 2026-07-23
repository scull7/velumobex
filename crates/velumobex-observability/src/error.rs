//! Observability initialization errors.

use thiserror::Error;

/// Failures from observability setup or correlation helpers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    /// A global tracing subscriber was already installed.
    #[error("tracing subscriber already initialized")]
    AlreadyInitialized,

    /// CSPRNG failed while creating a request id.
    #[error("failed to generate request id")]
    RequestId,
}
