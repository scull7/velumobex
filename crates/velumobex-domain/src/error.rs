//! Domain error types.

use thiserror::Error;

/// Errors from parsing or generating prefixed public IDs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdError {
    /// The input string was empty.
    #[error("id must not be empty")]
    Empty,

    /// The ID did not start with the expected prefix.
    #[error("wrong id prefix: expected `{expected}`, got `{got}`")]
    WrongPrefix {
        /// Prefix required by the typed id.
        expected: &'static str,
        /// Prefix (or full string when unparseable) that was observed.
        got: String,
    },

    /// Body length was not exactly [`crate::id::BODY_LEN`].
    #[error("invalid id body length: expected {expected}, got {got}")]
    InvalidLength {
        /// Required body length.
        expected: usize,
        /// Observed body length.
        got: usize,
    },

    /// A body character was outside the fixed nanoID alphabet.
    #[error("invalid id body character: {0:?}")]
    InvalidCharacter(char),

    /// CSPRNG failed while generating an id body.
    #[error("failed to generate random id bytes")]
    Random,
}
