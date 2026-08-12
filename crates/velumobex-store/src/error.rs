//! Store-layer errors.

use thiserror::Error;
use velumobex_domain::event::UnknownEventKind;
use velumobex_domain::IdError;

/// Errors from persistence operations and unit-of-work commit rules.
#[derive(Debug, Error)]
pub enum StoreError {
    /// State was mutated in a UoW that appended zero domain events.
    #[error("state mutation requires at least one domain event in the same unit of work")]
    EventsRequired,

    /// `NewEvent.kind` did not match `NewEvent.payload.kind()`.
    #[error("event kind does not match payload variant")]
    KindPayloadMismatch,

    /// Underlying SQLite (or other backend) failure.
    #[error("database error: {0}")]
    Database(String),

    /// Corrupt or unparseable row data.
    #[error("invalid stored data: {0}")]
    InvalidData(String),

    /// Prefixed id parse/generate failure.
    #[error(transparent)]
    Id(#[from] IdError),

    /// Unknown event kind string from storage.
    #[error(transparent)]
    UnknownEventKind(#[from] UnknownEventKind),

    /// Internal mutex was poisoned.
    #[error("store lock poisoned")]
    LockPoisoned,
}

impl From<rusqlite::Error> for StoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Database(value.to_string())
    }
}
