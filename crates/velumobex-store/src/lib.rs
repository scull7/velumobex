//! Persistence port and adapters for Velumobex.
//!
//! See [`port`] for the unit-of-work atomicity contract (SQLite today; Redis later
//! via `MULTI`/`EXEC` without trait redesign).

mod error;
pub mod port;
pub mod sqlite;

pub use error::StoreError;
pub use port::{Store, UnitOfWork};
pub use sqlite::SqliteStore;
