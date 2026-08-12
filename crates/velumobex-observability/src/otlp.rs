//! Optional OTLP export hooks.
//!
//! Slice 1 ships no-op stubs so tests never need a collector. A real exporter
//! can land behind the `otlp` feature later without changing call sites.

use crate::error::Error;

/// Installs OTLP export for `endpoint`.
///
/// Currently a no-op regardless of features so the binary can pass an endpoint
/// in config without requiring a collector.
pub fn install(endpoint: &str) -> Result<(), Error> {
    let _ = endpoint;
    #[cfg(feature = "otlp")]
    {
        // Feature reserved for a future exporter implementation.
    }
    Ok(())
}
