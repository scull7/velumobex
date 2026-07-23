//! Logging, metrics, and tracing for Velumobex.
//!
//! Thin process-start observability: structured logs, in-process counters, and
//! optional OTLP hooks (no-op unless the `otlp` feature is enabled later).

mod error;
mod metrics;
mod otlp;
mod request;

use std::sync::Arc;

use tracing_subscriber::EnvFilter;

pub use error::Error;
pub use metrics::{Metrics, MetricsSnapshot};
pub use request::{new_request_id, span_request};

/// Configuration for [`init`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObservabilityConfig {
    /// When set, OTLP export is requested. With the default features this is a no-op
    /// so tests never need a collector.
    pub otlp_endpoint: Option<String>,
}

/// Process-lifetime handle returned by [`init`].
///
/// Keeps the metrics handle reachable; dropping does not tear down the global
/// subscriber (tracing's global default is process-scoped).
#[derive(Debug, Clone)]
pub struct Guard {
    metrics: Arc<Metrics>,
}

impl Guard {
    /// Shared metrics handle installed at init.
    #[must_use]
    pub fn metrics(&self) -> Arc<Metrics> {
        Arc::clone(&self.metrics)
    }
}

/// Installs the global tracing subscriber and metrics.
///
/// Log level is taken from `RUST_LOG` when set; otherwise defaults to `info`.
/// Output is JSON on stderr. When [`ObservabilityConfig::otlp_endpoint`] is
/// `None`, only the fmt subscriber is installed.
///
/// # Errors
///
/// Returns [`Error::AlreadyInitialized`] if a global subscriber is already set.
pub fn init(config: ObservabilityConfig) -> Result<Guard, Error> {
    let metrics = Metrics::install_global();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(true)
        .with_span_list(false)
        .try_init()
        .map_err(|_| Error::AlreadyInitialized)?;

    if let Some(endpoint) = config.otlp_endpoint.as_deref() {
        otlp::install(endpoint)?;
    }

    Ok(Guard { metrics })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_without_otlp_succeeds() {
        let result = init(ObservabilityConfig {
            otlp_endpoint: None,
        });
        match result {
            Ok(guard) => {
                assert_eq!(guard.metrics().snapshot().auth_success, 0);
                assert!(Metrics::global().is_some());
            }
            // Parallel tests or a prior init may have won the global subscriber.
            Err(Error::AlreadyInitialized) => {}
            Err(other) => panic!("unexpected init error: {other}"),
        }
    }

    #[test]
    fn init_with_otlp_endpoint_is_noop_without_collector() {
        let result = init(ObservabilityConfig {
            otlp_endpoint: Some("http://127.0.0.1:4317".to_owned()),
        });
        match result {
            Ok(_) | Err(Error::AlreadyInitialized) => {}
            Err(other) => panic!("unexpected init error: {other}"),
        }
    }

    #[test]
    fn sample_path_bumps_auth_success_counter() {
        let metrics = Metrics::new();
        metrics.auth_success();
        assert_eq!(metrics.snapshot().auth_success, 1);
    }
}
