//! In-process atomic counters for core auth/store paths.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

static GLOBAL: OnceLock<Arc<Metrics>> = OnceLock::new();

/// Point-in-time counter values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MetricsSnapshot {
    /// Successful authentications.
    pub auth_success: u64,
    /// Failed authentications.
    pub auth_fail: u64,
    /// Tokens issued.
    pub token_issue: u64,
    /// Store/persistence errors.
    pub store_error: u64,
}

/// Process-local counters (not exported to Prometheus/OTEL in Slice 1).
#[derive(Debug, Default)]
pub struct Metrics {
    auth_success: AtomicU64,
    auth_fail: AtomicU64,
    token_issue: AtomicU64,
    store_error: AtomicU64,
}

impl Metrics {
    /// Creates a fresh counter set (useful in unit tests).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the process-global metrics handle when [`crate::init`] has run.
    #[must_use]
    pub fn global() -> Option<Arc<Self>> {
        GLOBAL.get().map(Arc::clone)
    }

    /// Installs this instance as the process global if none is set yet.
    ///
    /// Returns the global handle (existing or newly installed).
    pub(crate) fn install_global() -> Arc<Self> {
        GLOBAL.get_or_init(|| Arc::new(Self::new())).clone()
    }

    /// Records a successful authentication.
    pub fn auth_success(&self) {
        self.auth_success.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a failed authentication.
    pub fn auth_fail(&self) {
        self.auth_fail.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a token issuance.
    pub fn token_issue(&self) {
        self.token_issue.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a store/persistence error.
    pub fn store_error(&self) {
        self.store_error.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            auth_success: self.auth_success.load(Ordering::Relaxed),
            auth_fail: self.auth_fail.load(Ordering::Relaxed),
            token_issue: self.token_issue.load(Ordering::Relaxed),
            store_error: self.store_error.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn increments_each_counter() {
        let metrics = Metrics::new();

        metrics.auth_success();
        metrics.auth_success();
        metrics.auth_fail();
        metrics.token_issue();
        metrics.token_issue();
        metrics.token_issue();
        metrics.store_error();

        assert_eq!(
            metrics.snapshot(),
            MetricsSnapshot {
                auth_success: 2,
                auth_fail: 1,
                token_issue: 3,
                store_error: 1,
            }
        );
    }

    #[test]
    fn snapshot_starts_at_zero() {
        assert_eq!(Metrics::new().snapshot(), MetricsSnapshot::default());
    }
}
