//! Time abstraction for domain logic.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

/// Provides the current time.
pub trait Clock: Send + Sync {
    /// Returns the current instant according to this clock.
    fn now(&self) -> SystemTime;
}

/// Wall-clock time from the operating system.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Controllable clock for tests.
#[derive(Debug, Clone)]
pub struct FakeClock {
    inner: Arc<Mutex<SystemTime>>,
}

impl FakeClock {
    /// Creates a clock fixed at `start`.
    #[must_use]
    pub fn new(start: SystemTime) -> Self {
        Self {
            inner: Arc::new(Mutex::new(start)),
        }
    }

    /// Advances the clock by `delta`.
    ///
    /// # Panics
    ///
    /// Panics if the internal lock is poisoned.
    pub fn advance(&self, delta: Duration) {
        let mut guard = self.inner.lock().expect("FakeClock lock poisoned");
        *guard += delta;
    }

    /// Sets the clock to an absolute instant.
    ///
    /// # Panics
    ///
    /// Panics if the internal lock is poisoned.
    pub fn set(&self, time: SystemTime) {
        let mut guard = self.inner.lock().expect("FakeClock lock poisoned");
        *guard = time;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> SystemTime {
        *self.inner.lock().expect("FakeClock lock poisoned")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    #[test]
    fn fake_clock_injects_fixed_time() {
        let fixed = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let clock = FakeClock::new(fixed);

        assert_eq!(clock.now(), fixed);

        clock.advance(Duration::from_secs(60));
        assert_eq!(clock.now(), fixed + Duration::from_secs(60));
    }

    #[test]
    fn system_clock_returns_a_time() {
        let before = SystemTime::now();
        let now = SystemClock.now();
        let after = SystemTime::now();

        assert!(now >= before);
        assert!(now <= after);
    }
}
