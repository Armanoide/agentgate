//! Clock seam: expiry tests inject a controllable clock instead of sleeping.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Clock seam: expiry tests inject a controllable clock instead of sleeping.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

/// Wall-clock default — the real Redis adapter uses native TTL, not this.
#[derive(Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Manually advanced clock: deterministic expiry, zero real sleeps.
pub struct MemoryClock {
    epoch: Instant,
    offset: Mutex<Duration>,
}

impl Default for MemoryClock {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            offset: Mutex::new(Duration::ZERO),
        }
    }
}

impl MemoryClock {
    /// Move time forward — grants past their deadline expire immediately.
    pub fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }
}

impl Clock for MemoryClock {
    fn now(&self) -> Instant {
        self.epoch + *self.offset.lock().unwrap()
    }
}
