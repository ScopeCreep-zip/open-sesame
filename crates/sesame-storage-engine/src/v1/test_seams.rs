//! Deterministic doubles of the engine's time and entropy seams
//! (`traits::{Clock, Entropy}`), for the engine's tests and for the tests
//! of a host that composes the same seams (feature `test-seams`).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use super::traits::{Clock, Entropy, EntropyError};
use sesame_storage_backend::v1::{BackendError, NativeIntent, StorageBackend};
use sesame_types::v1::exact::{DecodeOwned, Encode};

pub(crate) mod backend;

/// A prepare/apply pair whose sole mutation fails with the supplied native
/// cause. Both observations agree and the precondition survives the failure.
#[must_use]
pub fn failing_application(
    cause: BackendError,
) -> impl StorageBackend<
    Action: NativeIntent<Durable: Encode + DecodeOwned>,
    Condition: NativeIntent<Durable: Encode + DecodeOwned>,
> {
    use sesame_storage_types::v1::plan::StorageEffect;
    use sesame_storage_types::v1::recovery::{ConvergencePolicy, RecoveryPolicy};

    let backend = backend::FakeBackend::new();
    for _ in 0..2 {
        backend.queue_inspection(b"unchanged");
        let mut create = backend::action(
            "create",
            StorageEffect::CreateStorage,
            RecoveryPolicy::RetryIfPreconditionsUnchanged,
        );
        create.convergence = ConvergencePolicy::IMMEDIATE;
        backend.queue_plan(backend::derived(vec![create]));
        backend.queue_condition("create.post", false);
        backend.queue_condition("create.pre", true);
    }
    backend.queue_execution("create", Err(cause));
    backend
}

/// Deterministic clock: time moves only through `advance` and `sleep`.
/// Wall time starts at the Unix epoch.
#[derive(Clone)]
pub struct FakeClock {
    base: Instant,
    offset: Arc<Mutex<Duration>>,
    sleeps: Arc<Mutex<Vec<Duration>>>,
}

impl Default for FakeClock {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeClock {
    #[must_use]
    pub fn new() -> Self {
        Self {
            base: Instant::now(),
            offset: Arc::new(Mutex::new(Duration::ZERO)),
            sleeps: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Move both clocks forward by `duration`.
    ///
    /// # Panics
    /// When the clock's lock is poisoned.
    pub fn advance(&self, duration: Duration) {
        *self.offset.lock().expect("fake clock lock poisoned") += duration;
    }

    /// Every wait asked of the clock, in order.
    ///
    /// # Panics
    /// When the clock's lock is poisoned.
    #[must_use]
    pub fn sleeps(&self) -> Vec<Duration> {
        self.sleeps
            .lock()
            .expect("fake clock lock poisoned")
            .clone()
    }

    fn offset(&self) -> Duration {
        *self.offset.lock().expect("fake clock lock poisoned")
    }
}

impl Clock for FakeClock {
    fn monotonic_now(&self) -> Instant {
        self.base + self.offset()
    }

    fn wall_now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + self.offset()
    }

    fn sleep(&self, duration: Duration) {
        self.sleeps
            .lock()
            .expect("fake clock lock poisoned")
            .push(duration);
        self.advance(duration);
    }
}

/// What one request for entropy is answered with: bytes, or why it fails.
type Queued = Result<Vec<u8>, String>;

/// Queued entropy. An unqueued request is an error, never zeros.
#[derive(Clone, Default)]
pub struct FakeEntropy {
    values: Arc<Mutex<VecDeque<Queued>>>,
}

impl FakeEntropy {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Answer the next request with `bytes`.
    ///
    /// # Panics
    /// When the queue's lock is poisoned.
    pub fn push(&self, bytes: Vec<u8>) {
        self.values
            .lock()
            .expect("fake entropy lock poisoned")
            .push_back(Ok(bytes));
    }

    /// Fail the next request.
    ///
    /// # Panics
    /// When the queue's lock is poisoned.
    pub fn fail(&self) {
        self.values
            .lock()
            .expect("fake entropy lock poisoned")
            .push_back(Err("injected entropy failure".into()));
    }
}

impl Entropy for FakeEntropy {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), EntropyError> {
        let value = self
            .values
            .lock()
            .map_err(|_| EntropyError {
                detail: "fake entropy lock poisoned".into(),
            })?
            .pop_front()
            .ok_or_else(|| EntropyError {
                detail: "fake entropy exhausted".into(),
            })?
            .map_err(|detail| EntropyError { detail })?;
        if value.len() != buffer.len() {
            return Err(EntropyError {
                detail: format!("queued {} bytes, requested {}", value.len(), buffer.len()),
            });
        }
        buffer.copy_from_slice(&value);
        Ok(())
    }
}
