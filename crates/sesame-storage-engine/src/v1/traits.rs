//! Coordinator dependency seams: time, entropy, and the durable journal.
//!
//! Production and test implementations implement these traits; the
//! coordinator, executor, and recovery never name a concrete fake.

use std::time::{Duration, Instant, SystemTime};

use super::journal::{FoldedJournal, JournalEvent, JournalRecord};
use sesame_storage_backend::v1::NativeIntent;

// ============================================================================
// Clock
// ============================================================================

/// Monotonic time for expiry and convergence; wall time for audit.
pub trait Clock: Send + Sync {
    /// Monotonic instant for expiry and deadlines.
    fn monotonic_now(&self) -> Instant;

    /// Wall-clock time for audit and client-facing expiry.
    fn wall_now(&self) -> SystemTime;

    /// Wait between convergence polls. Test clocks advance instead of
    /// blocking.
    fn sleep(&self, duration: Duration);
}

/// OS clocks.
pub struct SystemClock;

impl Clock for SystemClock {
    fn monotonic_now(&self) -> Instant {
        Instant::now()
    }

    fn wall_now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

// ============================================================================
// Entropy
// ============================================================================

/// Entropy source failure.
#[derive(Debug, thiserror::Error)]
#[error("entropy unavailable: {detail}")]
pub struct EntropyError {
    pub detail: String,
}

/// Cryptographic entropy for plan tokens.
pub trait Entropy: Send + Sync {
    /// Fill `buffer` with cryptographically secure random bytes.
    ///
    /// # Errors
    ///
    /// The OS entropy source is unavailable.
    fn fill(&self, buffer: &mut [u8]) -> Result<(), EntropyError>;
}

/// OS entropy.
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::fill(buffer).map_err(|error| EntropyError {
            detail: error.to_string(),
        })
    }
}

// ============================================================================
// Journal
// ============================================================================

/// Why an append did not durably complete.
#[derive(Debug, thiserror::Error)]
pub enum JournalAppendError {
    /// The event violates the journal state machine; nothing written.
    #[error("journal rejected event: {detail}")]
    Rejected { detail: String },
    /// Nothing was written: the write failed and the file was proven
    /// restored to its prior length.
    #[error("journal append not written: {source}")]
    NotWritten {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The record may or may not be durable. The store is now poisoned.
    #[error("journal durability indeterminate: {source}")]
    DurabilityIndeterminate {
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// An earlier indeterminate append poisoned the store; no further
    /// appends until restart and recovery.
    #[error("journal poisoned by an earlier indeterminate append")]
    Poisoned,
}

/// Durable, append-only, hash-chained operation journal.
///
/// All appends are serialized. The store validates every event
/// against the folded state before writing it.
pub trait JournalStore<A: NativeIntent, C: NativeIntent>: Send + Sync {
    /// Validate, append, and synchronize one event.
    ///
    /// # Errors
    ///
    /// See [`JournalAppendError`].
    fn append(&self, event: JournalEvent<A, C>) -> Result<JournalRecord<A, C>, JournalAppendError>;

    /// Current folded state (a snapshot).
    ///
    /// # Errors
    ///
    /// [`JournalAppendError::Poisoned`] if the store's lock was
    /// poisoned; its in-memory state is then not trusted.
    fn folded(&self) -> Result<FoldedJournal<A, C>, JournalAppendError>;
}
