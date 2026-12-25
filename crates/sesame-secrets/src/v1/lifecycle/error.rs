//! Shared native failure custody survives response delivery and service teardown.

use rusqlite::Error as DatabaseError;
use sesame_types::v1::TransitionFailure;
use std::sync::Arc;

#[derive(Clone, thiserror::Error)]
pub enum LifecycleError {
    #[error("operation identity conflicts with retained intent or execution")]
    Conflict,
    #[error("invalid lifecycle request")]
    Invalid,
    #[error("inconsistent retained lifecycle evidence: {0}")]
    Corrupt(&'static str),
    #[error("lifecycle persistence failed")]
    Database(#[source] Arc<DatabaseError>),
    #[error("lifecycle record encoding failed")]
    Encoding(#[source] sesame_types::v1::PrivateCause),
    #[error("lifecycle record processing stopped")]
    Stopped(#[from] sesame_types::v1::exact::driver::Stopped),
    #[error("lifecycle worker failed")]
    Worker(#[source] sesame_types::v1::PrivateCause),
    #[error("lifecycle worker closed")]
    Closed,
    #[error("lifecycle record storage unavailable")]
    Storage(#[from] std::collections::TryReserveError),
    #[error("lifecycle write did not retain the requested evidence")]
    WriteMismatch,
    #[error("lifecycle transaction and rollback failed")]
    Rollback {
        #[source]
        primary: Box<LifecycleError>,
        rollback: Arc<DatabaseError>,
    },
}

impl LifecycleError {
    /// The failure a transition reports for this error.
    #[must_use]
    pub fn failure(&self) -> TransitionFailure {
        match self {
            Self::Conflict => TransitionFailure::Conflict,
            Self::Invalid => TransitionFailure::InvalidIntent,
            Self::Database(_)
            | Self::Rollback { .. }
            | Self::Encoding(_)
            | Self::Stopped(_)
            | Self::Worker(_)
            | Self::Closed
            | Self::Storage(_)
            | Self::WriteMismatch
            | Self::Corrupt(_) => TransitionFailure::PersistenceUnavailable,
        }
    }
}

impl From<sesame_types::v1::archive::Error> for LifecycleError {
    fn from(error: sesame_types::v1::archive::Error) -> Self {
        Self::Encoding(error.into())
    }
}

impl From<DatabaseError> for LifecycleError {
    fn from(error: DatabaseError) -> Self {
        Self::Database(Arc::new(error))
    }
}

impl std::fmt::Debug for LifecycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}
