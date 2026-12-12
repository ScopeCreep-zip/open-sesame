//! Shared native failure custody survives response delivery and service teardown.

use rusqlite::Error as DatabaseError;
use serde_json::Error as EncodingError;
use sesame_types::v1::TransitionFailure;
use std::sync::Arc;

#[derive(Debug, Clone, thiserror::Error)]
pub enum LifecycleError {
    #[error("operation identity conflicts with retained intent or execution")]
    Conflict,
    #[error("invalid lifecycle evidence: {0}")]
    Invalid(String),
    #[error("lifecycle persistence failed: {0}")]
    Database(#[source] Arc<DatabaseError>),
    #[error("lifecycle encoding failed: {0}")]
    Encoding(#[source] Arc<EncodingError>),
    #[error("{primary}; lifecycle rollback also failed: {rollback}")]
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
            Self::Invalid(_) => TransitionFailure::InvalidIntent,
            _ => TransitionFailure::PersistenceUnavailable,
        }
    }

    pub(super) fn requires_recovery(&self) -> bool {
        matches!(self, Self::Database(_) | Self::Rollback { .. })
    }
}

impl From<DatabaseError> for LifecycleError {
    fn from(error: DatabaseError) -> Self {
        Self::Database(Arc::new(error))
    }
}

impl From<EncodingError> for LifecycleError {
    fn from(error: EncodingError) -> Self {
        Self::Encoding(Arc::new(error))
    }
}
