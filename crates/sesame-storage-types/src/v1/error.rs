//! Errors from workspace storage operations.
//!
//! Every helper error code has exactly one variant (the protocol crate
//! converts exhaustively), and client-side failures have their own
//! variants. Denial, cancellation, unavailable interaction, invalid
//! proof, and expiry are never collapsed into each other or into a
//! filesystem error.

use std::path::PathBuf;

use super::operation::OperationState;
use super::plan::OperationId;

/// Class of client transport failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportErrorKind {
    /// The helper endpoint could not be reached or admitted.
    Unavailable,
    /// The connection was interrupted or invalidated.
    Interrupted,
    /// A request or response exceeded its time bound.
    Timeout,
    /// A message could not be encoded, decoded, or exceeded size bounds.
    Framing,
    /// A response did not correlate with its request or its result
    /// variant did not match the request.
    Mismatch,
    /// The responding peer failed reciprocal authentication (code
    /// identity or peer requirement). Nothing from it was decoded.
    Authentication,
}

impl TransportErrorKind {
    /// Stable labels for client diagnostics.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::Unavailable => "Unavailable",
            Self::Interrupted => "Interrupted",
            Self::Timeout => "Timeout",
            Self::Framing => "Framing",
            Self::Mismatch => "Mismatch",
            Self::Authentication => "Authentication",
        }
    }
}

/// Errors from workspace storage inspection, planning, application,
/// recovery, and verification.
#[derive(Debug, thiserror::Error)]
pub enum WorkspaceStorageError {
    /// The mount point specification is invalid.
    #[error("invalid mount point")]
    InvalidMountPoint(#[from] super::policy::MountPointError),

    // --- Helper error codes (one variant each) ---
    #[error("helper rejected the client protocol version")]
    HelperProtocolIncompatible,
    #[error("helper authorization policy reached no decision")]
    HelperAuthorizationFailed,
    #[error("protocol negotiation has not completed")]
    NotNegotiated,
    #[error("helper does not offer this capability")]
    CapabilityUnavailable,
    #[error("helper rejected client authentication")]
    AuthenticationFailed,
    #[error("authorization is required")]
    AuthorizationRequired,
    #[error("authorization denied")]
    AuthorizationDenied,
    #[error("authorization cancelled")]
    AuthorizationCancelled,
    #[error("authorization proof is invalid")]
    AuthorizationInvalid,
    #[error("authorization expired")]
    AuthorizationExpired,
    #[error("authorization was supplied but not required")]
    UnexpectedAuthorization,
    #[error("stale plan")]
    StalePlan,
    #[error("storage conflict")]
    Conflict,
    #[error("helper host precondition unmet")]
    PreconditionUnmet,
    #[error("another mutation or recovery is in progress")]
    MutationBusy,
    #[error("operation awaits fresh authorization")]
    PendingAuthorization,
    #[error("operation requires recovery")]
    RecoveryRequired,
    #[error("unknown operation")]
    UnknownOperation,
    #[error("unsupported storage operation")]
    Unsupported,
    #[error("helper internal error")]
    Internal,
    #[error("invalid request")]
    InvalidRequest,
    #[error("helper I/O error")]
    HelperIo,

    // --- Client-side ---
    #[error("storage client allocation refused")]
    Reservation(#[from] std::collections::TryReserveError),
    #[error("helper protocol incompatible")]
    ProtocolIncompatible(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("operation {operation_id} is not awaiting authorization")]
    NotPendingAuthorization { operation_id: OperationId },
    /// No user interaction is available to authorize.
    #[error("authorization requires user interaction, which is unavailable")]
    AuthorizationUnavailable,
    /// The platform authorization service failed.
    #[error("authorization failed")]
    AuthorizationFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The helper reported a transition the state machine forbids.
    #[error("helper reported illegal transition for {operation_id}: {} -> {}",
        .from.as_ref().map_or("absent", OperationState::name), .to.name())]
    IllegalStateTransition {
        operation_id: OperationId,
        from: Option<OperationState>,
        to: OperationState,
    },
    /// Communication with the helper failed.
    #[error("helper transport {}", .kind.class())]
    Transport {
        kind: TransportErrorKind,
        #[source]
        cause: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A local I/O error.
    #[error("I/O error at {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[cfg(test)]
mod tests {
    use super::{TransportErrorKind, WorkspaceStorageError};

    #[test]
    fn authorization_outcomes_render_distinctly() {
        let rendered: std::collections::HashSet<String> = [
            WorkspaceStorageError::AuthorizationRequired,
            WorkspaceStorageError::AuthorizationDenied,
            WorkspaceStorageError::AuthorizationCancelled,
            WorkspaceStorageError::AuthorizationInvalid,
            WorkspaceStorageError::AuthorizationExpired,
            WorkspaceStorageError::UnexpectedAuthorization,
            WorkspaceStorageError::AuthorizationUnavailable,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(rendered.len(), 7);
    }

    #[test]
    fn illegal_transitions_never_render_retained_reasons() {
        use super::OperationState;
        let operation_id = super::OperationId::generate();
        for (from, name) in [
            (None, "absent"),
            (
                Some(OperationState::Failed {
                    reason: crate::v1::operation::OperationFailure::Verification,
                }),
                "failed",
            ),
        ] {
            let error = WorkspaceStorageError::IllegalStateTransition {
                operation_id,
                from,
                to: OperationState::RecoveryRequired {
                    reason: crate::v1::operation::OperationFailure::Inspection,
                },
            };
            assert_eq!(
                error.to_string(),
                format!(
                    "helper reported illegal transition for {operation_id}: {name} -> recovery-required"
                )
            );
        }
    }

    #[test]
    fn transport_error_is_not_a_filesystem_error() {
        let error = WorkspaceStorageError::Transport {
            kind: TransportErrorKind::Timeout,
            cause: "no reply".into(),
        };
        assert!(!error.to_string().contains("/workspace"));
        assert_eq!(
            sesame_types::v1::Diagnostic(&error).to_string(),
            "helper transport Timeout: no reply"
        );
    }
}
