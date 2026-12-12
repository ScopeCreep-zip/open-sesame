//! Recovery obligations and evidence provenance. A stop state is not retry authority.

use serde::{Deserialize, Serialize};

use super::ids::{ActionId, OperationId};
use super::permission::PermissionSet;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryPolicy {
    /// Inspect only; an unmet postcondition needs explicit intervention.
    VerifyOnly,
    /// Retry only after native validation of the persisted preconditions.
    RetryIfPreconditionsUnchanged,
    /// Pause until the helper validates fresh authorization for this action.
    RequiresFreshAuthorization,
    /// An indeterminate result forbids automatic re-execution.
    ManualInterventionOnIndeterminate,
}

/// Bounded postcondition polling. Deserialization enforces the same bounds as
/// construction; neither a process exit nor expiration proves convergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ConvergenceRepresentation")]
pub struct ConvergencePolicy {
    deadline: Duration,
    poll_interval: Duration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConvergenceRepresentation {
    deadline: Duration,
    poll_interval: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConvergencePolicyError {
    #[error("poll interval must be non-zero when a deadline is set")]
    ZeroPollInterval,
    #[error("poll interval exceeds the deadline")]
    IntervalExceedsDeadline,
}

impl ConvergencePolicy {
    pub const IMMEDIATE: Self = Self {
        deadline: Duration::ZERO,
        poll_interval: Duration::ZERO,
    };

    /// Construct bounded polling with an interval no longer than its deadline.
    ///
    /// # Errors
    /// Rejects a zero interval for a non-zero deadline or an interval exceeding
    /// the deadline.
    pub const fn bounded(
        deadline: Duration,
        poll_interval: Duration,
    ) -> Result<Self, ConvergencePolicyError> {
        if !deadline.is_zero() && poll_interval.is_zero() {
            return Err(ConvergencePolicyError::ZeroPollInterval);
        }
        if poll_interval.as_nanos() > deadline.as_nanos() {
            return Err(ConvergencePolicyError::IntervalExceedsDeadline);
        }
        Ok(Self {
            deadline,
            poll_interval,
        })
    }

    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    #[must_use]
    pub const fn poll_interval(&self) -> Duration {
        self.poll_interval
    }
}

impl TryFrom<ConvergenceRepresentation> for ConvergencePolicy {
    type Error = ConvergencePolicyError;

    fn try_from(value: ConvergenceRepresentation) -> Result<Self, Self::Error> {
        Self::bounded(value.deadline, value.poll_interval)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Observation<T> {
    Complete(T),
    InProgress { detail: String },
    Failed { observed: T, detail: String },
    Unknown { detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryRequirement {
    pub operation_id: OperationId,
    pub action_id: ActionId,
    pub policy: RecoveryPolicy,
    pub permissions: PermissionSet,
}

/// Attestation is never silently converted to a verified native postcondition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorAttestation {
    pub authenticated_operator: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resolution<T> {
    Verified { observation: T },
    Attested(OperatorAttestation),
}

/// Requested intervention, not evidence that recovery is safe or complete.
/// The helper resolves the authenticated operator and independently evaluates
/// persisted intent, fresh permissions, and native preconditions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryResolutionRequest {
    pub operation_id: OperationId,
    pub action_id: ActionId,
    pub idempotency_key: super::ids::IdempotencyKey,
    pub intent_digest: super::digest::ContentDigest,
    pub decision: RecoveryDecision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RecoveryDecision {
    VerifyPostcondition,
    RetryAfterValidation,
    /// Relinquish unresolved management; this never claims native completion.
    AbandonOwnership {
        reason: String,
    },
}

/// An action-specific resolution published by the helper. A verified variant
/// records its observed postcondition; attestation retains its distinct origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryResolution<T> {
    pub operation_id: OperationId,
    pub action_id: ActionId,
    pub intent_digest: super::digest::ContentDigest,
    pub resolution: Resolution<T>,
}
