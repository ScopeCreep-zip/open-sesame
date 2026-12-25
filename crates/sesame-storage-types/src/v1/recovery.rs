//! Recovery obligations and evidence provenance. A stop state is not retry authority.

use serde::{Deserialize, Serialize};

use super::authorization::principal::RecoveryPrincipal;
use std::time::Duration;

/// Wire variants: 0 verify, 1 conditional retry, 2 fresh authorization, 3 manual intervention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum RecoveryPolicy {
    /// Inspect only; an unmet postcondition needs explicit intervention.
    VerifyOnly = 0,
    /// Retry only after native validation of the persisted preconditions.
    RetryIfPreconditionsUnchanged = 1,
    /// Pause until the helper validates fresh authorization for this action.
    RequiresFreshAuthorization = 2,
    /// An indeterminate result forbids automatic re-execution.
    ManualInterventionOnIndeterminate = 3,
}

/// Bounded postcondition polling. Deserialization enforces the same bounds as
/// construction; neither a process exit nor expiration proves convergence.
/// Wire keys: 0 deadline, 1 poll interval.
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

/// Wire variants: 0 unresolved ownership, 1 management transferred.
/// Neither decision proves that the native operation completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Abandonment {
    OwnershipUnresolved = 0,
    ManagementTransferred = 1,
}

/// Attestation is never silently converted to a verified native postcondition.
/// Wire keys: 0 durable operator identity, 1 reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorAttestation {
    pub authenticated_operator: RecoveryPrincipal,
    pub reason: Abandonment,
}
