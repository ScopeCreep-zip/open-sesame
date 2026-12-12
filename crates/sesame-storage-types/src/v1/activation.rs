//! Availability authority descriptions and individual native activation attempts.
//!
//! Journal and publication are separate writes. These values do not provide a
//! cross-store transaction, exclusion, or proof of native quiescence.

use serde::{Deserialize, Serialize};

use super::digest::ContentDigest;
use super::identity::MountInstance;
use super::ids::{ActivationAttemptId, Generation, LeaseId};
use super::policy::AvailabilityPolicy;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AvailabilityGrant {
    pub policy: AvailabilityPolicy,
    pub enrollment_digest: ContentDigest,
    pub generation: Generation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ActivationAuthority {
    PersistentGrant {
        generation: Generation,
    },
    Lease {
        lease_id: LeaseId,
        generation: Generation,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActivationDirection {
    Mount,
    Unmount,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ActivationState {
    Admitted,
    InProgress { detail: String },
    Completed { result: ActivationResult },
    Failed { detail: String },
    DeferredBusy { detail: String },
    Indeterminate { detail: String },
}

/// The verified postcondition, with attribution separate from observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ActivationResult {
    Mounted { ownership: MountOwnership },
    Unmounted { previous_instance: MountInstance },
    AlreadyUnmounted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ActivationAttemptRepresentation")]
pub struct ActivationAttempt {
    pub attempt_id: ActivationAttemptId,
    pub authority: ActivationAuthority,
    pub enrollment_digest: ContentDigest,
    pub direction: ActivationDirection,
    pub state: ActivationState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ActivationContractError {
    #[error("activation result contradicts its direction")]
    DirectionMismatch,
    #[error("mount attribution names a different activation attempt")]
    AttributionMismatch,
}

impl ActivationAttempt {
    /// Check completed result direction and mount attribution.
    ///
    /// # Errors
    /// Returns `DirectionMismatch` for an incompatible result or
    /// `AttributionMismatch` when mount origin names another attempt.
    pub fn validate(&self) -> Result<(), ActivationContractError> {
        if let ActivationState::Completed { result } = &self.state {
            match (self.direction, result) {
                (ActivationDirection::Mount, ActivationResult::Mounted { ownership }) => {
                    if let MountOrigin::EstablishedByAttempt { attempt_id } = &ownership.origin
                        && *attempt_id != self.attempt_id
                    {
                        return Err(ActivationContractError::AttributionMismatch);
                    }
                }
                (
                    ActivationDirection::Unmount,
                    ActivationResult::Unmounted { .. } | ActivationResult::AlreadyUnmounted,
                ) => {}
                _ => return Err(ActivationContractError::DirectionMismatch),
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationAttemptRepresentation {
    attempt_id: ActivationAttemptId,
    authority: ActivationAuthority,
    enrollment_digest: ContentDigest,
    direction: ActivationDirection,
    state: ActivationState,
}

impl TryFrom<ActivationAttemptRepresentation> for ActivationAttempt {
    type Error = ActivationContractError;

    fn try_from(value: ActivationAttemptRepresentation) -> Result<Self, Self::Error> {
        let attempt = Self {
            attempt_id: value.attempt_id,
            authority: value.authority,
            enrollment_digest: value.enrollment_digest,
            direction: value.direction,
            state: value.state,
        };
        attempt.validate()?;
        Ok(attempt)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountOrigin {
    EstablishedByAttempt { attempt_id: ActivationAttemptId },
    External,
    Unattributed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountOwnership {
    pub instance: MountInstance,
    pub origin: MountOrigin,
}
