//! Immutable lifecycle intent and operation-specific execution evidence.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{DaemonId, Error, ProfileId, Reply, Result, TrustProfileName};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileAvailability {
    Active,
    Inactive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionIntent {
    pub operation_id: Uuid,
    pub target: ProfileId,
    pub profile: TrustProfileName,
    pub requested_by: DaemonId,
    pub desired: ProfileAvailability,
    pub compensates: Option<Uuid>,
}

impl TransitionIntent {
    /// Validate operation, target, requester, and compensation identities.
    ///
    /// # Errors
    /// Returns an error for nil identities or self-compensation.
    pub fn validate(&self) -> Result<()> {
        if self.operation_id.is_nil()
            || self.target.as_uuid().is_nil()
            || self.requested_by.as_uuid().is_nil()
            || self
                .compensates
                .is_some_and(|id| id.is_nil() || id == self.operation_id)
        {
            return Err(Error::Other(
                "lifecycle intent contains an invalid identity".into(),
            ));
        }
        Ok(())
    }

    /// Compensation requires exact terminal evidence; uncertainty or rejection
    /// does not establish an effect that can safely be inverted.
    ///
    /// # Errors
    /// Rejects invalid evidence or intent, a non-applied original operation,
    /// mismatched operation/target/profile, or a desired state that is not inverted.
    pub fn validate_compensation(&self, original: &TransitionExecution) -> Result<()> {
        self.validate()?;
        original.validate()?;
        if self.compensates != Some(original.intent.operation_id)
            || original.outcome != TransitionOutcome::Applied
            || self.target != original.intent.target
            || self.profile != original.intent.profile
            || self.desired == original.intent.desired
        {
            return Err(Error::Other(
                "compensation lacks matching applied execution".into(),
            ));
        }
        Ok(())
    }

    /// What `reply` states of this intent's operation, held to the intent:
    /// the one reading of a transition's answer, for the hub reading the
    /// secrets daemon's and for every asker reading the hub's.
    ///
    /// # Errors
    ///
    /// `PersistenceUnavailable` for a reply that is no transition's, or an
    /// execution that does not validate; `Conflict` for a reply of another
    /// operation, or a status retaining another intent; the failure the
    /// reply states otherwise.
    pub fn status_in(
        &self,
        reply: &Reply,
    ) -> std::result::Result<TransitionStatus, TransitionFailure> {
        let Reply::ProfileTransition {
            operation_id,
            result,
        } = reply
        else {
            return Err(TransitionFailure::PersistenceUnavailable);
        };
        if *operation_id != self.operation_id {
            return Err(TransitionFailure::Conflict);
        }
        match result {
            Ok(TransitionStatus::Executed(execution)) if execution.intent == *self => {
                execution
                    .validate()
                    .map_err(|_| TransitionFailure::PersistenceUnavailable)?;
                Ok(TransitionStatus::Executed(execution.clone()))
            }
            Ok(TransitionStatus::Interrupted {
                intent: retained,
                executor,
            }) if retained == self && !executor.as_uuid().is_nil() => {
                Ok(TransitionStatus::Interrupted {
                    intent: retained.clone(),
                    executor: *executor,
                })
            }
            Ok(TransitionStatus::Unknown) => Ok(TransitionStatus::Unknown),
            Ok(_) => Err(TransitionFailure::Conflict),
            Err(failure) => Err(failure.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransitionOutcome {
    Applied,
    Rejected,
}

/// Historical evidence never grants a new live authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionExecution {
    pub intent: TransitionIntent,
    pub executor: DaemonId,
    pub actual: ProfileAvailability,
    pub outcome: TransitionOutcome,
}

impl TransitionExecution {
    /// Validate the retained intent and its executor's outcome.
    ///
    /// # Errors
    /// Rejects invalid intent, a nil executor, or applied evidence contradicting
    /// the requested availability.
    pub fn validate(&self) -> Result<()> {
        self.intent.validate()?;
        if self.executor.as_uuid().is_nil() {
            return Err(Error::Other("lifecycle executor identity is nil".into()));
        }
        if self.outcome == TransitionOutcome::Applied && self.actual != self.intent.desired {
            return Err(Error::Other(
                "lifecycle execution contradicts its intent".into(),
            ));
        }
        Ok(())
    }
}

/// Unknown is absence of an admitted operation, never a storage read failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransitionStatus {
    Unknown,
    Interrupted {
        intent: TransitionIntent,
        executor: DaemonId,
    },
    Executed(TransitionExecution),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransitionFailure {
    Conflict,
    Unauthorized,
    InvalidIntent,
    PersistenceUnavailable,
}

/// Why a transition failed, as its asker, the hub's announcement and the
/// audit log state it: the one wording of each failure.
impl std::fmt::Display for TransitionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Conflict => "the answer is of another operation or contradicts the intent",
            Self::Unauthorized => {
                "the transition is not authorized: its asker is not the intent's, or no \
                 accepted policy is applied (sesame status --doctor config)"
            }
            Self::InvalidIntent => {
                "the intent is not valid: its profile is not configured, or its target is not \
                 that profile in this installation"
            }
            Self::PersistenceUnavailable => "the transition's outcome is not known or not recorded",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent() -> TransitionIntent {
        TransitionIntent {
            operation_id: Uuid::new_v4(),
            target: ProfileId::new(),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::new(),
            desired: ProfileAvailability::Active,
            compensates: None,
        }
    }

    fn reply(intent: &TransitionIntent, status: TransitionStatus) -> Reply {
        Reply::ProfileTransition {
            operation_id: intent.operation_id,
            result: Ok(status),
        }
    }

    #[test]
    fn interrupted_native_outcome_is_preserved_without_completion() {
        let intent = intent();
        let status = TransitionStatus::Interrupted {
            intent: intent.clone(),
            executor: DaemonId::new(),
        };
        assert_eq!(
            intent.status_in(&reply(&intent, status.clone())),
            Ok(status)
        );
    }

    #[test]
    fn retained_rejection_is_execution_evidence_not_transport_failure() {
        let intent = intent();
        let status = TransitionStatus::Executed(TransitionExecution {
            intent: intent.clone(),
            executor: DaemonId::new(),
            actual: ProfileAvailability::Inactive,
            outcome: TransitionOutcome::Rejected,
        });
        assert_eq!(
            intent.status_in(&reply(&intent, status.clone())),
            Ok(status)
        );
    }

    #[test]
    fn response_identity_and_retained_requester_substitution_are_rejected() {
        let intent = intent();
        let mut substituted = intent.clone();
        substituted.requested_by = DaemonId::new();
        let status = TransitionStatus::Interrupted {
            intent: substituted.clone(),
            executor: DaemonId::new(),
        };
        assert_eq!(
            intent.status_in(&reply(&intent, status)),
            Err(TransitionFailure::Conflict)
        );
        let message = reply(&substituted, TransitionStatus::Unknown);
        let mut different = intent.clone();
        different.operation_id = Uuid::new_v4();
        assert_eq!(
            different.status_in(&message),
            Err(TransitionFailure::Conflict)
        );
    }

    #[test]
    fn applied_execution_cannot_contradict_requested_state() {
        let intent = intent();
        let status = TransitionStatus::Executed(TransitionExecution {
            intent: intent.clone(),
            executor: DaemonId::new(),
            actual: ProfileAvailability::Inactive,
            outcome: TransitionOutcome::Applied,
        });
        assert_eq!(
            intent.status_in(&reply(&intent, status)),
            Err(TransitionFailure::PersistenceUnavailable)
        );
    }

    #[test]
    fn a_reply_of_another_request_is_no_status() {
        let intent = intent();
        assert_eq!(
            intent.status_in(&Reply::WmActivateOverlay),
            Err(TransitionFailure::PersistenceUnavailable)
        );
    }
}
