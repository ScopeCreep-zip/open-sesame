//! Immutable lifecycle intent and operation-specific execution evidence.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{DaemonId, Error, ProfileId, Reply, Result, TrustProfileName};

/// Wire variants: 0 `Active`, 1 `Inactive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ProfileAvailability {
    Active = 0,
    Inactive = 1,
}

/// Wire keys: 0 `operation_id`, 1 `target`, 2 `profile` (ruled name), 3 `requested_by`,
/// 4 `desired`, 5 `compensates`.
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

/// The two independently persisted columns of one lifecycle operation.
pub enum LifecycleRecord {}

impl super::exact::driver::Contract for LifecycleRecord {
    const BYTES: usize = 4096;
}

impl super::archive::Record for TransitionIntent {
    type Limits = LifecycleRecord;
}

impl super::archive::Record for TransitionExecution {
    type Limits = LifecycleRecord;
}

impl super::exact::Payload for TransitionIntent {
    type Storage = Vec<u8>;
}

impl TransitionIntent {
    /// Correlate an execution or lookup outcome to this operation.
    #[must_use]
    pub fn answer(
        &self,
        result: std::result::Result<TransitionStatus, TransitionFailure>,
    ) -> Reply {
        self.correlated(result.into())
    }

    /// Keep an unconfirmed outcome distinct from an executor refusal.
    #[must_use]
    pub fn answer_uncertain(&self, reason: TransitionUncertainty) -> Reply {
        self.correlated(TransitionResult::Uncertain(reason))
    }

    fn correlated(&self, result: TransitionResult) -> Reply {
        Reply::ProfileTransition {
            operation_id: self.operation_id,
            result,
        }
    }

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
    /// `Conflict` for unrelated or contradictory evidence. Only a correlated
    /// refusal can establish that the executor's store was unavailable.
    #[must_use]
    pub fn status_in<'reply>(
        &self,
        reply: &'reply Reply,
    ) -> TransitionResult<&'reply TransitionStatus> {
        let Reply::ProfileTransition {
            operation_id,
            result,
        } = reply
        else {
            return TransitionResult::Refused(TransitionFailure::Conflict);
        };
        if *operation_id != self.operation_id {
            return TransitionResult::Refused(TransitionFailure::Conflict);
        }
        match result {
            TransitionResult::Reported(status @ TransitionStatus::Executed(execution))
                if execution.intent == *self && execution.validate().is_ok() =>
            {
                TransitionResult::Reported(status)
            }
            TransitionResult::Reported(
                status @ TransitionStatus::Interrupted {
                    intent: retained,
                    executor,
                },
            ) if retained == self && !executor.as_uuid().is_nil() => {
                TransitionResult::Reported(status)
            }
            TransitionResult::Reported(status @ TransitionStatus::Unknown) => {
                TransitionResult::Reported(status)
            }
            TransitionResult::Reported(
                TransitionStatus::Executed(_) | TransitionStatus::Interrupted { .. },
            ) => TransitionResult::Refused(TransitionFailure::Conflict),
            TransitionResult::Refused(failure) => TransitionResult::Refused(failure.clone()),
            TransitionResult::Uncertain(reason) => TransitionResult::Uncertain(*reason),
        }
    }
}

/// Wire variants: 0 `Applied`, 1 `Rejected`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum TransitionOutcome {
    Applied = 0,
    Rejected = 1,
}

/// Historical evidence never grants a new live authorization.
/// Wire keys: 0 `intent`, 1 `executor`, 2 `actual`, 3 `outcome`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionExecution {
    pub intent: TransitionIntent,
    pub executor: DaemonId,
    pub actual: ProfileAvailability,
    pub outcome: TransitionOutcome,
}

impl super::exact::Payload for TransitionExecution {
    type Storage = Vec<u8>;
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
/// Wire variants: 0 `Unknown`, 1 `Interrupted` (0 `intent`, 1 `executor`), 2 `Executed` (0 `execution`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum TransitionStatus {
    Unknown = 0,
    Interrupted {
        intent: TransitionIntent,
        executor: DaemonId,
    } = 1,
    Executed(TransitionExecution) = 2,
}

/// Wire variants: 0 `Reported` (0 `status`), 1 `Refused` (0 `failure`),
/// 2 `Uncertain` (0 `reason`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum TransitionResult<S = TransitionStatus> {
    Reported(S) = 0,
    Refused(TransitionFailure) = 1,
    Uncertain(TransitionUncertainty) = 2,
}

impl From<std::result::Result<TransitionStatus, TransitionFailure>> for TransitionResult {
    fn from(result: std::result::Result<TransitionStatus, TransitionFailure>) -> Self {
        match result {
            Ok(status) => Self::Reported(status),
            Err(failure) => Self::Refused(failure),
        }
    }
}

/// Wire variants: 0 `Unanswered`, 1 `NoTimeToConfirm`, 2 `Unknown`, 3 `Interrupted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TransitionUncertainty {
    Unanswered = 0,
    NoTimeToConfirm = 1,
    Unknown = 2,
    Interrupted = 3,
}

impl std::fmt::Display for TransitionUncertainty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unanswered => "the executor did not answer the lookup",
            Self::NoTimeToConfirm => "insufficient time to confirm execution",
            Self::Unknown => "the secrets daemon holds no record of the transition",
            Self::Interrupted => "the transition was interrupted in the secrets daemon",
        })
    }
}

/// Wire variants: 0 `Conflict`, 1 `Unauthorized`, 2 `InvalidIntent`, 3 `PersistenceUnavailable`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TransitionFailure {
    Conflict = 0,
    Unauthorized = 1,
    InvalidIntent = 2,
    PersistenceUnavailable = 3,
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
            Self::PersistenceUnavailable => "transition persistence is unavailable",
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
        intent.answer(Ok(status))
    }

    #[test]
    fn receipt_refusals_require_the_exact_operation() {
        let intent = intent();
        let refused = |operation_id, failure| Reply::ProfileReceipt {
            operation_id,
            result: super::super::ReceiptResult::Refused { failure },
        };
        for (answer, expected) in [
            (
                refused(intent.operation_id, TransitionFailure::Unauthorized),
                TransitionFailure::Unauthorized,
            ),
            (
                refused(
                    intent.operation_id,
                    TransitionFailure::PersistenceUnavailable,
                ),
                TransitionFailure::PersistenceUnavailable,
            ),
            (
                refused(Uuid::nil(), TransitionFailure::PersistenceUnavailable),
                TransitionFailure::Conflict,
            ),
            (Reply::WmActivateOverlay, TransitionFailure::Conflict),
        ] {
            assert_eq!(intent.receipt_in(&answer).unwrap_err(), expected);
        }
    }

    #[test]
    fn interrupted_native_outcome_is_preserved_without_completion() {
        let intent = intent();
        let status = TransitionStatus::Interrupted {
            intent: intent.clone(),
            executor: DaemonId::new(),
        };
        let message = reply(&intent, status);
        let TransitionResult::Reported(borrowed) = intent.status_in(&message) else {
            panic!("expected interrupted status");
        };
        let retained = TransitionStatus::try_from(borrowed).unwrap();
        let Reply::ProfileTransition {
            result: TransitionResult::Reported(TransitionStatus::Interrupted { intent: source, .. }),
            ..
        } = &message
        else {
            panic!("expected interrupted evidence");
        };
        let TransitionStatus::Interrupted { intent: copy, .. } = &retained else {
            panic!("expected interrupted status");
        };
        assert_ne!(copy.profile.as_ptr(), source.profile.as_ptr());
        drop(message);
        assert_eq!(copy, &intent);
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
            TransitionResult::Reported(&status)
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
            TransitionResult::Refused(TransitionFailure::Conflict)
        );
        let message = reply(&substituted, TransitionStatus::Unknown);
        let mut different = intent.clone();
        different.operation_id = Uuid::new_v4();
        assert_eq!(
            different.status_in(&message),
            TransitionResult::Refused(TransitionFailure::Conflict)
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
            TransitionResult::Refused(TransitionFailure::Conflict)
        );
    }

    #[test]
    fn a_reply_of_another_request_is_no_status() {
        let intent = intent();
        assert_eq!(
            intent.status_in(&Reply::WmActivateOverlay),
            TransitionResult::Refused(TransitionFailure::Conflict)
        );
        let refusal = intent.answer(Err(TransitionFailure::PersistenceUnavailable));
        assert_eq!(
            intent.status_in(&refusal),
            TransitionResult::Refused(TransitionFailure::PersistenceUnavailable)
        );
    }

    #[test]
    fn uncertainty_requires_a_correlated_complete_reply() {
        use crate::v1::{BorrowedReply, MessageStorage, exact};
        let mut request = intent();
        request.operation_id = Uuid::from_u128(7);
        for (reason, code) in [
            (TransitionUncertainty::Unanswered, 0),
            (TransitionUncertainty::NoTimeToConfirm, 1),
            (TransitionUncertainty::Unknown, 2),
            (TransitionUncertainty::Interrupted, 3),
        ] {
            let answer = request.answer_uncertain(reason);
            let MessageStorage::Public(message) = answer.storage() else {
                panic!("uncertainty carries no private body");
            };
            let mut bytes = [
                4, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 2, code,
            ];
            assert_eq!(exact::encode(&message).unwrap(), bytes);
            let view = BorrowedReply::inspect(&bytes).unwrap();
            let retained = view
                .protect::<std::collections::TryReserveError>(
                    |_| panic!("unexpected private bytes"),
                    |_| panic!("unexpected private text"),
                )
                .unwrap();
            assert_eq!(
                request.status_in(&retained),
                TransitionResult::Uncertain(reason)
            );
            assert_eq!(
                intent().status_in(&retained),
                TransitionResult::Refused(TransitionFailure::Conflict)
            );
            assert!(BorrowedReply::inspect(&bytes[..19]).is_err());
            let mut suffixed = bytes.to_vec();
            suffixed.push(0);
            assert!(BorrowedReply::inspect(&suffixed).is_err());
            let mut unknown_result = bytes;
            unknown_result[18] = 3;
            assert!(BorrowedReply::inspect(&unknown_result).is_err());
            bytes[19] = 4;
            assert!(BorrowedReply::inspect(&bytes).is_err());
        }
    }
}
