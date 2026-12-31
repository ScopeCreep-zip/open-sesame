//! Immutable lifecycle intent and operation-specific execution evidence.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};

use super::exact::{Payload, driver};
use super::{DaemonId, Error, ProfileId, Reply, Result, TransitionId, TrustProfileName};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum ProfileAvailability {
    #[cbor(n = 0)]
    Active,
    #[cbor(n = 1)]
    Inactive,
}

/// What is asked of one profile, once. Its operation is never nil and never
/// its own compensation's: the first by its type, the second by [`validate`].
///
/// [`validate`]: TransitionIntent::validate
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct TransitionIntent {
    #[cbor(n = 0)]
    pub operation_id: TransitionId,
    #[cbor(n = 1)]
    pub target: ProfileId,
    #[cbor(n = 2)]
    pub profile: TrustProfileName,
    #[cbor(n = 3)]
    pub requested_by: DaemonId,
    #[cbor(n = 4)]
    pub desired: ProfileAvailability,
    #[cbor(n = 5)]
    pub compensates: Option<TransitionId>,
}

/// The two independently persisted columns of one lifecycle operation.
pub enum LifecycleRecord {}

impl driver::Contract for LifecycleRecord {
    const BYTES: usize = 4096;
}

impl driver::Carries<TransitionIntent> for LifecycleRecord {}
impl driver::Carries<TransitionExecution> for LifecycleRecord {}

impl Payload for TransitionIntent {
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

    /// Validate target, requester, and compensation identities.
    ///
    /// # Errors
    /// Returns an error for a nil target or requester, or self-compensation.
    pub fn validate(&self) -> Result<()> {
        if self.target.as_uuid().is_nil()
            || self.requested_by.as_uuid().is_nil()
            || self.compensates == Some(self.operation_id)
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
            TransitionResult::Refused(failure) => TransitionResult::Refused(*failure),
            TransitionResult::Uncertain(reason) => TransitionResult::Uncertain(*reason),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum TransitionOutcome {
    #[cbor(n = 0)]
    Applied,
    #[cbor(n = 1)]
    Rejected,
}

/// Historical evidence never grants a new live authorization.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct TransitionExecution {
    #[cbor(n = 0)]
    pub intent: TransitionIntent,
    #[cbor(n = 1)]
    pub executor: DaemonId,
    #[cbor(n = 2)]
    pub actual: ProfileAvailability,
    #[cbor(n = 3)]
    pub outcome: TransitionOutcome,
}

impl Payload for TransitionExecution {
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
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum TransitionStatus {
    #[cbor(n = 0)]
    Unknown,
    #[cbor(n = 1)]
    Interrupted {
        #[cbor(n = 0)]
        intent: TransitionIntent,
        #[cbor(n = 1)]
        executor: DaemonId,
    },
    #[cbor(n = 2)]
    Executed(TransitionExecution),
}

#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum TransitionResult<S = TransitionStatus> {
    #[cbor(n = 0)]
    Reported(S),
    #[cbor(n = 1)]
    Refused(TransitionFailure),
    #[cbor(n = 2)]
    Uncertain(TransitionUncertainty),
}

impl From<std::result::Result<TransitionStatus, TransitionFailure>> for TransitionResult {
    fn from(result: std::result::Result<TransitionStatus, TransitionFailure>) -> Self {
        match result {
            Ok(status) => Self::Reported(status),
            Err(failure) => Self::Refused(failure),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum TransitionUncertainty {
    #[cbor(n = 0)]
    Unanswered,
    #[cbor(n = 1)]
    NoTimeToConfirm,
    #[cbor(n = 2)]
    Unknown,
    #[cbor(n = 3)]
    Interrupted,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum TransitionFailure {
    #[cbor(n = 0)]
    Conflict,
    #[cbor(n = 1)]
    Unauthorized,
    #[cbor(n = 2)]
    InvalidIntent,
    #[cbor(n = 3)]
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
            Self::PersistenceUnavailable => "transition persistence is unavailable",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{refuses, vector, wire_cases};
    use dcbor::TryClone;
    use uuid::Uuid;

    fn intent() -> TransitionIntent {
        TransitionIntent {
            operation_id: TransitionId::generate(),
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

    /// The identifier whose last byte is `n`, as it is encoded.
    fn id(n: u8) -> [u8; 17] {
        let mut wire = [0; 17];
        wire[0] = 0x50;
        wire[16] = n;
        wire
    }

    fn uuid(n: u8) -> Uuid {
        Uuid::from_u128(n.into())
    }

    /// Operation 7 on profile 8, asked by daemon 9, with its encoding.
    fn literal() -> (TransitionIntent, Vec<u8>) {
        let value = TransitionIntent {
            operation_id: TransitionId::new(uuid(7)).unwrap(),
            target: ProfileId::from_uuid(uuid(8)),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::from_uuid(uuid(9)),
            desired: ProfileAvailability::Active,
            compensates: None,
        };
        let wire = [
            &[0xa5, 0][..],
            &id(7),
            &[1],
            &id(8),
            b"\x02\x64work\x03",
            &id(9),
            &[4, 0],
        ]
        .concat();
        (value, wire)
    }

    #[test]
    fn an_intent_is_a_closed_record_whose_operation_is_never_nil() {
        let (mut value, wire) = literal();
        vector(&value, &wire);
        // A compensation names its parent under key 5.
        value.compensates = Some(TransitionId::new(uuid(6)).unwrap());
        let mut compensation = wire.clone();
        compensation[0] = 0xa6;
        compensation.push(5);
        compensation.extend(id(6));
        vector(&value, &compensation);

        let replaced = |at: usize, with: &[u8]| {
            let mut changed = compensation.clone();
            changed.splice(at..at + with.len(), with.iter().copied());
            changed
        };
        // A nil operation, a nil parent, an unlisted availability.
        refuses::<TransitionIntent>(&replaced(2, &id(0)));
        refuses::<TransitionIntent>(&replaced(compensation.len() - 17, &id(0)));
        refuses::<TransitionIntent>(&replaced(compensation.len() - 19, &[2]));
        // An unknown key after the last, and the name's key absent.
        let mut extended = compensation.clone();
        extended[0] = 0xa7;
        extended.extend([6, 0]);
        refuses::<TransitionIntent>(&extended);
        let missing = [&[0xa4, 0][..], &id(7), &[1], &id(8), &[3], &id(9), &[4, 0]].concat();
        refuses::<TransitionIntent>(&missing);

        assert!(TransitionId::new(Uuid::nil()).is_err());
        value.compensates = Some(value.operation_id);
        assert!(value.validate().is_err());
    }

    #[test]
    fn statuses_and_results_bind_numbers_to_their_evidence() {
        let (intent, wire) = literal();
        let execution = TransitionExecution {
            intent: intent.clone(),
            executor: DaemonId::from_uuid(uuid(4)),
            actual: ProfileAvailability::Inactive,
            outcome: TransitionOutcome::Rejected,
        };
        let executed = [&[0xa4, 0][..], &wire, &[1], &id(4), &[2, 1, 3, 1]].concat();
        vector(&execution, &executed);
        let interrupted = [&[0x82, 1, 0xa2, 0][..], &wire, &[1], &id(4)].concat();
        let reported = [&[0x82, 2][..], &executed].concat();
        wire_cases(&[
            (&[0][..], TransitionStatus::Unknown),
            (
                &interrupted[..],
                TransitionStatus::Interrupted {
                    intent,
                    executor: DaemonId::from_uuid(uuid(4)),
                },
            ),
            (&reported[..], TransitionStatus::Executed(execution)),
        ]);
        wire_cases::<TransitionResult>(&[
            (
                &[0x82, 0, 0][..],
                TransitionResult::Reported(TransitionStatus::Unknown),
            ),
            (
                &[0x82, 1, 3],
                TransitionResult::Refused(TransitionFailure::PersistenceUnavailable),
            ),
            (
                &[0x82, 2, 1],
                TransitionResult::Uncertain(TransitionUncertainty::NoTimeToConfirm),
            ),
        ]);
        // No reason is a text, and no failure has number 4.
        refuses::<TransitionResult>(b"\x82\x02\x67private");
        refuses::<TransitionResult>(&[0x82, 1, 4]);
    }

    #[test]
    fn every_closed_choice_has_one_number() {
        use ProfileAvailability as A;
        use TransitionFailure as F;
        use TransitionOutcome as O;
        use TransitionUncertainty as U;
        wire_cases(&[(&[0][..], A::Active), (&[1], A::Inactive)]);
        wire_cases(&[(&[0][..], O::Applied), (&[1], O::Rejected)]);
        wire_cases(&[
            (&[0][..], U::Unanswered),
            (&[1], U::NoTimeToConfirm),
            (&[2], U::Unknown),
            (&[3], U::Interrupted),
        ]);
        wire_cases(&[
            (&[0][..], F::Conflict),
            (&[1], F::Unauthorized),
            (&[2], F::InvalidIntent),
            (&[3], F::PersistenceUnavailable),
        ]);
    }

    #[test]
    fn receipt_refusals_require_the_exact_operation() {
        let intent = intent();
        let refused = |operation_id, failure| Reply::ProfileReceipt {
            operation_id,
            result: super::super::ReceiptResult::Refused(failure),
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
                refused(
                    TransitionId::generate(),
                    TransitionFailure::PersistenceUnavailable,
                ),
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
        let retained = borrowed.try_clone().unwrap();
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
        different.operation_id = TransitionId::generate();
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
    fn uncertainty_is_read_only_by_the_operation_it_answers() {
        let request = intent();
        for reason in [
            TransitionUncertainty::Unanswered,
            TransitionUncertainty::NoTimeToConfirm,
            TransitionUncertainty::Unknown,
            TransitionUncertainty::Interrupted,
        ] {
            let answer = request.answer_uncertain(reason);
            assert_eq!(
                request.status_in(&answer),
                TransitionResult::Uncertain(reason)
            );
            assert_eq!(
                intent().status_in(&answer),
                TransitionResult::Refused(TransitionFailure::Conflict)
            );
        }
    }
}
