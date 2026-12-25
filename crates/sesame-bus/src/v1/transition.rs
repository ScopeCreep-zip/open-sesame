//! A profile transition as an asker of the hub has it: the intent stated
//! for this end, asked once, looked up by its own request when no answer
//! is read, and the hub's answer held to the intent.
//!
//! The hub binds an intent to the key its asker's session authenticated
//! (`requested_by`) and to this installation's identity of the profile
//! (`target`); both are taken here from the hub and from the session, never
//! from what a caller states.

use sesame_types::v1::{
    HubRequest, ProfileAvailability, Reply, Request, SecurityLevel, TRANSITION_REPLY_TIMEOUT,
    TransitionExecution, TransitionFailure, TransitionIntent, TransitionOutcome, TransitionResult,
    TransitionStatus, TransitionUncertainty, TrustProfileName,
};
use uuid::Uuid;

use super::dialler::{AskError, Dialler};

/// Why the requester cannot report an applied transition. Ask failures are boxed: they
/// are each several times the size of every other variant, and the error
/// is returned on every path.
#[derive(Debug, thiserror::Error)]
pub enum TransitionError {
    #[error("operation {operation_id}: {reason}")]
    Uncertain {
        operation_id: Uuid,
        reason: TransitionUncertainty,
    },
    #[error("operation {operation_id}: transition storage unavailable")]
    Storage {
        operation_id: Uuid,
        #[source]
        source: std::collections::TryReserveError,
    },
    /// The hub's profile list is not read, so no intent is stated.
    #[error("the hub's profile list is not read ({0}); no transition is asked")]
    Inventory(Box<AskError>),
    /// The hub answers the profile list with another reply.
    #[error("the hub answers the profile list with {0}; no transition is asked")]
    NotAnInventory(&'static str),
    /// The profile is not one the hub lists.
    #[error(
        "profile {0} is not configured; add it to the configuration or name a configured profile"
    )]
    NotConfigured(TrustProfileName),
    /// Neither the transition nor its lookup is answered: whether it was
    /// executed is not known.
    #[error(
        "operation {operation_id}: the transition is not answered ({execution}) and neither is \
         its lookup ({lookup}); whether it is executed is not known"
    )]
    Unresolved {
        operation_id: Uuid,
        execution: Box<AskError>,
        lookup: Box<AskError>,
    },
    /// The hub refuses the transition, or its answer does not hold to the
    /// intent.
    #[error("operation {operation_id}: {failure}")]
    Failed {
        operation_id: Uuid,
        failure: TransitionFailure,
    },
    /// The secrets daemon executed the transition and rejected it.
    #[error(
        "operation {operation_id} is executed and rejected: profile {profile} stays {}",
        match actual {
            ProfileAvailability::Active => "active",
            ProfileAvailability::Inactive => "inactive",
        }
    )]
    Rejected {
        operation_id: Uuid,
        profile: TrustProfileName,
        actual: ProfileAvailability,
    },
    /// The transition began in the secrets daemon and its end is not
    /// recorded.
    #[error("operation {operation_id} is interrupted; its execution is unresolved")]
    Interrupted { operation_id: Uuid },
    /// The hub retains no admission of the transition.
    #[error("operation {operation_id} has no retained admission")]
    Unknown { operation_id: Uuid },
}

impl TransitionError {
    /// The requester has no final execution evidence after its permitted lookup.
    #[must_use]
    pub const fn is_unconfirmed(&self) -> bool {
        match self {
            Self::Uncertain { .. }
            | Self::Unresolved { .. }
            | Self::Interrupted { .. }
            | Self::Unknown { .. } => true,
            Self::Inventory(_)
            | Self::NotAnInventory(_)
            | Self::NotConfigured(_)
            | Self::Storage { .. }
            | Self::Failed { .. }
            | Self::Rejected { .. } => false,
        }
    }
}

/// The intent to bring `profile` to `desired`, asked by this end: a new
/// operation, the profile's identity as the hub lists it, and this end's
/// id as its session's key makes it.
///
/// # Errors
///
/// [`TransitionError::Inventory`], [`TransitionError::NotAnInventory`],
/// [`TransitionError::NotConfigured`].
pub async fn intent(
    client: &Dialler,
    profile: TrustProfileName,
    desired: ProfileAvailability,
) -> Result<TransitionIntent, TransitionError> {
    let listed = client
        .ask(
            &HubRequest::ProfileList.into(),
            SecurityLevel::Open,
            sesame_types::v1::REPLY_TIMEOUT,
        )
        .await
        .map_err(|error| TransitionError::Inventory(Box::new(error)))?;
    let Reply::ProfileList { profiles } = listed else {
        return Err(TransitionError::NotAnInventory(listed.name()));
    };
    let Some(target) = profiles
        .iter()
        .find(|entry| entry.name == profile)
        .map(|entry| entry.id)
    else {
        return Err(TransitionError::NotConfigured(profile));
    };
    Ok(TransitionIntent {
        operation_id: Uuid::new_v4(),
        target,
        profile,
        requested_by: client.daemon_id(),
        desired,
        compensates: None,
    })
}

/// Ask the hub to execute `intent`; on uncertainty or a lost answer, look the same
/// operation up by a request of its own (an answer that arrives late is
/// the execution request's and answers no later request). The applied
/// execution, held to `intent`.
///
/// # Errors
///
/// [`TransitionError::Unresolved`] when neither request is answered,
/// [`TransitionError::Uncertain`] when a reported uncertainty persists; every
/// other variant but those of [`intent`] for an answer that is not an
/// applied execution of `intent`.
pub async fn execute(
    client: &Dialler,
    intent: &TransitionIntent,
) -> Result<TransitionExecution, TransitionError> {
    execute_once(intent, |request| ask(client, request)).await
}

// The exchange future borrows the dialler for the caller's lifetime. It
// must not borrow the callback's temporary mutable receiver across a yield.
async fn execute_once<F>(
    intent: &TransitionIntent,
    mut exchange: impl FnMut(HubRequest) -> F + Send,
) -> Result<TransitionExecution, TransitionError>
where
    F: Future<Output = Result<Reply, AskError>> + Send,
{
    let operation_id = intent.operation_id;
    // Reserve the one permitted lookup before the execution can be delivered.
    let retain = || {
        TransitionIntent::try_from(intent).map_err(|source| TransitionError::Storage {
            operation_id,
            source,
        })
    };
    let request = HubRequest::ProfileTransition { intent: retain()? };
    let lookup = HubRequest::ProfileTransitionLookup { intent: retain()? };
    let reply = match exchange(request).await {
        Ok(reply) => match applied(intent, &reply) {
            Err(uncertain @ TransitionError::Uncertain { .. }) => {
                exchange(lookup).await.map_err(|_| uncertain)?
            }
            outcome => return outcome,
        },
        Err(execution) => {
            tracing::warn!(%execution, %operation_id, profile = %intent.profile, "the transition is not answered; its operation is looked up");
            exchange(lookup)
                .await
                .map_err(|lookup| TransitionError::Unresolved {
                    operation_id,
                    execution: Box::new(execution),
                    lookup: Box::new(lookup),
                })?
        }
    };
    applied(intent, &reply)
}

async fn ask(client: &Dialler, request: HubRequest) -> Result<Reply, AskError> {
    client
        .ask(
            &Request::from(request),
            SecurityLevel::Open,
            TRANSITION_REPLY_TIMEOUT,
        )
        .await
}

/// `reply` read as `intent`'s status: the execution when it is applied.
fn applied(
    intent: &TransitionIntent,
    reply: &Reply,
) -> Result<TransitionExecution, TransitionError> {
    let operation_id = intent.operation_id;
    match intent.status_in(reply) {
        TransitionResult::Reported(TransitionStatus::Executed(execution)) => {
            match execution.outcome {
                TransitionOutcome::Applied => {
                    TransitionExecution::try_from(execution).map_err(|source| {
                        TransitionError::Storage {
                            operation_id,
                            source,
                        }
                    })
                }
                TransitionOutcome::Rejected => Err(TransitionError::Rejected {
                    operation_id,
                    profile: TrustProfileName::try_from(&intent.profile).map_err(|source| {
                        TransitionError::Storage {
                            operation_id,
                            source,
                        }
                    })?,
                    actual: execution.actual,
                }),
            }
        }
        TransitionResult::Reported(TransitionStatus::Interrupted { .. }) => {
            Err(TransitionError::Interrupted { operation_id })
        }
        TransitionResult::Reported(TransitionStatus::Unknown) => {
            Err(TransitionError::Unknown { operation_id })
        }
        TransitionResult::Uncertain(reason) => Err(TransitionError::Uncertain {
            operation_id,
            reason,
        }),
        TransitionResult::Refused(failure) => Err(TransitionError::Failed {
            operation_id,
            failure,
        }),
    }
}

#[cfg(test)]
mod tests {
    use sesame_types::v1::{DaemonId, ProfileId};

    use super::*;

    const _: fn(&Dialler, &TransitionIntent) = |client, intent| {
        fn require_send(_: impl Future + Send) {}
        require_send(execute(client, intent));
    };

    fn intent() -> TransitionIntent {
        TransitionIntent {
            operation_id: Uuid::new_v4(),
            target: ProfileId::new(),
            profile: TrustProfileName::try_from("work").expect("a profile name"),
            requested_by: DaemonId::new(),
            desired: ProfileAvailability::Active,
            compensates: None,
        }
    }

    fn answered(
        intent: &TransitionIntent,
        result: Result<TransitionStatus, TransitionFailure>,
    ) -> Reply {
        intent.answer(result)
    }

    fn executed(
        intent: &TransitionIntent,
        outcome: TransitionOutcome,
        actual: ProfileAvailability,
    ) -> TransitionStatus {
        TransitionStatus::Executed(TransitionExecution {
            intent: intent.clone(),
            executor: DaemonId::new(),
            actual,
            outcome,
        })
    }

    #[test]
    fn an_applied_execution_of_the_intent_is_the_result() {
        let intent = intent();
        let reply = answered(
            &intent,
            Ok(executed(
                &intent,
                TransitionOutcome::Applied,
                ProfileAvailability::Active,
            )),
        );
        let execution = applied(&intent, &reply).expect("an applied execution");
        assert_eq!(execution.intent, intent);
    }

    #[tokio::test]
    async fn an_uncertain_answer_permits_only_one_correlated_lookup() {
        let request = intent();
        for confirmed in [false, true] {
            let mut calls = 0;
            let result = execute_once(&request, |message| {
                calls += 1;
                std::future::ready(match (calls, message) {
                    (1, HubRequest::ProfileTransition { intent }) => {
                        assert_eq!(intent, request);
                        Ok(intent.answer_uncertain(TransitionUncertainty::Unanswered))
                    }
                    (2, HubRequest::ProfileTransitionLookup { intent }) => {
                        assert_eq!(intent, request);
                        if confirmed {
                            Ok(intent.answer(Ok(executed(
                                &intent,
                                TransitionOutcome::Applied,
                                intent.desired,
                            ))))
                        } else {
                            Ok(intent.answer_uncertain(TransitionUncertainty::NoTimeToConfirm))
                        }
                    }
                    _ => panic!("unexpected execution or lookup"),
                })
            })
            .await;
            assert_eq!(calls, 2);
            if confirmed {
                assert_eq!(result.unwrap().intent, request);
            } else {
                assert!(matches!(result, Err(TransitionError::Uncertain {
                    operation_id, reason: TransitionUncertainty::NoTimeToConfirm
                }) if operation_id == request.operation_id));
            }
        }
    }

    #[test]
    fn cancelling_a_pending_lookup_cannot_repeat_execution() {
        use std::task::{Context, Waker};

        let request = intent();
        let mut calls = 0;
        {
            let mut operation = std::pin::pin!(execute_once(&request, |message| {
                calls += 1;
                let number = calls;
                let expected = &request;
                async move {
                    match (number, message) {
                        (1, HubRequest::ProfileTransition { intent }) => {
                            assert_eq!(&intent, expected);
                            Err(AskError::Unanswered)
                        }
                        (2, HubRequest::ProfileTransitionLookup { intent }) => {
                            assert_eq!(&intent, expected);
                            std::future::pending().await
                        }
                        _ => panic!("unexpected execution or lookup"),
                    }
                }
            }));
            let mut context = Context::from_waker(Waker::noop());
            for _ in 0..2 {
                assert!(operation.as_mut().poll(&mut context).is_pending());
            }
        }
        assert_eq!(calls, 2);
    }

    #[tokio::test]
    async fn a_lost_lookup_preserves_the_correlated_reason() {
        let request = intent();
        let mut calls = 0;
        let error = execute_once(&request, |message| {
            calls += 1;
            std::future::ready(match (calls, message) {
                (1, HubRequest::ProfileTransition { intent }) => {
                    Ok(intent.answer_uncertain(TransitionUncertainty::Interrupted))
                }
                (2, HubRequest::ProfileTransitionLookup { intent }) => {
                    assert_eq!(intent, request);
                    Err(AskError::Unanswered)
                }
                _ => panic!("unexpected execution or lookup"),
            })
        })
        .await
        .unwrap_err();
        assert_eq!(calls, 2);
        assert!(error.is_unconfirmed());
        assert!(matches!(
            error,
            TransitionError::Uncertain {
                operation_id,
                reason: TransitionUncertainty::Interrupted
            } if operation_id == request.operation_id
        ));
    }

    #[tokio::test]
    async fn a_refusal_or_uncertainty_for_another_operation_never_triggers_lookup() {
        let request = intent();
        for (reply, expected) in [
            (
                request.answer(Err(TransitionFailure::PersistenceUnavailable)),
                TransitionFailure::PersistenceUnavailable,
            ),
            (
                intent().answer_uncertain(TransitionUncertainty::Unanswered),
                TransitionFailure::Conflict,
            ),
        ] {
            let mut answer = Some(reply);
            let error = execute_once(&request, |message| {
                assert!(matches!(message, HubRequest::ProfileTransition { .. }));
                std::future::ready(Ok(answer.take().expect("execution must not be replayed")))
            })
            .await
            .unwrap_err();
            assert!(!error.is_unconfirmed());
            assert!(matches!(
                error,
                TransitionError::Failed { operation_id, failure }
                    if operation_id == request.operation_id && failure == expected
            ));
        }
    }

    #[test]
    fn every_other_answer_is_an_error_naming_the_operation() {
        let intent = intent();
        let operation = intent.operation_id.to_string();
        let answers = [
            answered(
                &intent,
                Ok(executed(
                    &intent,
                    TransitionOutcome::Rejected,
                    ProfileAvailability::Inactive,
                )),
            ),
            answered(
                &intent,
                Ok(TransitionStatus::Interrupted {
                    intent: intent.clone(),
                    executor: DaemonId::new(),
                }),
            ),
            answered(&intent, Ok(TransitionStatus::Unknown)),
            answered(&intent, Err(TransitionFailure::Unauthorized)),
            Reply::WmActivateOverlay,
        ];
        for reply in &answers {
            let error = applied(&intent, reply).expect_err("not an applied execution");
            assert!(
                error.to_string().contains(&operation),
                "{error} does not name its operation"
            );
        }
        assert_eq!(
            applied(&intent, &answers[0]).unwrap_err().to_string(),
            format!("operation {operation} is executed and rejected: profile work stays inactive")
        );
    }

    #[test]
    fn an_execution_of_another_intent_is_a_conflict() {
        let intent = intent();
        let mut other = intent.clone();
        other.requested_by = DaemonId::new();
        let reply = answered(
            &intent,
            Ok(executed(
                &other,
                TransitionOutcome::Applied,
                ProfileAvailability::Active,
            )),
        );
        assert!(matches!(
            applied(&intent, &reply),
            Err(TransitionError::Failed {
                failure: TransitionFailure::Conflict,
                ..
            })
        ));
    }
}
