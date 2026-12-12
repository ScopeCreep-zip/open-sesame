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
    TransitionExecution, TransitionFailure, TransitionIntent, TransitionOutcome, TransitionStatus,
    TrustProfileName,
};
use uuid::Uuid;

use super::dialler::{AskError, Dialler};

/// Why a transition did not end applied. The ask failures are boxed: they
/// are each several times the size of every other variant, and the error
/// is returned on every path.
#[derive(Debug, thiserror::Error)]
pub enum TransitionError {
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
    #[error("operation {operation_id}: {failure:?}")]
    Failed {
        operation_id: Uuid,
        failure: TransitionFailure,
    },
    /// The secrets daemon executed the transition and rejected it.
    #[error(
        "operation {operation_id} is executed and rejected: profile {profile} stays {actual:?}"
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

/// Ask the hub to execute `intent`; when no answer is read, look the same
/// operation up by a request of its own (an answer that arrives late is
/// the execution request's and answers no later request). The applied
/// execution, held to `intent`.
///
/// # Errors
///
/// [`TransitionError::Unresolved`] when neither request is answered; every
/// other variant but those of [`intent`] for an answer that is not an
/// applied execution of `intent`.
pub async fn execute(
    client: &Dialler,
    intent: &TransitionIntent,
) -> Result<TransitionExecution, TransitionError> {
    let operation_id = intent.operation_id;
    let reply = match ask(
        client,
        HubRequest::ProfileTransition {
            intent: intent.clone(),
        },
    )
    .await
    {
        Ok(reply) => reply,
        Err(execution) => {
            tracing::warn!(%execution, %operation_id, profile = %intent.profile, "the transition is not answered; its operation is looked up");
            ask(
                client,
                HubRequest::ProfileTransitionLookup {
                    intent: intent.clone(),
                },
            )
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
        Ok(TransitionStatus::Executed(execution)) => match execution.outcome {
            TransitionOutcome::Applied => Ok(execution),
            TransitionOutcome::Rejected => Err(TransitionError::Rejected {
                operation_id,
                profile: intent.profile.clone(),
                actual: execution.actual,
            }),
        },
        Ok(TransitionStatus::Interrupted { .. }) => {
            Err(TransitionError::Interrupted { operation_id })
        }
        Ok(TransitionStatus::Unknown) => Err(TransitionError::Unknown { operation_id }),
        Err(failure) => Err(TransitionError::Failed {
            operation_id,
            failure,
        }),
    }
}

#[cfg(test)]
mod tests {
    use sesame_types::v1::{DaemonId, ProfileId};

    use super::*;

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
        Reply::ProfileTransition {
            operation_id: intent.operation_id,
            result,
        }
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
