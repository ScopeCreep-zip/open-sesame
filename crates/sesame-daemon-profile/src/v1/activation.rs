//! Profile transitions, intent first.
//!
//! A transition changes one thing: whether the secrets daemon serves a
//! profile's vault. The hub records the intent in the audit log, asks the
//! secrets daemon to execute it, and records what the secrets daemon
//! retains of the execution. An execution whose answer does not arrive is
//! looked up by a request of its own; one whose outcome is still not known
//! is recorded as unresolved. No inverse is ever sent for an outcome that
//! is not known: it could undo a transition that did not happen.

#[cfg(test)]
mod persistence_tests;

use std::ops::Deref;
use std::time::Duration;

use dcbor::TryClone;
use sesame_bus::v1::hub::Hub;
use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::provisioned::{AuditIo, ExchangeClock};
use sesame_profile::v1::audit::writer::{
    AuditRecordSink, AuthenticatedAuditWriter, CheckpointCustody,
};
use sesame_profile::v1::transition::TransitionRecord;
use sesame_types::v1::exact::Held;
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::{
    Daemon, Event, ProfileAvailability, ProfileFailure, REPLY_TIMEOUT, Reply, SecretsRequest,
    SecurityLevel, TransitionFailure, TransitionId, TransitionIntent, TransitionOutcome,
    TransitionResult, TransitionStatus, TransitionUncertainty,
};
use tokio::time::Instant;

/// Ask the secrets daemon `request`, as the hub, within [`REPLY_TIMEOUT`]
/// ([`ask_by`]).
///
/// # Errors
///
/// As [`ask_by`].
pub(crate) async fn ask(hub: &Hub, request: SecretsRequest) -> Result<Held<Reply>, String> {
    ask_by(hub, request, Instant::now() + REPLY_TIMEOUT).await
}

/// Ask the secrets daemon `request`, as the hub, by `deadline`, the wait
/// for it to be in session included.
///
/// The reply is the secrets daemon's and no other end's: the hub asks the
/// session admitted under that daemon's registered key. The request is
/// asked once and moved to its asking: a secrets daemon not in session
/// (after a restart it is absent until it has dialled again) is waited for
/// until its admission (`Hub::in_session`) before the request is sent,
/// never by sending a copy of it again.
///
/// # Errors
///
/// Why no reply was read: the secrets daemon took no session within the
/// time, in which case nothing was sent, or what the asking says, in which
/// case whether the request was acted on is not known.
pub(crate) async fn ask_by(
    hub: &Hub,
    request: SecretsRequest,
    deadline: Instant,
) -> Result<Held<Reply>, String> {
    let waited = deadline.saturating_duration_since(Instant::now());
    if tokio::time::timeout_at(deadline, hub.in_session(Daemon::Secrets))
        .await
        .is_err()
    {
        return Err(format!(
            "{} holds no session with the hub within {waited:?}; the request is not sent",
            Daemon::Secrets
        ));
    }
    let left = deadline.saturating_duration_since(Instant::now());
    hub.ask(request, SecurityLevel::SecretsOnly, left)
        .await
        .map_err(|error| error.to_string())
}

#[derive(Debug)]
pub(crate) enum Outcome {
    Refused(TransitionFailure),
    Uncertain(TransitionUncertainty),
    Storage(std::collections::TryReserveError),
}

impl From<TransitionFailure> for Outcome {
    fn from(value: TransitionFailure) -> Self {
        Self::Refused(value)
    }
}

impl From<std::collections::TryReserveError> for Outcome {
    fn from(error: std::collections::TryReserveError) -> Self {
        Self::Storage(error)
    }
}

/// Execute `intent` in the secrets daemon and record it: the intent before
/// anything is asked, then the execution the secrets daemon retains, or
/// that the outcome is unresolved.
///
/// # Errors
///
/// `InvalidIntent` for an intent that does not validate;
/// `PersistenceUnavailable` when a record is not committed (nothing is
/// asked of the secrets daemon after an intent that is not recorded).
/// An unanswered exchange leaves uncertainty, distinct from a refused write.
pub(crate) async fn execute<I: ExchangeClock, W: AuditRecordSink, C: CheckpointCustody<I>>(
    io: &I,
    intent: &TransitionIntent,
    hub: &Hub,
    audit: &mut AuthenticatedAuditWriter<W, C>,
) -> Result<TransitionStatus, Outcome> {
    intent
        .validate()
        .map_err(|_| TransitionFailure::InvalidIntent)?;
    record(io, audit, TransitionRecord::Intent(intent.try_clone()?)).await?;
    let result = execute_or_lookup(intent, io.expires(), async |request, deadline| {
        ask_by(hub, request, deadline).await
    })
    .await;
    if let Some(action) = evidence(intent.operation_id, &result)? {
        committed(io, audit, action).await?;
    }
    result
}

fn evidence(
    operation_id: TransitionId,
    result: &Result<TransitionStatus, Outcome>,
) -> Result<Option<AuditAction>, std::collections::TryReserveError> {
    let reason = match result {
        Ok(TransitionStatus::Executed(execution)) => {
            return Ok(Some(AuditAction::ProfileTransitionExecuted {
                execution: execution.try_clone()?,
            }));
        }
        Ok(TransitionStatus::Unknown) => TransitionUncertainty::Unknown,
        Ok(TransitionStatus::Interrupted { .. }) => TransitionUncertainty::Interrupted,
        Err(Outcome::Uncertain(reason)) => *reason,
        Err(Outcome::Refused(_) | Outcome::Storage(_)) => return Ok(None),
    };
    Ok(Some(AuditAction::ProfileTransition {
        record: TransitionRecord::Unresolved {
            operation_id,
            reason,
        },
    }))
}

/// The secrets daemon's answer to the execution of `intent`, or, when none
/// is read, to a lookup of it. The lookup is a request of its own carrying
/// the same operation: an execution answer that arrives late is the
/// execution request's and cannot answer it.
async fn execute_or_lookup<R>(
    intent: &TransitionIntent,
    deadline: Instant,
    mut exchange: impl AsyncFnMut(SecretsRequest, Instant) -> Result<R, String>,
) -> Result<TransitionStatus, Outcome>
where
    R: Deref<Target = Reply>,
{
    // Reserve the last reply window for retained evidence. A late answer
    // never authorizes a second execution.
    let execution = deadline
        .checked_sub(REPLY_TIMEOUT)
        .unwrap_or_else(Instant::now);
    if execution <= Instant::now() {
        return Err(Outcome::Uncertain(TransitionUncertainty::NoTimeToConfirm));
    }
    // Reserve the lookup before the mutation can be sent.
    let request = SecretsRequest::TransitionExecute {
        intent: intent.try_clone()?,
    };
    let lookup = SecretsRequest::TransitionExecutionLookup {
        intent: intent.try_clone()?,
    };
    let response = match exchange(request, execution).await {
        Ok(response) => Some(response),
        Err(_) => exchange(lookup, deadline).await.ok(),
    };
    lookup_status(intent, response.as_deref())
}

pub(crate) fn lookup_status(
    intent: &TransitionIntent,
    response: Option<&Reply>,
) -> Result<TransitionStatus, Outcome> {
    let response = response.ok_or(Outcome::Uncertain(TransitionUncertainty::Unanswered))?;
    match intent.status_in(response) {
        TransitionResult::Reported(status) => Ok(status.try_clone()?),
        TransitionResult::Refused(failure) => Err(Outcome::Refused(failure)),
        TransitionResult::Uncertain(reason) => Err(Outcome::Uncertain(reason)),
    }
}

async fn record<I: AuditIo, W: AuditRecordSink, C: CheckpointCustody<I>>(
    io: &I,
    audit: &mut AuthenticatedAuditWriter<W, C>,
    record: TransitionRecord,
) -> Result<(), TransitionFailure> {
    committed(io, audit, AuditAction::ProfileTransition { record }).await
}

/// Commit `action` and reconcile its checkpoint. A record that is not
/// committed is logged with why and is `PersistenceUnavailable`.
async fn committed<I: AuditIo, W: AuditRecordSink, C: CheckpointCustody<I>>(
    io: &I,
    audit: &mut AuthenticatedAuditWriter<W, C>,
    action: AuditAction,
) -> Result<(), TransitionFailure> {
    audit.append_and_reconcile(io, action).await.map(drop).map_err(|error| {
        tracing::error!(%error, "a profile transition record is not committed to the audit log");
        TransitionFailure::PersistenceUnavailable
    })
}

/// The announcement that `intent`'s execution begins.
pub(crate) fn begun(intent: &TransitionIntent) -> Event {
    match intent.desired {
        ProfileAvailability::Active => Event::ProfileActivationBegun {
            target: intent.target,
            trigger: Identifier::new(format!("explicit activation of {}", intent.profile))
                .expect("a profile's name holds no control character"),
        },
        ProfileAvailability::Inactive => Event::ProfileDeactivationBegun {
            target: intent.target,
        },
    }
}

/// The announcement of how `intent`'s execution ended, `elapsed` after it
/// began: completed when the secrets daemon applied it, failed with the
/// reason otherwise.
pub(crate) fn ended(
    intent: &TransitionIntent,
    result: &Result<TransitionStatus, Outcome>,
    elapsed: Duration,
) -> Event {
    let target = intent.target;
    let reason = match result {
        Ok(TransitionStatus::Executed(execution))
            if execution.outcome == TransitionOutcome::Applied =>
        {
            let duration_ms = millis(elapsed);
            return match intent.desired {
                ProfileAvailability::Active => Event::ProfileActivated {
                    target,
                    duration_ms,
                },
                ProfileAvailability::Inactive => Event::ProfileDeactivated {
                    target,
                    duration_ms,
                },
            };
        }
        Ok(TransitionStatus::Executed(_)) => ProfileFailure::Rejected,
        Ok(TransitionStatus::Interrupted { .. }) => {
            ProfileFailure::Uncertain(TransitionUncertainty::Interrupted)
        }
        Ok(TransitionStatus::Unknown) => ProfileFailure::Uncertain(TransitionUncertainty::Unknown),
        Err(Outcome::Uncertain(reason)) => ProfileFailure::Uncertain(*reason),
        Err(Outcome::Storage(_)) => ProfileFailure::Storage,
        Err(Outcome::Refused(failure)) => ProfileFailure::Refused(*failure),
    };
    match intent.desired {
        ProfileAvailability::Active => Event::ProfileActivationFailed { target, reason },
        ProfileAvailability::Inactive => Event::ProfileDeactivationFailed { target, reason },
    }
}

/// `elapsed` in whole milliseconds, saturating at `u32::MAX` (the event's
/// field is `u32`; a transition is bounded by [`REPLY_TIMEOUT`]).
fn millis(elapsed: Duration) -> u32 {
    u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use sesame_types::v1::{DaemonId, ProfileId, TransitionExecution, TrustProfileName};

    use super::*;

    fn intent(desired: ProfileAvailability) -> TransitionIntent {
        TransitionIntent {
            operation_id: TransitionId::new(uuid::Uuid::from_u128(1)).unwrap(),
            target: ProfileId::from_uuid(uuid::Uuid::from_u128(7)),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::from_uuid(uuid::Uuid::from_u128(2)),
            desired,
            compensates: None,
        }
    }

    fn executed(intent: &TransitionIntent, outcome: TransitionOutcome) -> TransitionStatus {
        TransitionStatus::Executed(TransitionExecution {
            intent: intent.clone(),
            executor: DaemonId::from_uuid(uuid::Uuid::from_u128(3)),
            actual: intent.desired,
            outcome,
        })
    }

    #[test]
    fn an_applied_transition_is_announced_completed_in_its_own_direction() {
        let elapsed = Duration::from_millis(42);
        let activate = intent(ProfileAvailability::Active);
        assert!(matches!(
            ended(&activate, &Ok(executed(&activate, TransitionOutcome::Applied)), elapsed),
            Event::ProfileActivated { duration_ms: 42, target } if target == activate.target
        ));
        let deactivate = intent(ProfileAvailability::Inactive);
        assert!(matches!(
            ended(
                &deactivate,
                &Ok(executed(&deactivate, TransitionOutcome::Applied)),
                elapsed
            ),
            Event::ProfileDeactivated {
                duration_ms: 42,
                ..
            }
        ));
    }

    #[test]
    fn every_other_end_is_announced_failed_in_its_own_direction_with_its_reason() {
        let activate = intent(ProfileAvailability::Active);
        let deactivate = intent(ProfileAvailability::Inactive);
        let ends = [
            Ok(executed(&activate, TransitionOutcome::Rejected)),
            Ok(TransitionStatus::Interrupted {
                intent: activate.clone(),
                executor: DaemonId::from_uuid(uuid::Uuid::from_u128(3)),
            }),
            Ok(TransitionStatus::Unknown),
            Err(TransitionFailure::Conflict.into()),
            Err(TransitionFailure::Unauthorized.into()),
            Err(TransitionFailure::InvalidIntent.into()),
            Err(TransitionFailure::PersistenceUnavailable.into()),
            Err(Outcome::Uncertain(TransitionUncertainty::Unanswered)),
            Err(Outcome::Uncertain(TransitionUncertainty::NoTimeToConfirm)),
            Err(Outcome::Storage(
                Vec::<u8>::new().try_reserve(usize::MAX).unwrap_err(),
            )),
        ];
        let mut reasons = std::collections::HashSet::new();
        for end in &ends {
            let Event::ProfileActivationFailed { reason, .. } =
                ended(&activate, end, Duration::ZERO)
            else {
                panic!("an activation that ended {end:?} is not announced failed");
            };
            assert!(matches!(
                ended(&deactivate, end, Duration::ZERO),
                Event::ProfileDeactivationFailed { reason: same, .. } if same == reason
            ));
            reasons.insert(reason);
        }
        assert_eq!(
            reasons.len(),
            ends.len(),
            "each end states a reason of its own"
        );
    }

    #[test]
    fn a_beginning_is_announced_in_its_own_direction() {
        assert!(matches!(
            begun(&intent(ProfileAvailability::Active)),
            Event::ProfileActivationBegun { trigger, .. }
                if trigger.as_str() == "explicit activation of work"
        ));
        assert!(matches!(
            begun(&intent(ProfileAvailability::Inactive)),
            Event::ProfileDeactivationBegun { .. }
        ));
    }

    #[test]
    fn durations_saturate() {
        assert_eq!(millis(Duration::from_millis(42)), 42);
        assert_eq!(millis(Duration::from_secs(u64::MAX)), u32::MAX);
    }

    #[tokio::test]
    async fn lost_execution_reserves_a_lookup_window_without_replaying() {
        let request = intent(ProfileAvailability::Active);
        let end = Instant::now() + sesame_types::v1::TRANSITION_REPLY_TIMEOUT;
        let mut calls = 0;
        let result = execute_or_lookup(&request, end, async |message, expires| {
            calls += 1;
            match (calls, message) {
                (1, SecretsRequest::TransitionExecute { intent }) => {
                    assert_eq!(intent, request);
                    assert_eq!(expires + REPLY_TIMEOUT, end);
                    Err("lost".into())
                }
                (2, SecretsRequest::TransitionExecutionLookup { intent }) => {
                    assert_eq!(intent, request);
                    assert_eq!(expires, end);
                    Ok(Box::new(intent.answer(Ok(TransitionStatus::Unknown))))
                }
                _ => panic!("unexpected execution or lookup"),
            }
        })
        .await;
        assert!(matches!(result, Ok(TransitionStatus::Unknown)));
        assert_eq!(calls, 2);
        let expired = execute_or_lookup::<Box<Reply>>(&request, Instant::now(), async |_, _| {
            panic!("expired caller submitted an execution")
        })
        .await;
        let lost = execute_or_lookup::<Box<Reply>>(&request, end, async |_, _| {
            calls += 1;
            Err("lost".into())
        })
        .await;
        assert_eq!(calls, 4);
        let interrupted = Ok(TransitionStatus::Interrupted {
            intent: request.clone(),
            executor: DaemonId::new(),
        });
        for (observed, expected) in [
            (expired, TransitionUncertainty::NoTimeToConfirm),
            (lost, TransitionUncertainty::Unanswered),
            (result, TransitionUncertainty::Unknown),
            (interrupted, TransitionUncertainty::Interrupted),
        ] {
            assert!(matches!(evidence(request.operation_id, &observed).unwrap(),
                Some(AuditAction::ProfileTransition {
                    record: TransitionRecord::Unresolved { operation_id, reason },
                }) if operation_id == request.operation_id && reason == expected
            ));
        }
    }
}
