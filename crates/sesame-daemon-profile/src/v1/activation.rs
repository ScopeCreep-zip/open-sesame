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

use std::time::Duration;

use sesame_bus::v1::hub::Hub;
use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::writer::{
    AuditRecordSink, AuthenticatedAuditWriter, CheckpointCustody,
};
use sesame_profile::v1::transition::TransitionRecord;
use sesame_types::v1::{
    Daemon, Event, ProfileAvailability, REPLY_TIMEOUT, Reply, SecretsRequest, SecurityLevel,
    TransitionFailure, TransitionIntent, TransitionOutcome, TransitionStatus,
};
use tokio::time::Instant;

/// Ask the secrets daemon `request`, as the hub, within [`REPLY_TIMEOUT`],
/// the wait for it to be in session included.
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
pub(crate) async fn ask(hub: &Hub, request: SecretsRequest) -> Result<Reply, String> {
    let deadline = Instant::now() + REPLY_TIMEOUT;
    if tokio::time::timeout_at(deadline, hub.in_session(Daemon::Secrets))
        .await
        .is_err()
    {
        return Err(format!(
            "{} holds no session with the hub within {REPLY_TIMEOUT:?}; the request is not sent",
            Daemon::Secrets
        ));
    }
    let left = deadline.saturating_duration_since(Instant::now());
    hub.ask(request, SecurityLevel::SecretsOnly, left)
        .await
        .map_err(|error| error.to_string())
}

/// Execute `intent` in the secrets daemon and record it: the intent before
/// anything is asked, then the execution the secrets daemon retains, or
/// that the outcome is unresolved.
///
/// # Errors
///
/// `InvalidIntent` for an intent that does not validate;
/// `PersistenceUnavailable` when a record is not committed (nothing is
/// asked of the secrets daemon after an intent that is not recorded) or
/// the outcome is not known; what the secrets daemon answers otherwise.
pub(crate) async fn execute<W: AuditRecordSink, C: CheckpointCustody>(
    intent: TransitionIntent,
    hub: &Hub,
    audit: &mut AuthenticatedAuditWriter<W, C>,
) -> Result<TransitionStatus, TransitionFailure> {
    intent
        .validate()
        .map_err(|_| TransitionFailure::InvalidIntent)?;
    record(audit, TransitionRecord::Intent(intent.clone()))?;
    let response = match execute_or_lookup(hub, &intent).await {
        Ok(response) => response,
        Err(reason) => {
            record(
                audit,
                TransitionRecord::Unresolved {
                    operation_id: intent.operation_id,
                    reason,
                },
            )?;
            return Err(TransitionFailure::PersistenceUnavailable);
        }
    };
    let status = intent.status_in(&response)?;
    match &status {
        TransitionStatus::Executed(execution) => {
            committed(
                audit,
                AuditAction::ProfileTransitionExecuted {
                    execution: execution.clone(),
                },
            )?;
        }
        TransitionStatus::Unknown | TransitionStatus::Interrupted { .. } => {
            record(
                audit,
                TransitionRecord::Unresolved {
                    operation_id: intent.operation_id,
                    reason: format!("the secrets daemon's status of the operation: {status:?}"),
                },
            )?;
        }
    }
    Ok(status)
}

/// The secrets daemon's answer to the execution of `intent`, or, when none
/// is read, to a lookup of it. The lookup is a request of its own carrying
/// the same operation: an execution answer that arrives late is the
/// execution request's and cannot answer it.
async fn execute_or_lookup(hub: &Hub, intent: &TransitionIntent) -> Result<Reply, String> {
    match ask(
        hub,
        SecretsRequest::TransitionExecute {
            intent: intent.clone(),
        },
    )
    .await
    {
        Ok(response) => Ok(response),
        Err(execution_error) => ask(
            hub,
            SecretsRequest::TransitionExecutionLookup {
                intent: intent.clone(),
            },
        )
        .await
        .map_err(|lookup_error| {
            format!(
                "the execution is not answered ({execution_error}) and neither is its lookup \
                 ({lookup_error})"
            )
        }),
    }
}

fn record<W: AuditRecordSink, C: CheckpointCustody>(
    audit: &mut AuthenticatedAuditWriter<W, C>,
    record: TransitionRecord,
) -> Result<(), TransitionFailure> {
    committed(audit, AuditAction::ProfileTransition { record })
}

/// Commit `action` and reconcile its checkpoint. A record that is not
/// committed is logged with why and is `PersistenceUnavailable`.
fn committed<W: AuditRecordSink, C: CheckpointCustody>(
    audit: &mut AuthenticatedAuditWriter<W, C>,
    action: AuditAction,
) -> Result<(), TransitionFailure> {
    audit.append_and_reconcile(action).map(drop).map_err(|error| {
        tracing::error!(%error, "a profile transition record is not committed to the audit log");
        TransitionFailure::PersistenceUnavailable
    })
}

/// The announcement that `intent`'s execution begins.
pub(crate) fn begun(intent: &TransitionIntent) -> Event {
    match intent.desired {
        ProfileAvailability::Active => Event::ProfileActivationBegun {
            target: intent.target,
            trigger: format!("explicit activation of {}", intent.profile),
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
    result: &Result<TransitionStatus, TransitionFailure>,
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
        Ok(TransitionStatus::Executed(_)) => "the secrets daemon rejected the transition",
        Ok(TransitionStatus::Interrupted { .. }) => {
            "the transition was interrupted in the secrets daemon"
        }
        Ok(TransitionStatus::Unknown) => "the secrets daemon holds no record of the transition",
        Err(TransitionFailure::Conflict) => {
            "the secrets daemon's answer is of another operation or contradicts the intent"
        }
        Err(TransitionFailure::Unauthorized) => "the transition is not authorized",
        Err(TransitionFailure::InvalidIntent) => "the intent is not valid",
        Err(TransitionFailure::PersistenceUnavailable) => {
            "the transition's outcome is not known or not recorded"
        }
    }
    .to_owned();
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
            operation_id: uuid::Uuid::from_u128(1),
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
        let ends: [Result<TransitionStatus, TransitionFailure>; 7] = [
            Ok(executed(&activate, TransitionOutcome::Rejected)),
            Ok(TransitionStatus::Interrupted {
                intent: activate.clone(),
                executor: DaemonId::from_uuid(uuid::Uuid::from_u128(3)),
            }),
            Ok(TransitionStatus::Unknown),
            Err(TransitionFailure::Conflict),
            Err(TransitionFailure::Unauthorized),
            Err(TransitionFailure::InvalidIntent),
            Err(TransitionFailure::PersistenceUnavailable),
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
            Event::ProfileActivationBegun { trigger, .. } if trigger.contains("work")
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
}
