use sesame_profile::v1::AuditAction;
use sesame_profile::v1::transition::{TransitionPhase, TransitionRecord, TransitionReplay};
use sesame_types::v1::{
    DaemonId, ProfileAvailability, ProfileId, TransitionExecution, TransitionId, TransitionIntent,
    TransitionOutcome, TransitionUncertainty, TrustProfileName,
};
use uuid::Uuid;

fn operation(number: u128) -> TransitionId {
    TransitionId::new(Uuid::from_u128(number)).expect("a fixture's operation is not nil")
}

fn intent() -> TransitionIntent {
    TransitionIntent {
        operation_id: operation(1),
        target: ProfileId::from_uuid(Uuid::from_u128(2)),
        profile: TrustProfileName::try_from("work").unwrap(),
        requested_by: DaemonId::new(),
        desired: ProfileAvailability::Active,
        compensates: None,
    }
}

#[test]
fn lost_acknowledgement_stays_pending_until_exact_execution_evidence() {
    let intent = intent();
    let mut replay = TransitionReplay::default();
    replay
        .apply(&TransitionRecord::Intent(intent.clone()))
        .unwrap();
    replay
        .apply(&TransitionRecord::Unresolved {
            operation_id: intent.operation_id,
            reason: TransitionUncertainty::Unanswered,
        })
        .unwrap();
    assert_eq!(replay.pending().count(), 1);
    replay
        .apply_action(&AuditAction::ProfileTransitionExecuted {
            execution: TransitionExecution {
                intent: intent.clone(),
                executor: DaemonId::new(),
                actual: ProfileAvailability::Active,
                outcome: TransitionOutcome::Applied,
            },
        })
        .unwrap();
    assert_eq!(replay.pending().count(), 0);
    assert_eq!(
        replay.get(intent.operation_id).unwrap().phase,
        TransitionPhase::Completed(TransitionOutcome::Applied)
    );
}

#[test]
fn contradictory_execution_and_conflicting_identity_are_rejected_without_state_change() {
    let intent = intent();
    let mut replay = TransitionReplay::default();
    replay
        .apply(&TransitionRecord::Intent(intent.clone()))
        .unwrap();
    replay
        .apply(&TransitionRecord::Intent(intent.clone()))
        .unwrap();
    let mut conflict = intent.clone();
    conflict.requested_by = DaemonId::new();
    assert!(replay.apply(&TransitionRecord::Intent(conflict)).is_err());
    assert!(
        replay
            .apply_action(&AuditAction::ProfileTransitionExecuted {
                execution: TransitionExecution {
                    intent: intent.clone(),
                    executor: DaemonId::new(),
                    actual: ProfileAvailability::Inactive,
                    outcome: TransitionOutcome::Applied,
                }
            })
            .is_err()
    );
    assert_eq!(
        replay.get(intent.operation_id).unwrap().phase,
        TransitionPhase::Prepared
    );
}

#[test]
fn compensation_requires_a_distinct_identity_and_inverse_same_target() {
    let original = intent();
    let mut replay = TransitionReplay::default();
    replay
        .apply(&TransitionRecord::Intent(original.clone()))
        .unwrap();
    let mut compensation = original.clone();
    compensation.operation_id = operation(3);
    compensation.compensates = Some(original.operation_id);
    assert!(
        replay
            .apply(&TransitionRecord::Intent(compensation.clone()))
            .is_err()
    );
    compensation.desired = ProfileAvailability::Inactive;
    assert!(
        replay
            .apply(&TransitionRecord::Intent(compensation.clone()))
            .is_err()
    );
    replay
        .apply_action(&AuditAction::ProfileTransitionExecuted {
            execution: TransitionExecution {
                intent: original.clone(),
                executor: DaemonId::new(),
                actual: ProfileAvailability::Active,
                outcome: TransitionOutcome::Applied,
            },
        })
        .unwrap();
    replay
        .apply(&TransitionRecord::Intent(compensation))
        .unwrap();
    assert_eq!(replay.pending().count(), 1);
}

#[test]
fn committed_execution_resolves_lost_response_and_preserves_exact_evidence() {
    let intent = intent();
    let execution = TransitionExecution {
        intent: intent.clone(),
        executor: DaemonId::new(),
        actual: ProfileAvailability::Active,
        outcome: TransitionOutcome::Applied,
    };
    let mut replay = TransitionReplay::default();
    replay
        .apply_action(&AuditAction::ProfileTransition {
            record: TransitionRecord::Intent(intent.clone()),
        })
        .unwrap();
    replay
        .apply(&TransitionRecord::Unresolved {
            operation_id: intent.operation_id,
            reason: TransitionUncertainty::Unanswered,
        })
        .unwrap();
    let action = AuditAction::ProfileTransitionExecuted {
        execution: execution.clone(),
    };
    replay.apply_action(&action).unwrap();
    replay.apply_action(&action).unwrap();
    let AuditAction::ProfileTransitionExecuted { execution: source } = &action else {
        panic!("expected execution");
    };
    let retained = replay.execution(intent.operation_id).unwrap();
    assert_ne!(
        retained.intent.profile.as_ptr(),
        source.intent.profile.as_ptr()
    );
    drop(action);
    assert_eq!(retained, &execution);
    replay
        .apply(&TransitionRecord::Unresolved {
            operation_id: intent.operation_id,
            reason: TransitionUncertainty::Unanswered,
        })
        .unwrap();
    assert_eq!(replay.pending().count(), 0);
    assert_eq!(replay.execution(intent.operation_id), Some(&execution));
    let mut conflict = execution.clone();
    conflict.executor = DaemonId::new();
    assert!(
        replay
            .apply_action(&AuditAction::ProfileTransitionExecuted {
                execution: conflict,
            })
            .is_err()
    );
    assert_eq!(replay.execution(intent.operation_id), Some(&execution));
}

#[test]
fn execution_without_intent_or_with_substituted_intent_cannot_resolve_operation() {
    let intent = intent();
    let mut execution = TransitionExecution {
        intent: intent.clone(),
        executor: DaemonId::new(),
        actual: ProfileAvailability::Active,
        outcome: TransitionOutcome::Applied,
    };
    let mut replay = TransitionReplay::default();
    assert!(
        replay
            .apply_action(&AuditAction::ProfileTransitionExecuted {
                execution: execution.clone(),
            })
            .is_err()
    );
    replay
        .apply(&TransitionRecord::Intent(intent.clone()))
        .unwrap();
    execution.intent.requested_by = DaemonId::new();
    assert!(
        replay
            .apply_action(&AuditAction::ProfileTransitionExecuted { execution })
            .is_err()
    );
    assert_eq!(replay.pending().count(), 1);
    assert!(replay.execution(intent.operation_id).is_none());
}
