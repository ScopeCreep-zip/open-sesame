use sesame_storage_types::v1::recovery::OperatorAttestation;
use sesame_storage_types::v1::session::{LaunchOutcome, LeaseState};

#[test]
fn uncertainty_retains_availability_and_cannot_be_released_as_completion() {
    let suspended = LeaseState::Suspended {
        scope: None,
        reason: "recorded instance cannot be re-established".into(),
    };
    assert!(suspended.retains_mount());
    assert!(!suspended.may_transition_to(&LeaseState::Released));
    let abandoned = LeaseState::OwnershipAbandoned(OperatorAttestation {
        authenticated_operator: "administrator".into(),
        reason: "explicitly relinquish unresolved ownership".into(),
    });
    assert!(suspended.may_transition_to(&abandoned));
    assert!(!abandoned.retains_mount());
    assert_ne!(abandoned, LeaseState::MembershipEnded);
    assert!(!abandoned.may_transition_to(&LeaseState::Pending));
}

#[test]
fn restart_uncertainty_survives_serialization() {
    let state = LeaseState::Suspended {
        scope: None,
        reason: "observation continuity lost".into(),
    };
    let decoded: LeaseState =
        serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
    assert!(decoded.retains_mount());
    assert_eq!(decoded, state);
}

#[test]
fn launch_intent_does_not_encode_verified_execution() {
    assert_ne!(LaunchOutcome::Attempted, LaunchOutcome::Unknown);
    assert_ne!(
        LaunchOutcome::Attempted,
        LaunchOutcome::FailedBeforeExec { errno: 2 }
    );
}

#[test]
fn persisted_convergence_cannot_disable_polling_with_a_positive_deadline() {
    use sesame_storage_types::v1::recovery::ConvergencePolicy;
    let malformed = serde_json::json!({
        "deadline": {"secs": 5, "nanos": 0},
        "poll_interval": {"secs": 0, "nanos": 0}
    });
    assert!(serde_json::from_value::<ConvergencePolicy>(malformed).is_err());
    let malformed = serde_json::json!({
        "deadline": {"secs": 1, "nanos": 0},
        "poll_interval": {"secs": 2, "nanos": 0}
    });
    assert!(serde_json::from_value::<ConvergencePolicy>(malformed).is_err());
}

#[test]
fn mount_attempt_cannot_decode_an_unmount_postcondition() {
    use sesame_storage_types::v1::activation::{
        ActivationAttempt, ActivationAuthority, ActivationDirection, ActivationResult,
        ActivationState,
    };
    use sesame_storage_types::v1::digest::ContentDigest;
    use sesame_storage_types::v1::ids::{ActivationAttemptId, Generation};
    let attempt = ActivationAttempt {
        attempt_id: ActivationAttemptId::new(uuid::Uuid::now_v7()).unwrap(),
        authority: ActivationAuthority::PersistentGrant {
            generation: Generation::INITIAL,
        },
        enrollment_digest: ContentDigest::from_bytes([1; 32]),
        direction: ActivationDirection::Mount,
        state: ActivationState::Completed {
            result: ActivationResult::AlreadyUnmounted,
        },
    };
    assert!(attempt.validate().is_err());
    assert!(
        serde_json::from_value::<ActivationAttempt>(serde_json::to_value(attempt).unwrap())
            .is_err()
    );
}
