//! Recovery forcing tests: crash boundaries, startup rewrites, fresh
//! authorization, principal policy, contention, and no replanning.

use sesame_storage_types::v1::authorization::{
    AuthorizationEvidence, AuthorizationExternalFormBytes,
};
use sesame_storage_types::v1::operation::{ActionId, OperationFailure, OperationState};
use sesame_storage_types::v1::outcome::{Completion, DeferralReason};
use sesame_storage_types::v1::plan::{
    AuthorizationRequirement, Digest, OperationId, PlanId, StorageEffect,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::recovery::RecoveryPolicy;

use crate::v1::authentication::{AuthorizationError, AuthorizationRefusal};
use crate::v1::coordinator::CoordinatorError;
use crate::v1::journal::{ActionState, Disposition, JournalEvent, OperationIntent};
use crate::v1::recovery::StartupResult;
use crate::v1::test_seams::FakeEntropy;
use crate::v1::test_seams::backend::{BackendCall, FakeAction, FakeCondition, action};
use crate::v1::testing::TestPrincipal as AuthenticatedClient;
use crate::v1::testing::{FakeJournal, Harness, PROTOCOL_VERSION};
use crate::v1::traits::JournalStore;
use sesame_storage_backend::v1::{ActionOutcome, ConditionResult, NativeAction};
use sesame_storage_types::v1::identity::StorageIdentity;

type Action = NativeAction<FakeAction, FakeCondition>;
type Event = JournalEvent<FakeAction, FakeCondition>;

fn harness(events: Vec<Event>) -> Harness {
    Harness::new(FakeJournal::from_events(events), FakeEntropy::new())
}

fn operation_id() -> OperationId {
    OperationId::from_uuid(uuid::Uuid::from_u128(
        0x0190_0000_0000_7000_8000_0000_0000_0001,
    ))
}

fn intent(actions: Vec<Action>) -> OperationIntent<FakeAction, FakeCondition> {
    intent_for(&AuthenticatedClient::test_default(), actions)
}

fn intent_for(
    owner: &AuthenticatedClient,
    actions: Vec<Action>,
) -> OperationIntent<FakeAction, FakeCondition> {
    OperationIntent {
        operation_id: operation_id(),
        plan_id: PlanId::generate(),
        recovery_principal: owner.recovery_principal(),
        canonical_spec: WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        ),
        spec_digest: Digest::from_bytes([1; 32]),
        evidence_digest: Digest::from_bytes([2; 32]),
        effect_digest: Digest::from_bytes([3; 32]),
        effects: actions.iter().map(|action| action.effect).collect(),
        storage_identity: None,
        protocol_version: PROTOCOL_VERSION,
        backend_version: sesame_types::v1::exact::identifier::Build::new("fake-1").unwrap(),
        actions,
    }
}

fn retry(name: &str) -> Action {
    action(
        name,
        StorageEffect::CreateStorage,
        RecoveryPolicy::RetryIfPreconditionsUnchanged,
    )
}

fn fresh(name: &str) -> Action {
    action(
        name,
        StorageEffect::DestroyStorage,
        RecoveryPolicy::RequiresFreshAuthorization,
    )
}

fn established(actions: Vec<Action>) -> Event {
    JournalEvent::Established {
        intent: intent(actions),
    }
}

fn act(name: &str, state: ActionState) -> Event {
    JournalEvent::Action {
        operation_id: operation_id(),
        action_id: ActionId::new(name).unwrap(),
        state,
    }
}

fn transition(state: OperationState) -> Event {
    JournalEvent::Transition {
        operation_id: operation_id(),
        state,
    }
}

fn state(h: &Harness) -> OperationState {
    h.journal.operation(operation_id()).unwrap().unwrap().state
}

fn completed(report: &[(OperationId, StartupResult)]) -> bool {
    matches!(report, [(_, StartupResult::Completed(_))])
}

#[track_caller]
fn no_dispatch(h: &Harness) {
    assert_eq!(h.authorizer.observed().len(), 0);
    assert_eq!(h.backend.calls(), []);
}

fn never_replans(h: &Harness) {
    assert!(!h.backend.calls().iter().any(|call| matches!(
        call,
        BackendCall::Derive | BackendCall::Inspect | BackendCall::PlanActions(_)
    )));
}

fn evidence() -> AuthorizationEvidence {
    AuthorizationEvidence {
        proof: Some(AuthorizationExternalFormBytes::new([3; 32])),
        ..AuthorizationEvidence::default()
    }
}

// ============================================================================
// Crash boundaries
// ============================================================================

#[test]
fn boundary_before_journal_start_recovers_nothing() {
    let h = harness(Vec::new());
    assert_eq!(h.coordinator.recover_on_startup().unwrap().len(), 0);
    no_dispatch(&h);
}

#[test]
fn boundary_after_established_executes_persisted_action() {
    let h = harness(vec![established(vec![retry("create")])]);
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend
        .queue_execution("create", Ok(ActionOutcome::Executed));
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
    assert!(completed(&h.coordinator.recover_on_startup().unwrap()));
    assert_eq!(h.backend.applied(), vec!["create".to_owned()]);
    assert_eq!(state(&h), OperationState::Completed);
    never_replans(&h);
}

#[test]
fn boundary_after_started_with_effect_present_completes_without_reexecution() {
    let h = harness(vec![
        established(vec![retry("create")]),
        act("create", ActionState::Started),
    ]);
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
    assert!(completed(&h.coordinator.recover_on_startup().unwrap()));
    assert_eq!(h.backend.applied(), Vec::<String>::new());
}

#[test]
fn boundary_after_started_without_effect_closes_attempt_then_retries() {
    let h = harness(vec![
        established(vec![retry("create")]),
        act("create", ActionState::Started),
    ]);
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend
        .queue_execution("create", Ok(ActionOutcome::Executed));
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
    assert!(completed(&h.coordinator.recover_on_startup().unwrap()));
    let events = h.journal.events();
    assert!(events.iter().any(|event| matches!(
        event,
        JournalEvent::Action {
            state: ActionState::Indeterminate,
            ..
        }
    )));
    assert_eq!(h.backend.applied(), vec!["create".to_owned()]);
}

#[test]
fn boundary_after_started_with_changed_precondition_stops() {
    let h = harness(vec![
        established(vec![retry("create")]),
        act("create", ActionState::Started),
    ]);
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", false);
    let report = h.coordinator.recover_on_startup().unwrap();
    assert!(matches!(
        report.as_slice(),
        [(
            _,
            StartupResult::Failed(CoordinatorError::RecoveryRequired { .. })
        )]
    ));
    assert_eq!(h.backend.applied(), Vec::<String>::new());
    assert!(matches!(state(&h), OperationState::RecoveryRequired { .. }));
}

#[test]
fn boundary_after_completed_record_only_verifies() {
    let h = harness(vec![
        established(vec![retry("create")]),
        act("create", ActionState::Started),
        act(
            "create",
            ActionState::Completed {
                observed_identity: None,
                disposition: Disposition::Completed(Completion::Executed),
            },
        ),
    ]);
    h.backend.queue_final(true);
    assert!(completed(&h.coordinator.recover_on_startup().unwrap()));
    assert_eq!(h.backend.calls(), vec![BackendCall::VerifyFinal(None)]);
}

#[test]
fn recovery_reports_the_entire_durable_prefix_in_intent_order() {
    let done = |name, disposition| {
        act(
            name,
            ActionState::Completed {
                observed_identity: None,
                disposition,
            },
        )
    };
    let h = harness(vec![
        established(vec![retry("z"), retry("a"), retry("b"), retry("c")]),
        act("z", ActionState::Started),
        done("z", Disposition::Completed(Completion::ConvergedAfterError)),
        act("a", ActionState::Started),
        done("a", Disposition::Completed(Completion::Executed)),
        act(
            "b",
            ActionState::AlreadySatisfied {
                observed_identity: None,
            },
        ),
        act("c", ActionState::Started),
        done("c", Disposition::Deferred(DeferralReason::ApprovalRequired)),
    ]);
    h.backend.queue_final(true);
    let report = h.coordinator.recover_on_startup().unwrap();
    let [(_, StartupResult::Completed(outcome))] = report.as_slice() else {
        panic!("recovery did not complete");
    };
    assert_eq!(outcome.completed().len(), 2);
    assert_eq!(
        outcome.completed()[0].completion,
        Completion::ConvergedAfterError
    );
    assert_eq!(outcome.completed()[1].completion, Completion::Executed);
    assert_eq!(outcome.already_satisfied(), &[StorageEffect::CreateStorage]);
    assert_eq!(outcome.deferred().len(), 1);
    assert_eq!(
        outcome.deferred()[0].reason,
        DeferralReason::ApprovalRequired
    );
    assert_eq!(h.backend.calls(), vec![BackendCall::VerifyFinal(None)]);
}

#[test]
fn boundary_after_final_failure_stays_recovery_required() {
    let h = harness(vec![
        established(vec![retry("create")]),
        act(
            "create",
            ActionState::AlreadySatisfied {
                observed_identity: None,
            },
        ),
    ]);
    h.backend.queue_final(false);
    let report = h.coordinator.recover_on_startup().unwrap();
    assert!(matches!(
        report.as_slice(),
        [(
            _,
            StartupResult::Failed(CoordinatorError::RecoveryRequired { .. })
        )]
    ));
    assert!(matches!(state(&h), OperationState::RecoveryRequired { .. }));
}

#[track_caller]
fn assert_recovery_failure(h: &Harness, expected: OperationFailure) {
    let report = h.coordinator.recover_on_startup().unwrap();
    let [
        (
            id,
            StartupResult::Failed(CoordinatorError::RecoveryRequired {
                operation_id: failed,
                failure,
            }),
        ),
    ] = report.as_slice()
    else {
        panic!("expected exactly one operation requiring recovery");
    };
    assert_eq!(*id, operation_id());
    assert_eq!(failed, id);
    assert_eq!(*failure, expected);
    let restored = h.journal.reload().operation(*id).unwrap().unwrap();
    assert_eq!(
        restored.state,
        OperationState::RecoveryRequired { reason: *failure }
    );
    assert_eq!(state(h), restored.state);
}

#[test]
fn repeated_verification_failure_preserves_the_recorded_recovery_class() {
    let h = harness(vec![established(Vec::new())]);
    h.backend.queue_final(false);
    assert_recovery_failure(&h, OperationFailure::PostconditionsUnmet);
    let restarted = harness(h.journal.events());
    // A backend failure on restart cannot replace the durable observation.
    assert_recovery_failure(&restarted, OperationFailure::PostconditionsUnmet);
    assert_eq!(restarted.journal.events().len(), 2);
}

#[test]
fn failure_before_mutation_survives_replay_without_an_action_record() {
    for expected in [
        OperationFailure::Inspection,
        OperationFailure::PreconditionChanged,
    ] {
        let h = harness(vec![established(vec![retry("create")])]);
        if expected == OperationFailure::PreconditionChanged {
            h.backend.queue_condition("create.post", false);
            h.backend.queue_condition("create.pre", false);
        }
        assert_recovery_failure(&h, expected);
        assert_eq!(h.backend.applied(), Vec::<String>::new());
        assert!(matches!(
            h.journal.events().as_slice(),
            [
                JournalEvent::Established { .. },
                JournalEvent::Transition { .. }
            ]
        ));
    }
}

#[test]
fn refused_recovery_transition_reports_the_journal_and_retains_the_prior_state() {
    let h = harness(vec![established(Vec::new())]);
    h.journal
        .fail_append(0, crate::v1::testing::InjectedFailure::NotWritten);
    let report = h.coordinator.recover_on_startup().unwrap();
    assert!(matches!(
        report.as_slice(),
        [(
            _,
            StartupResult::Failed(CoordinatorError::Journal(
                crate::v1::traits::JournalAppendError::NotWritten { .. }
            ))
        )]
    ));
    assert_eq!(state(&h), OperationState::Established);
    assert_eq!(h.journal.events().len(), 1);
    assert_recovery_failure(&h, OperationFailure::Verification);
}

#[test]
fn creation_back_pointer_reaches_final_verification() {
    let identity =
        StorageIdentity::apfs(uuid::Uuid::from_u128(10), uuid::Uuid::from_u128(11)).unwrap();
    let h = harness(vec![
        established(vec![retry("create")]),
        act("create", ActionState::Started),
    ]);
    h.backend.queue_condition_result(
        "create.post",
        ConditionResult {
            satisfied: true,
            observed_identity: Some(identity.clone()),
        },
    );
    h.backend.queue_final(true);
    assert!(completed(&h.coordinator.recover_on_startup().unwrap()));
    assert_eq!(
        h.backend.calls().last(),
        Some(&BackendCall::VerifyFinal(Some(identity)))
    );
}

// ============================================================================
// Policies
// ============================================================================

#[test]
fn manual_intervention_policy_never_reexecutes_after_indeterminate() {
    let h = harness(vec![
        established(vec![action(
            "mount",
            StorageEffect::Mount,
            RecoveryPolicy::ManualInterventionOnIndeterminate,
        )]),
        act("mount", ActionState::Started),
    ]);
    assert_recovery_failure(&h, OperationFailure::ManualIntervention);
    no_dispatch(&h);
}

#[test]
fn verify_only_policy_never_executes() {
    let h = harness(vec![established(vec![action(
        "check",
        StorageEffect::VerifyEncryption,
        RecoveryPolicy::VerifyOnly,
    )])]);
    h.backend.queue_condition("check.post", false);
    assert_recovery_failure(&h, OperationFailure::ManualIntervention);
    assert_eq!(h.backend.applied(), Vec::<String>::new());
}

// ============================================================================
// Fresh authorization
// ============================================================================

#[test]
fn fresh_authorization_action_pauses_without_mutation() {
    let h = harness(vec![established(vec![fresh("destroy")])]);
    let report = h.coordinator.recover_on_startup().unwrap();
    assert!(matches!(
        report.as_slice(),
        [(_, StartupResult::AwaitingAuthorization)]
    ));
    no_dispatch(&h);
    assert_eq!(
        state(&h),
        OperationState::PendingAuthorization {
            action_id: ActionId::new("destroy").unwrap()
        }
    );
}

fn interrupted_authorization() -> (Harness, ActionId) {
    let action_id = ActionId::new("destroy").unwrap();
    let h = harness(vec![
        established(vec![fresh("destroy")]),
        transition(OperationState::PendingAuthorization {
            action_id: action_id.clone(),
        }),
        transition(OperationState::Recovering {
            action_id: action_id.clone(),
        }),
    ]);
    (h, action_id)
}

#[test]
fn recovery_grant_is_bound_to_both_operation_and_action() {
    for (operation, action) in [
        (OperationId::generate(), "destroy"),
        (operation_id(), "other"),
    ] {
        let (h, action_id) = interrupted_authorization();
        let grant = super::RecoveryGrant {
            operation_id: operation,
            action_id: &ActionId::new(action).unwrap(),
        };
        let result = h.coordinator.drive(
            operation_id(),
            crate::v1::coordinator::DriveMode::Recovery(Some(grant)),
        );
        assert!(matches!(
            result,
            Err(CoordinatorError::PendingAuthorization { .. })
        ));
        assert_eq!(
            state(&h),
            OperationState::PendingAuthorization { action_id }
        );
        no_dispatch(&h);
    }
}

#[test]
fn persisted_recovering_marker_alone_cannot_authorize_execution() {
    let (h, action_id) = interrupted_authorization();
    h.backend.queue_condition("destroy.post", false);
    h.backend.queue_condition("destroy.pre", true);
    let result = h.coordinator.drive(
        operation_id(),
        crate::v1::coordinator::DriveMode::Recovery(None),
    );
    assert!(matches!(
        result,
        Err(CoordinatorError::PendingAuthorization { action_id: pending, .. })
            if pending == action_id
    ));
    assert_eq!(
        state(&h),
        OperationState::PendingAuthorization { action_id }
    );
    no_dispatch(&h);
}

#[test]
fn recovering_on_startup_returns_to_pending_for_same_action() {
    let (h, destroy) = interrupted_authorization();
    let report = h.coordinator.recover_on_startup().unwrap();
    assert!(matches!(
        report.as_slice(),
        [(_, StartupResult::AwaitingAuthorization)]
    ));
    no_dispatch(&h);
    assert_eq!(
        state(&h),
        OperationState::PendingAuthorization { action_id: destroy }
    );
    let status = h
        .coordinator
        .status(&AuthenticatedClient::test_default(), operation_id())
        .unwrap();
    assert_eq!(status.authorization, AuthorizationRequirement::Destructive);
    let count = h.journal.events().len();
    assert!(matches!(
        h.coordinator.recover_on_startup().unwrap().as_slice(),
        [(_, StartupResult::AwaitingAuthorization)]
    ));
    assert_eq!(h.journal.events().len(), count);
    no_dispatch(&h);
}

#[test]
fn startup_after_authorized_completion_never_reauthorizes_the_finished_action() {
    for more in [false, true] {
        let mut actions = vec![fresh("first")];
        if more {
            actions.push(fresh("second"));
        }
        let action_id = ActionId::new("first").unwrap();
        let h = harness(vec![
            established(actions),
            transition(OperationState::PendingAuthorization {
                action_id: action_id.clone(),
            }),
            transition(OperationState::Recovering { action_id }),
            act("first", ActionState::Started),
            act(
                "first",
                ActionState::Completed {
                    observed_identity: None,
                    disposition: Disposition::Completed(Completion::Executed),
                },
            ),
        ]);
        h.backend.queue_final(true);
        let report = h.coordinator.recover_on_startup().unwrap();
        if more {
            assert!(matches!(
                report.as_slice(),
                [(_, StartupResult::AwaitingAuthorization)]
            ));
            assert_eq!(
                state(&h),
                OperationState::PendingAuthorization {
                    action_id: ActionId::new("second").unwrap()
                }
            );
            assert_eq!(h.backend.calls(), []);
        } else {
            assert!(completed(&report));
            assert_eq!(state(&h), OperationState::Completed);
            assert_eq!(h.backend.calls(), [BackendCall::VerifyFinal(None)]);
        }
        assert_eq!(h.authorizer.observed().len(), 0);
    }
}

fn pending_harness() -> Harness {
    harness(vec![
        established(vec![fresh("destroy")]),
        transition(OperationState::PendingAuthorization {
            action_id: ActionId::new("destroy").unwrap(),
        }),
    ])
}

fn authorize(h: &Harness, client: &AuthenticatedClient) -> Result<(), CoordinatorError> {
    h.coordinator
        .authorize_recovery(client, operation_id(), &evidence())
        .map(|_| ())
}

#[test]
fn authorized_recovery_derives_destructive_right_and_executes_persisted_action() {
    let h = pending_harness();
    h.authorizer.grant();
    h.backend.queue_condition("destroy.post", false);
    h.backend.queue_condition("destroy.pre", true);
    h.backend
        .queue_execution("destroy", Ok(ActionOutcome::Executed));
    h.backend.queue_condition("destroy.post", true);
    h.backend.queue_final(true);
    authorize(&h, &AuthenticatedClient::test_default().with_session(4242)).unwrap();
    let observed = h.authorizer.observed();
    assert_eq!(observed.len(), 1);
    assert_eq!(
        observed[0].requirement,
        AuthorizationRequirement::Destructive
    );
    assert_eq!(observed[0].evidence, evidence());
    assert_eq!(h.backend.applied(), vec!["destroy".to_owned()]);
    assert_eq!(state(&h), OperationState::Completed);
    never_replans(&h);
}

#[test]
fn recovery_checks_ownership_before_disclosing_whether_authorization_is_pending() {
    let h = harness(vec![established(vec![retry("create")])]);
    let other = AuthenticatedClient::test_default().with_uid(0);
    assert!(matches!(
        authorize(&h, &other),
        Err(CoordinatorError::PrincipalMismatch(_))
    ));
    no_dispatch(&h);
    assert_eq!(state(&h), OperationState::Established);
}

#[test]
fn interrupted_authorization_pause_reports_write_failure_and_can_resume() {
    let (h, action_id) = interrupted_authorization();
    h.journal
        .fail_append(0, crate::v1::testing::InjectedFailure::NotWritten);
    assert!(matches!(
        h.coordinator.recover_on_startup().unwrap().as_slice(),
        [(_, StartupResult::Failed(CoordinatorError::Journal(_)))]
    ));
    assert!(matches!(state(&h), OperationState::Recovering { .. }));
    assert!(matches!(
        h.coordinator.recover_on_startup().unwrap().as_slice(),
        [(_, StartupResult::AwaitingAuthorization)]
    ));
    assert_eq!(
        state(&h),
        OperationState::PendingAuthorization { action_id }
    );
    no_dispatch(&h);
}

#[test]
fn wrong_recovery_principal_is_rejected_before_authorization() {
    let h = pending_harness();
    assert!(matches!(
        authorize(&h, &AuthenticatedClient::test_default().with_uid(0)),
        Err(CoordinatorError::PrincipalMismatch(_))
    ));
    assert!(matches!(
        authorize(
            &h,
            &AuthenticatedClient::test_default().with_identifier("io.example.other")
        ),
        Err(CoordinatorError::PrincipalMismatch(_))
    ));
    no_dispatch(&h);
    assert!(matches!(
        state(&h),
        OperationState::PendingAuthorization { .. }
    ));
}

#[test]
fn linux_recovery_admits_same_uid_from_another_process_only() {
    let owner = AuthenticatedClient::unix_peer(1000, 1000, &[27], 41);
    let h = harness(vec![
        JournalEvent::Established {
            intent: intent_for(&owner, vec![fresh("destroy")]),
        },
        transition(OperationState::PendingAuthorization {
            action_id: ActionId::new("destroy").unwrap(),
        }),
    ]);
    assert!(matches!(
        authorize(&h, &AuthenticatedClient::unix_peer(1001, 1000, &[27], 41)),
        Err(CoordinatorError::PrincipalMismatch(_))
    ));
    assert!(matches!(
        authorize(&h, &AuthenticatedClient::test_default()),
        Err(CoordinatorError::PrincipalMismatch(_))
    ));
    no_dispatch(&h);

    h.authorizer.grant();
    h.backend.queue_condition("destroy.post", true);
    h.backend.queue_final(true);
    authorize(&h, &AuthenticatedClient::unix_peer(1000, 27, &[], 99)).unwrap();
    assert_eq!(h.authorizer.observed().len(), 1);
    assert_eq!(state(&h), OperationState::Completed);
}

#[test]
fn refused_recovery_authorization_leaves_operation_pending() {
    let h = pending_harness();
    h.authorizer.refuse(AuthorizationError {
        refusal: AuthorizationRefusal::Cancelled,
        source: Box::new(std::io::Error::other(
            "native recovery authorization cancelled",
        )),
    });
    assert!(matches!(
        authorize(&h, &AuthenticatedClient::test_default()),
        Err(CoordinatorError::Authorization(AuthorizationError {
            refusal: AuthorizationRefusal::Cancelled,
            ..
        }))
    ));
    assert!(matches!(
        state(&h),
        OperationState::PendingAuthorization { .. }
    ));
    assert_eq!(h.backend.calls(), []);
    assert_eq!(h.authorizer.observed().len(), 1);
}

#[test]
fn duplicate_recovery_request_is_rejected() {
    let h = pending_harness();
    h.authorizer.grant();
    h.backend.queue_condition("destroy.post", true);
    h.backend.queue_final(true);
    authorize(&h, &AuthenticatedClient::test_default()).unwrap();
    assert!(matches!(
        authorize(&h, &AuthenticatedClient::test_default()),
        Err(CoordinatorError::NotPendingAuthorization { .. })
    ));
    assert_eq!(h.authorizer.observed().len(), 1);
}

#[test]
fn recovery_request_for_non_pending_operation_is_rejected() {
    let h = harness(vec![established(vec![retry("create")])]);
    assert!(matches!(
        authorize(&h, &AuthenticatedClient::test_default()),
        Err(CoordinatorError::NotPendingAuthorization { .. })
    ));
    no_dispatch(&h);
}

#[test]
fn authorized_recovery_pauses_again_for_next_fresh_action() {
    let h = harness(vec![
        established(vec![fresh("first"), fresh("second")]),
        transition(OperationState::PendingAuthorization {
            action_id: ActionId::new("first").unwrap(),
        }),
    ]);
    h.authorizer.grant();
    h.backend.queue_condition("first.post", true);
    assert!(matches!(
        h.coordinator.authorize_recovery(
            &AuthenticatedClient::test_default(),
            operation_id(),
            &evidence(),
        ),
        Err(CoordinatorError::PendingAuthorization { .. })
    ));
    assert_eq!(
        state(&h),
        OperationState::PendingAuthorization {
            action_id: ActionId::new("second").unwrap()
        }
    );
    assert_eq!(h.backend.applied(), Vec::<String>::new());
}

// ============================================================================
// Exclusion
// ============================================================================

#[test]
fn recovery_and_apply_share_one_exclusion() {
    let h = harness(vec![established(vec![retry("create")])]);
    let _held = h.coordinator.exclusive().unwrap();
    assert!(matches!(
        h.coordinator.recover_on_startup(),
        Err(CoordinatorError::MutationBusy)
    ));
    no_dispatch(&h);
}

#[test]
fn recovery_after_restart_uses_reloaded_journal() {
    let h = harness(vec![established(vec![retry("create")])]);
    let reloaded = h.journal.reload();
    assert_eq!(
        reloaded.operation(operation_id()).unwrap().unwrap().state,
        OperationState::Established
    );
}
