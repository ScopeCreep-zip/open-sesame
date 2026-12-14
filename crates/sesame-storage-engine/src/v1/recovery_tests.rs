//! Recovery forcing tests: crash boundaries, startup rewrites, fresh
//! authorization, principal policy, contention, and no replanning.

use std::sync::Arc;

use sesame_storage_types::v1::authorization::{
    AuthorizationEvidence, AuthorizationExternalFormBytes,
};
use sesame_storage_types::v1::operation::{ActionId, OperationState};
use sesame_storage_types::v1::plan::{
    AuthorizationRequirement, Digest, OperationId, PlanId, StorageEffect,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::recovery::RecoveryPolicy;

use crate::v1::authentication::{AuthorizationError, AuthorizationRefusal};
use crate::v1::coordinator::{Coordinator, CoordinatorError};
use crate::v1::journal::{ActionState, JournalEvent, OperationIntent};
use crate::v1::recovery::StartupResult;
use crate::v1::test_seams::{FakeClock, FakeEntropy};
use crate::v1::testing::TestPrincipal as AuthenticatedClient;
use crate::v1::testing::backend::{BackendCall, action};
use crate::v1::testing::{
    FakeAction, FakeAuthorizer, FakeBackend, FakeCondition, FakeJournal, PROTOCOL_VERSION,
};
use crate::v1::traits::JournalStore;
use sesame_storage_backend::v1::{ActionOutcome, ConditionResult, NativeAction};
use sesame_storage_types::v1::identity::StorageIdentity;

type Action = NativeAction<FakeAction, FakeCondition>;
type Event = JournalEvent<FakeAction, FakeCondition>;

struct Harness {
    backend: Arc<FakeBackend>,
    journal: Arc<FakeJournal<FakeAction, FakeCondition>>,
    authorizer: Arc<FakeAuthorizer>,
    coordinator: Coordinator<FakeBackend>,
}

fn harness(events: Vec<Event>) -> Harness {
    let backend = Arc::new(FakeBackend::new());
    let journal = Arc::new(FakeJournal::from_events(events));
    let authorizer = Arc::new(FakeAuthorizer::new());
    let coordinator = Coordinator::new(
        Arc::clone(&backend),
        Arc::new(FakeClock::new()),
        Box::new(FakeEntropy::new()),
        Arc::clone(&journal) as Arc<_>,
        Arc::clone(&authorizer) as Arc<_>,
        PROTOCOL_VERSION,
    );
    Harness {
        backend,
        journal,
        authorizer,
        coordinator,
    }
}

fn operation_id() -> OperationId {
    OperationId::from_uuid(uuid::Uuid::from_u128(
        0x0190_0000_0000_7000_8000_0000_0000_0001,
    ))
}

fn intent(actions: Vec<Action>) -> Box<OperationIntent<FakeAction, FakeCondition>> {
    intent_for(&AuthenticatedClient::test_default(), actions)
}

fn intent_for(
    owner: &AuthenticatedClient,
    actions: Vec<Action>,
) -> Box<OperationIntent<FakeAction, FakeCondition>> {
    Box::new(OperationIntent {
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
        backend_version: "fake-1".into(),
        actions,
    })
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
        detail: None,
    }
}

fn transition(state: OperationState) -> Event {
    JournalEvent::Transition {
        operation_id: operation_id(),
        state,
    }
}

fn state(h: &Harness) -> OperationState {
    h.journal.folded().unwrap().operations[&operation_id()]
        .state
        .clone()
}

fn completed(report: &[(OperationId, StartupResult)]) -> bool {
    matches!(report, [(_, StartupResult::Completed(_))])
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
    assert!(h.coordinator.recover_on_startup().unwrap().is_empty());
    assert!(h.backend.calls().is_empty());
}

#[test]
fn boundary_after_established_executes_persisted_action() {
    let h = harness(vec![established(vec![retry("create")])]);
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend.queue_execution(
        "create",
        Ok(ActionOutcome::Executed {
            detail: "ok".into(),
        }),
    );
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
    assert!(h.backend.applied().is_empty());
}

#[test]
fn boundary_after_started_without_effect_closes_attempt_then_retries() {
    let h = harness(vec![
        established(vec![retry("create")]),
        act("create", ActionState::Started),
    ]);
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend.queue_execution(
        "create",
        Ok(ActionOutcome::Executed {
            detail: "ok".into(),
        }),
    );
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
    assert!(completed(&h.coordinator.recover_on_startup().unwrap()));
    let events = h.journal.events();
    assert!(events.iter().any(|event| matches!(
        event,
        JournalEvent::Action {
            state: ActionState::Indeterminate { .. },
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
    assert!(h.backend.applied().is_empty());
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
                deferred: None,
            },
        ),
    ]);
    h.backend.queue_final(true);
    assert!(completed(&h.coordinator.recover_on_startup().unwrap()));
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
            detail: "volume present by reserved name".into(),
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
    let report = h.coordinator.recover_on_startup().unwrap();
    assert!(matches!(
        report.as_slice(),
        [(
            _,
            StartupResult::Failed(CoordinatorError::RecoveryRequired { .. })
        )]
    ));
    assert!(h.backend.calls().is_empty());
}

#[test]
fn verify_only_policy_never_executes() {
    let h = harness(vec![established(vec![action(
        "check",
        StorageEffect::VerifyEncryption,
        RecoveryPolicy::VerifyOnly,
    )])]);
    h.backend.queue_condition("check.post", false);
    let report = h.coordinator.recover_on_startup().unwrap();
    assert!(matches!(
        report.as_slice(),
        [(
            _,
            StartupResult::Failed(CoordinatorError::RecoveryRequired { .. })
        )]
    ));
    assert!(h.backend.applied().is_empty());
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
    assert!(h.backend.calls().is_empty());
    assert!(h.authorizer.observed().is_empty());
    assert_eq!(
        state(&h),
        OperationState::PendingAuthorization {
            action_id: ActionId::new("destroy").unwrap()
        }
    );
}

#[test]
fn recovering_on_startup_returns_to_pending_for_same_action() {
    let destroy = ActionId::new("destroy").unwrap();
    let h = harness(vec![
        established(vec![fresh("destroy")]),
        transition(OperationState::PendingAuthorization {
            action_id: destroy.clone(),
        }),
        transition(OperationState::Recovering {
            action_id: destroy.clone(),
        }),
    ]);
    let report = h.coordinator.recover_on_startup().unwrap();
    assert!(matches!(
        report.as_slice(),
        [(_, StartupResult::AwaitingAuthorization)]
    ));
    assert!(h.backend.calls().is_empty());
    assert_eq!(
        state(&h),
        OperationState::PendingAuthorization { action_id: destroy }
    );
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
    h.backend.queue_execution(
        "destroy",
        Ok(ActionOutcome::Executed {
            detail: "gone".into(),
        }),
    );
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
    assert!(h.authorizer.observed().is_empty());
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
    assert!(h.authorizer.observed().is_empty());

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
    assert!(h.backend.calls().is_empty());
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
    assert!(h.authorizer.observed().is_empty());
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
    assert!(h.backend.applied().is_empty());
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
    assert!(h.backend.calls().is_empty());
}

#[test]
fn recovery_after_restart_uses_reloaded_journal() {
    let h = harness(vec![established(vec![retry("create")])]);
    let reloaded = h.journal.reload();
    assert_eq!(
        reloaded.folded().unwrap().operations[&operation_id()].state,
        OperationState::Established
    );
}
