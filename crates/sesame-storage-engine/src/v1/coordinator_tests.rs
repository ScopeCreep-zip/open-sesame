//! Coordinator forcing tests: every gate, ordering constraint, and
//! reservation exit in §14.

use std::sync::Arc;
use std::time::Duration;

use sesame_storage_types::v1::authorization::{
    AuthorizationEvidence, AuthorizationExternalFormBytes,
};
use sesame_storage_types::v1::operation::OperationState;
use sesame_storage_types::v1::outcome::{DeferralReason, WorkspaceStorageOutcome};
use sesame_storage_types::v1::plan::{
    AuthorizationRequirement, InterruptionRequirement, PlanToken, StorageEffect,
    WorkspaceStoragePlan,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::recovery::RecoveryPolicy;
use sesame_storage_types::v1::state::StorageAvailability;
use sesame_types::v1::AuthorizationInteraction;

use crate::v1::authentication::{
    AuthorizationError, AuthorizationRefusal, OperationAuthorization, OperationAuthorizer,
};
use crate::v1::coordinator::{Coordinator, CoordinatorError};
use crate::v1::journal::{ActionState, JournalEvent};
use crate::v1::plan_store::{PLAN_LIFETIME, PlanState, PlanStoreError};
use crate::v1::test_seams::{FakeClock, FakeEntropy};
use crate::v1::testing::TestPrincipal as AuthenticatedClient;
use crate::v1::testing::backend::{BackendCall, action, derived, state};
use crate::v1::testing::{
    FakeAction, FakeAuthorizer, FakeBackend, FakeCondition, FakeJournal, InjectedFailure,
    PROTOCOL_VERSION,
};
use crate::v1::traits::Clock;
use sesame_storage_backend::v1::{ActionOutcome, NativeAction};
use sesame_storage_types::v1::identity::StorageIdentity;

type TestCoordinator = Coordinator<FakeBackend>;

struct Harness {
    backend: Arc<FakeBackend>,
    clock: FakeClock,
    journal: Arc<FakeJournal<FakeAction, FakeCondition>>,
    authorizer: Arc<FakeAuthorizer>,
    coordinator: TestCoordinator,
}

fn spec() -> WorkspaceStorageSpec {
    WorkspaceStorageSpec::default_for_user(
        sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
    )
}

fn client() -> AuthenticatedClient {
    AuthenticatedClient::test_default()
}

fn harness_with(authorizer: Arc<dyn OperationAuthorizer>, fake: Arc<FakeAuthorizer>) -> Harness {
    let backend = Arc::new(FakeBackend::new());
    let clock = FakeClock::new();
    let entropy = FakeEntropy::new();
    for seed in 1..=8_u8 {
        entropy.push(vec![seed; 32]);
    }
    let journal = Arc::new(FakeJournal::new());
    let coordinator = Coordinator::new(
        Arc::clone(&backend),
        Arc::new(clock.clone()),
        Box::new(entropy),
        Arc::clone(&journal) as Arc<_>,
        authorizer,
        PROTOCOL_VERSION,
    );
    Harness {
        backend,
        clock,
        journal,
        authorizer: fake,
        coordinator,
    }
}

fn harness() -> Harness {
    let authorizer = Arc::new(FakeAuthorizer::new());
    harness_with(Arc::clone(&authorizer) as Arc<_>, authorizer)
}

fn create_actions() -> Vec<NativeAction<FakeAction, FakeCondition>> {
    vec![action(
        "create",
        StorageEffect::CreateStorage,
        RecoveryPolicy::RetryIfPreconditionsUnchanged,
    )]
}

fn prepare(h: &Harness) -> WorkspaceStoragePlan {
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.coordinator.prepare(&client(), &spec()).unwrap()
}

/// Apply `plan` as `who`, approved, with no authorization evidence.
fn apply(
    h: &Harness,
    who: &AuthenticatedClient,
    plan: WorkspaceStoragePlan,
) -> Result<WorkspaceStorageOutcome, CoordinatorError> {
    let (plan_id, token, _) = plan.approve().into_parts();
    h.coordinator
        .apply(who, &plan_id, &token, &AuthorizationEvidence::default())
}

/// Queue a clean reinspection and a converging execution of `create`.
fn queue_successful_apply(h: &Harness) {
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend.queue_execution(
        "create",
        Ok(ActionOutcome::Executed {
            detail: "created".into(),
        }),
    );
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
}

fn plan_state(h: &Harness, id: &sesame_storage_types::v1::plan::PlanId) -> PlanState {
    h.coordinator.plan_store.state_for_test(id)
}

fn calls_after_prepare(h: &Harness) -> Vec<BackendCall> {
    h.backend.calls().into_iter().skip(2).collect()
}

// ============================================================================
// Prepare
// ============================================================================

#[test]
fn prepare_derives_requirement_and_uses_injected_wall_clock() {
    let h = harness();
    let plan = prepare(&h);
    assert_eq!(
        plan.authorization(),
        AuthorizationRequirement::Administrative
    );
    assert_eq!(plan.expires_at(), h.clock.wall_now() + PLAN_LIFETIME);
    assert_eq!(plan.effects(), &[StorageEffect::CreateStorage]);
}

#[test]
fn prepare_rejects_conflicting_state() {
    let h = harness();
    h.backend
        .queue_inspection_state(state(StorageAvailability::Conflicting), b"e");
    assert!(matches!(
        h.coordinator.prepare(&client(), &spec()),
        Err(CoordinatorError::Conflict { .. })
    ));
}

// ============================================================================
// Happy path and ordering
// ============================================================================

#[test]
fn apply_orders_gates_intent_and_mutation() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.authorizer.grant();
    queue_successful_apply(&h);

    let outcome = apply(&h, &client(), plan).unwrap();

    assert_eq!(outcome.completed().len(), 1);
    assert_eq!(plan_state(&h, &plan_id), PlanState::Consumed);
    let events = h.journal.events();
    assert!(matches!(
        events.first(),
        Some(JournalEvent::Established { .. })
    ));
    assert!(matches!(
        events.last(),
        Some(JournalEvent::Transition {
            state: OperationState::Completed,
            ..
        })
    ));
    let calls = calls_after_prepare(&h);
    let apply_index = calls
        .iter()
        .position(|call| call == &BackendCall::Apply("create".into()))
        .unwrap();
    let plan_actions_index = calls
        .iter()
        .position(|call| matches!(call, BackendCall::PlanActions(_)))
        .unwrap();
    assert!(
        plan_actions_index < apply_index,
        "materialize before mutation"
    );
    let authorization = h.authorizer.observed();
    assert_eq!(authorization.len(), 1);
    assert_eq!(
        authorization[0].requirement,
        AuthorizationRequirement::Administrative
    );
}

#[test]
fn established_intent_persists_only_the_recovery_principal() {
    let h = harness();
    let plan = prepare(&h);
    h.authorizer.grant();
    queue_successful_apply(&h);
    apply(&h, &client(), plan).unwrap();
    let Some(JournalEvent::Established { intent }) = h.journal.events().into_iter().next() else {
        panic!("first event must be Established");
    };
    assert_eq!(intent.recovery_principal, client().recovery_principal());
    let json = serde_json::to_value(&intent).unwrap();
    assert!(json.get("principal").is_none());
    assert!(
        json["recovery_principal"]["MacOs"]
            .get("audit_session")
            .is_none()
    );
}

#[test]
fn replay_after_consumption_is_rejected() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    let token = PlanToken::from_entropy([1; 32]);
    h.authorizer.grant();
    queue_successful_apply(&h);
    apply(&h, &client(), plan).unwrap();
    assert!(matches!(
        h.coordinator.apply(
            &client(),
            &plan_id,
            &token,
            &AuthorizationEvidence::default()
        ),
        Err(CoordinatorError::PlanStore(PlanStoreError::AlreadyConsumed))
    ));
}

/// The evidence a request brings, the interaction it allows included,
/// reaches the platform authorizer as the request stated it.
#[test]
fn the_requests_evidence_reaches_the_authorizer_unchanged() {
    let h = harness();
    let plan = prepare(&h);
    h.authorizer.grant();
    queue_successful_apply(&h);
    let evidence = AuthorizationEvidence {
        proof: Some(AuthorizationExternalFormBytes::new([9; 32])),
        interaction: AuthorizationInteraction::Allowed,
    };
    let (plan_id, token, _) = plan.approve().into_parts();
    h.coordinator
        .apply(&client(), &plan_id, &token, &evidence)
        .unwrap();
    assert_eq!(h.authorizer.observed()[0].evidence, evidence);
}

// ============================================================================
// Pre-authorization gates
// ============================================================================

#[test]
fn wrong_token_is_rejected_before_authorization() {
    let h = harness();
    let plan = prepare(&h);
    let forged = PlanToken::from_entropy([0xEE; 32]);
    assert!(
        h.coordinator
            .apply(
                &client(),
                plan.plan_id(),
                &forged,
                &AuthorizationEvidence::default()
            )
            .is_err()
    );
    assert!(h.authorizer.observed().is_empty());
    assert!(calls_after_prepare(&h).is_empty());
}

#[test]
fn wrong_principal_or_session_is_rejected_before_authorization() {
    let h = harness();
    let plan = prepare(&h);
    let other_session = client().with_session(9);
    assert!(apply(&h, &other_session, plan).is_err());
    assert!(h.authorizer.observed().is_empty());
    assert!(calls_after_prepare(&h).is_empty());
}

#[test]
fn concurrent_mutation_is_busy() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    let _held = h.coordinator.exclusive().unwrap();
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::MutationBusy)
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Ready);
}

#[test]
fn poisoned_lock_is_not_busy() {
    let h = harness();
    let plan = prepare(&h);
    std::thread::scope(|scope| {
        let _ = scope
            .spawn(|| {
                let _guard = h.coordinator.mutation_lock.lock().unwrap();
                panic!("poison the mutation lock");
            })
            .join();
    });
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::MutationLockPoisoned)
    ));
}

// ============================================================================
// Authorization outcomes release the reservation
// ============================================================================

#[test]
fn every_authorization_refusal_releases_without_further_work() {
    for refusal in AuthorizationRefusal::ALL {
        let h = harness();
        let plan = prepare(&h);
        let plan_id = *plan.plan_id();
        h.authorizer.refuse(AuthorizationError {
            refusal,
            source: Box::new(std::io::Error::other("injected native refusal")),
        });
        match apply(&h, &client(), plan) {
            Err(CoordinatorError::Authorization(error)) => {
                assert_eq!(error.refusal, refusal);
                assert_eq!(error.source.to_string(), "injected native refusal");
            }
            other => panic!("expected authorization error, got {other:?}"),
        }
        assert_eq!(plan_state(&h, &plan_id), PlanState::Ready);
        assert!(calls_after_prepare(&h).is_empty(), "{refusal:?}");
        assert!(h.journal.events().is_empty());
    }
}

#[test]
fn classification_drift_cancels_before_authorization() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.coordinator
        .plan_store
        .tamper_authorization_for_test(&plan_id, AuthorizationRequirement::None);
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::AuthorizationClassificationDrift { .. })
    ));
    assert!(h.authorizer.observed().is_empty());
    assert_eq!(plan_state(&h, &plan_id), PlanState::Cancelled);
}

/// Grants while advancing time past the plan's expiry.
struct SlowAuthorizer {
    clock: FakeClock,
}

impl OperationAuthorizer for SlowAuthorizer {
    fn authorize(&self, _: OperationAuthorization<'_>) -> Result<(), AuthorizationError> {
        self.clock.advance(PLAN_LIFETIME + Duration::from_secs(1));
        Ok(())
    }
}

#[test]
fn expiry_during_authorization_cancels() {
    let fake = Arc::new(FakeAuthorizer::new());
    let mut h = harness_with(Arc::clone(&fake) as Arc<_>, fake);
    let clock = h.clock.clone();
    h.coordinator.authorizer = Arc::new(SlowAuthorizer { clock });
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::ExpiredAfterAuthorization)
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Cancelled);
    assert!(calls_after_prepare(&h).is_empty());
}

// ============================================================================
// Drift after authorization cancels
// ============================================================================

#[test]
fn evidence_drift_cancels_without_intent() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-2");
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::EvidenceDrift)
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Cancelled);
    assert!(h.journal.events().is_empty());
    assert!(h.backend.applied().is_empty());
}

#[test]
fn effect_drift_cancels_without_intent() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(vec![action(
        "destroy",
        StorageEffect::DestroyStorage,
        RecoveryPolicy::RequiresFreshAuthorization,
    )]));
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::EffectDrift)
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Cancelled);
    assert!(h.journal.events().is_empty());
}

#[test]
fn identity_drift_cancels_without_intent() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    let mut changed = derived(create_actions());
    changed.storage_identity =
        Some(StorageIdentity::apfs(uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2)).unwrap());
    h.backend.queue_plan(changed);
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::StorageIdentityChanged)
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Cancelled);
}

#[test]
fn reinspection_failure_releases() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.authorizer.grant();
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::Backend { .. })
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Ready);
}

// ============================================================================
// Journal boundary
// ============================================================================

#[test]
fn intent_not_written_releases_and_never_mutates() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.journal.fail_append(0, InjectedFailure::NotWritten);
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::Journal(_))
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Ready);
    assert!(h.backend.applied().is_empty());
}

#[test]
fn indeterminate_intent_quarantines_and_never_mutates() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.journal
        .fail_append(0, InjectedFailure::IndeterminateAfterWrite);
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::Journal(_))
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Reserved);
    assert!(h.backend.applied().is_empty());
}

#[test]
fn indeterminate_before_write_quarantines_without_persisting_event() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.journal
        .fail_append(0, InjectedFailure::IndeterminateBeforeWrite);
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::Journal(_))
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Reserved);
    assert!(h.backend.applied().is_empty());
    assert!(
        h.journal.events().is_empty(),
        "IndeterminateBeforeWrite must not persist the event"
    );
}

#[test]
fn started_record_failure_prevents_mutation() {
    let h = harness();
    let plan = prepare(&h);
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.journal.fail_append(1, InjectedFailure::NotWritten);
    assert!(apply(&h, &client(), plan).is_err());
    assert!(
        h.backend.applied().is_empty(),
        "Started must precede mutation"
    );
}

// ============================================================================
// Execution outcomes
// ============================================================================

#[test]
fn unconverged_action_requires_recovery_after_consumption() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend.queue_execution(
        "create",
        Ok(ActionOutcome::Executed {
            detail: "ran".into(),
        }),
    );
    for _ in 0..8 {
        h.backend.queue_condition("create.post", false);
    }
    h.backend.queue_condition("create.pre", true);
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::RecoveryRequired { .. })
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Consumed);
    let events = h.journal.events();
    assert!(events.iter().any(|event| matches!(
        event,
        JournalEvent::Action {
            state: ActionState::Failed { .. },
            ..
        }
    )));
    assert!(matches!(
        events.last(),
        Some(JournalEvent::Transition {
            state: OperationState::RecoveryRequired { .. },
            ..
        })
    ));
    assert!(
        !h.clock.sleeps().is_empty(),
        "convergence polled with bounded sleeps"
    );
}

#[test]
fn pre_satisfied_postcondition_is_already_satisfied_not_completed() {
    let h = harness();
    let plan = prepare(&h);
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
    let outcome = apply(&h, &client(), plan).unwrap();
    assert_eq!(outcome.already_satisfied(), &[StorageEffect::CreateStorage]);
    assert!(outcome.completed().is_empty());
    assert!(h.backend.applied().is_empty());
}

#[test]
fn approval_deferral_is_not_reported_as_reboot() {
    let h = harness();
    let plan = prepare(&h);
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend.queue_execution(
        "create",
        Ok(ActionOutcome::Deferred {
            reason: DeferralReason::ApprovalRequired,
            detail: "registered".into(),
        }),
    );
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
    let outcome = apply(&h, &client(), plan).unwrap();
    assert_eq!(outcome.interruption(), InterruptionRequirement::Approval);
}

fn command_failure() -> sesame_storage_backend::v1::BackendError {
    sesame_storage_backend::v1::BackendError::CommandFailed {
        tool: "fake",
        exit_code: Some(1),
        stderr: "resource busy".into(),
    }
}

fn executed() -> ActionOutcome {
    ActionOutcome::Executed {
        detail: "ran".into(),
    }
}

/// Reinspection and plan for an apply of `create`, and the two
/// inspections `execute` makes before it applies anything.
fn queue_apply_up_to_the_first_application(h: &Harness) {
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
}

#[test]
fn a_failed_command_is_applied_again_while_its_precondition_holds() {
    let h = harness();
    let plan = prepare(&h);
    queue_apply_up_to_the_first_application(&h);
    h.backend.queue_execution("create", Err(command_failure()));
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend.queue_execution("create", Ok(executed()));
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);

    let outcome = apply(&h, &client(), plan).unwrap();
    assert_eq!(h.backend.applied(), ["create", "create"]);
    assert_eq!(h.clock.sleeps(), [Duration::from_millis(500)]);
    assert_eq!(outcome.completed().len(), 1);
}

#[test]
fn a_failed_command_is_not_applied_again_once_its_precondition_is_gone() {
    let h = harness();
    let plan = prepare(&h);
    queue_apply_up_to_the_first_application(&h);
    h.backend.queue_execution("create", Err(command_failure()));
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", false);
    // The postcondition is polled to the deadline: two seconds, every
    // half second, from the instant of the failure.
    for _ in 0..5 {
        h.backend.queue_condition("create.post", false);
    }
    h.backend.queue_condition("create.pre", false);

    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::RecoveryRequired { .. })
    ));
    assert_eq!(h.backend.applied(), ["create"]);
    assert!(h.journal.events().iter().any(|event| matches!(
        event,
        JournalEvent::Action {
            state: ActionState::Indeterminate { .. },
            ..
        }
    )));
}

#[test]
fn applications_of_a_failing_command_end_at_the_actions_deadline() {
    let h = harness();
    let plan = prepare(&h);
    queue_apply_up_to_the_first_application(&h);
    // Applied at 0 s, 0.5 s, 1.5 s and 2 s: the wait doubles and the
    // last one is cut to what the two-second deadline leaves.
    for application in 0..4 {
        h.backend.queue_execution("create", Err(command_failure()));
        h.backend.queue_condition("create.post", false);
        if application < 3 {
            h.backend.queue_condition("create.pre", true);
        }
    }
    h.backend.queue_condition("create.pre", true);

    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::RecoveryRequired { .. })
    ));
    assert_eq!(h.backend.applied().len(), 4);
    assert_eq!(
        h.clock.sleeps(),
        [
            Duration::from_millis(500),
            Duration::from_secs(1),
            Duration::from_millis(500)
        ]
    );
    assert!(h.journal.events().iter().any(|event| matches!(
        event,
        JournalEvent::Action {
            state: ActionState::Failed { .. },
            ..
        }
    )));
}

#[test]
fn the_identity_an_action_observes_is_given_to_the_actions_after_it() {
    let h = harness();
    let create_then_mount = || {
        derived(vec![
            action(
                "create",
                StorageEffect::CreateStorage,
                RecoveryPolicy::RetryIfPreconditionsUnchanged,
            ),
            action(
                "mount",
                StorageEffect::Mount,
                RecoveryPolicy::RetryIfPreconditionsUnchanged,
            ),
        ])
    };
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(create_then_mount());
    let plan = h.coordinator.prepare(&client(), &spec()).unwrap();

    let created =
        StorageIdentity::apfs(uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2)).unwrap();
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(create_then_mount());
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend.queue_execution("create", Ok(executed()));
    h.backend.queue_condition_result(
        "create.post",
        sesame_storage_backend::v1::ConditionResult {
            satisfied: true,
            detail: "created".into(),
            observed_identity: Some(created.clone()),
        },
    );
    h.backend.queue_condition("mount.post", false);
    h.backend.queue_condition("mount.pre", true);
    h.backend.queue_execution("mount", Ok(executed()));
    h.backend.queue_condition("mount.post", true);
    h.backend.queue_final(true);
    apply(&h, &client(), plan).unwrap();

    // Nothing is established while the creation runs; everything after
    // it is given what the creation's postcondition observed.
    assert_eq!(h.backend.established_for("create"), [None]);
    assert_eq!(h.backend.established_for("create.post"), [None, None]);
    for later in ["mount.post", "mount.pre", "mount"] {
        assert!(
            h.backend
                .established_for(later)
                .iter()
                .all(|given| given.as_ref() == Some(&created)),
            "{later}"
        );
    }
    assert_eq!(h.backend.established_for("mount").len(), 1);
}

#[test]
fn final_verification_failure_requires_recovery() {
    let h = harness();
    let plan = prepare(&h);
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(false);
    assert!(matches!(
        apply(&h, &client(), plan),
        Err(CoordinatorError::RecoveryRequired { .. })
    ));
}

// ============================================================================
// Cancel and status
// ============================================================================

#[test]
fn cancel_prepared_plan_prevents_apply() {
    let h = harness();
    let plan = prepare(&h);
    let (plan_id, token, _) = plan.approve().into_parts();
    h.coordinator.cancel(&client(), &plan_id, &token).unwrap();
    assert!(
        h.coordinator
            .apply(
                &client(),
                &plan_id,
                &token,
                &AuthorizationEvidence::default()
            )
            .is_err()
    );
    assert!(h.authorizer.observed().is_empty());
}

#[test]
fn status_is_restricted_to_the_recovery_principal() {
    let h = harness();
    let plan = prepare(&h);
    h.authorizer.grant();
    queue_successful_apply(&h);
    let outcome = apply(&h, &client(), plan).unwrap();
    let status = h
        .coordinator
        .status(&client().with_session(77), *outcome.operation_id())
        .unwrap();
    assert_eq!(status.state, OperationState::Completed);
    assert!(matches!(
        h.coordinator
            .status(&client().with_uid(0), *outcome.operation_id()),
        Err(CoordinatorError::PrincipalMismatch(_))
    ));
}
