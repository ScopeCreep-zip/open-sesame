//! Coordinator forcing tests: every gate, ordering constraint, and
//! reservation exit in §14.

use std::sync::Arc;
use std::time::Duration;

use sesame_storage_types::v1::authorization::{
    AuthorizationEvidence, AuthorizationExternalFormBytes,
};
use sesame_storage_types::v1::operation::OperationState;
use sesame_storage_types::v1::outcome::{Completion, DeferralReason, WorkspaceStorageOutcome};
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
use crate::v1::coordinator::{CoordinatorError, Phase};
use crate::v1::journal::{ActionState, JournalEvent};
use crate::v1::plan_store::{PLAN_LIFETIME, PlanState, PlanStoreError};
use crate::v1::test_seams::backend::{
    BackendCall, FakeAction, FakeCondition, FakeEvidence, action, derived, state,
};
use crate::v1::test_seams::{FakeClock, FakeEntropy};
use crate::v1::testing::TestPrincipal as AuthenticatedClient;
use crate::v1::testing::{FakeJournal, Harness, InjectedFailure};
use crate::v1::traits::{Clock, JournalStore};
use sesame_storage_backend::v1::{ActionOutcome, NativeAction};
use sesame_storage_types::v1::identity::StorageIdentity;

fn spec() -> WorkspaceStorageSpec {
    WorkspaceStorageSpec::default_for_user(
        sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
    )
}

fn client() -> AuthenticatedClient {
    AuthenticatedClient::test_default()
}

fn harness() -> Harness {
    let entropy = FakeEntropy::new();
    for seed in 1..=8_u8 {
        entropy.push(vec![seed; 32]);
    }
    Harness::new(FakeJournal::new(), entropy)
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
    plan: &WorkspaceStoragePlan,
) -> Result<WorkspaceStorageOutcome, CoordinatorError> {
    let (plan_id, token, _) = plan.approve().into_parts();
    h.coordinator
        .apply(who, &plan_id, &token, &AuthorizationEvidence::default())
}

/// Queue a clean reinspection and a converging execution of `create`.
fn queue_successful_apply(h: &Harness) {
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(derived(create_actions()));
    queue_converging_creation(h);
}

fn queue_converging_creation(h: &Harness) {
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend
        .queue_execution("create", Ok(ActionOutcome::Executed));
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
}

fn plan_state(h: &Harness, id: &sesame_storage_types::v1::plan::PlanId) -> PlanState {
    h.coordinator.plan_store.state_for_test(id)
}

#[track_caller]
fn calls_after_prepare(h: &Harness) -> Vec<BackendCall> {
    let mut calls = h.backend.calls().into_iter();
    assert_eq!(calls.next(), Some(BackendCall::Inspect));
    assert_eq!(calls.next(), Some(BackendCall::Derive));
    calls.collect()
}

#[track_caller]
fn no_intent_or_mutation(h: &Harness) {
    assert_eq!(h.journal.events().len(), 0);
    assert_eq!(h.backend.applied(), Vec::<String>::new());
}

#[track_caller]
fn stopped_before_authorization(h: &Harness) {
    assert_eq!(h.authorizer.observed().len(), 0);
    assert_eq!(calls_after_prepare(h), []);
    no_intent_or_mutation(h);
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
    assert_eq!(
        plan.expires_at().get(),
        Some(h.clock.wall_now() + PLAN_LIFETIME)
    );
    assert_eq!(plan.effects(), &[StorageEffect::CreateStorage]);
}

#[test]
fn prepare_rejects_conflicting_state() {
    use sesame_storage_types::v1::StorageDiagnostic;

    let h = harness();
    let mut conflict = state(StorageAvailability::Conflicting);
    conflict.diagnostics = vec![
        StorageDiagnostic::StalePlist,
        StorageDiagnostic::DuplicateLabel,
    ];
    h.backend.queue_inspection_state(conflict, b"e");
    assert!(matches!(
        h.coordinator.prepare(&client(), &spec()),
        Err(CoordinatorError::Conflict {
            diagnostic: Some(StorageDiagnostic::DuplicateLabel)
        })
    ));
    assert_eq!(h.backend.calls(), [BackendCall::Inspect]);
    no_intent_or_mutation(&h);
}

/// A transcript's ceiling: 4 MiB, of which a string or a list of this size
/// spends five bytes on its head (`0x7a`, `0x5a` or `0x9a`, then a length
/// of four bytes).
const TRANSCRIPT: usize = 4 * 1024 * 1024;

/// The four bytes a head states `length` in.
fn stated(length: usize) -> [u8; 4] {
    u32::try_from(length).unwrap().to_be_bytes()
}

/// The digest of `parts` fed one after another, by no codec of ours.
fn digest_of(parts: &[&[u8]]) -> super::Digest {
    let mut expected = blake3::Hasher::new();
    for part in parts {
        expected.update(part);
    }
    super::Digest::from_bytes(*expected.finalize().as_bytes())
}

#[test]
fn evidence_limit_includes_the_texts_head() {
    use super::{NativeEvidence, plan_digest};

    let owner = sesame_types::v1::exact::driver::Governance::start();
    let digest = |evidence: &String| plan_digest::<NativeEvidence<String>, _>(&owner, evidence);
    let length = TRANSCRIPT - 5;
    let mut input = "x".repeat(length);
    assert_eq!(
        digest(&input).unwrap(),
        digest_of(&[&[0x7a], &stated(length), input.as_bytes()])
    );
    input.push('x');
    assert!(matches!(digest(&input), Err(CoordinatorError::Digest)));
}

#[test]
fn specification_limit_includes_the_complete_policy() {
    use super::{Specification, plan_digest};
    use sesame_storage_types::v1::WorkspaceMountPoint;

    let owner = sesame_types::v1::exact::driver::Governance::start();
    let digest = |policy: &WorkspaceStorageSpec| plan_digest::<Specification, _>(&owner, policy);
    // `{0: h'/aaa..', 1: h'test', 2: {0: 1, 1: 0}, 3: 0, 4: h'Workspace',
    //   5: false, 6: 0o755, 7: 0, 8: 0}`: the mount point fills what the
    // other fields leave.
    let prefix = [0xa9, 0x00, 0x5a];
    let suffix = b"\x01\x44test\x02\xa2\x00\x01\x01\x00\x03\x00\x04\x49Workspace\x05\xf4\
        \x06\x19\x01\xed\x07\x00\x08\x00";
    let length = owner.scope::<Specification>().bytes() - prefix.len() - 4 - suffix.len();
    let mut path = format!("/{}", "a".repeat(length - 1));
    let mut policy = spec();
    policy.mount_point = WorkspaceMountPoint::new(path.as_str()).unwrap();
    assert_eq!(
        digest(&policy).unwrap(),
        digest_of(&[&prefix, &stated(length), path.as_bytes(), suffix])
    );
    path.push('a');
    policy.mount_point = WorkspaceMountPoint::new(path.as_str()).unwrap();
    assert!(matches!(digest(&policy), Err(CoordinatorError::Digest)));
}

#[test]
fn ordered_effect_limit_includes_the_lists_head_and_preserves_order() {
    use super::{OrderedEffects, plan_digest};

    let owner = sesame_types::v1::exact::driver::Governance::start();
    let digest = |effects: &[StorageEffect]| plan_digest::<OrderedEffects, _>(&owner, effects);
    // Each effect is its number, one byte: mount is 4, destroy 13 and
    // configure-mount-point 1.
    let count = TRANSCRIPT - 5;
    let mut effects = vec![StorageEffect::Mount; count - 2];
    effects.extend([
        StorageEffect::DestroyStorage,
        StorageEffect::ConfigureMountPoint,
    ]);
    let committed = digest(&effects).unwrap();
    assert_eq!(
        committed,
        digest_of(&[
            &[0x9a],
            &stated(count),
            &vec![0x04; count - 2],
            &[0x0d, 0x01]
        ])
    );
    // The same effects in another order are another commitment.
    effects.swap(count - 2, count - 1);
    assert_ne!(digest(&effects).unwrap(), committed);
    effects.push(StorageEffect::Mount);
    assert!(matches!(digest(&effects), Err(CoordinatorError::Digest)));
}

#[test]
fn partial_evidence_encoding_cannot_publish_a_plan() {
    // A single issuance is possible. An orphaned ready entry would
    // consume this entropy and prevent the follow-up plan from issuing.
    let entropy = FakeEntropy::new();
    entropy.push(vec![1; 32]);
    let h = Harness::new(FakeJournal::new(), entropy);
    h.backend.queue_evidence(FakeEvidence::refused());
    h.backend.queue_plan(derived(create_actions()));
    assert!(matches!(
        h.coordinator.prepare(&client(), &spec()),
        Err(CoordinatorError::Digest)
    ));
    stopped_before_authorization(&h);
    let plan = prepare(&h);
    h.authorizer.grant();
    queue_successful_apply(&h);
    apply(&h, &client(), &plan).unwrap();
    assert_eq!(h.backend.applied(), ["create"]);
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

    let outcome = apply(&h, &client(), &plan).unwrap();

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
    apply(&h, &client(), &plan).unwrap();
    let Some(JournalEvent::Established { intent }) = h.journal.events().into_iter().next() else {
        panic!("first event must be Established");
    };
    assert_eq!(intent.recovery_principal, client().recovery_principal());
    // Every field of an intent, named: none is the live principal, and the
    // durable one has no audit session among its own.
    let crate::v1::journal::OperationIntent {
        operation_id: _,
        plan_id: _,
        recovery_principal,
        canonical_spec: _,
        spec_digest: _,
        evidence_digest: _,
        effect_digest: _,
        effects: _,
        storage_identity: _,
        protocol_version: _,
        backend_version: _,
        actions: _,
    } = intent;
    assert!(matches!(
        recovery_principal,
        sesame_storage_types::v1::authorization::principal::RecoveryPrincipal::MacOs {
            code: _,
            effective_uid: _,
        }
    ));
}

#[test]
fn replay_after_consumption_is_rejected() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    let token = PlanToken::from_entropy([1; 32]);
    h.authorizer.grant();
    queue_successful_apply(&h);
    apply(&h, &client(), &plan).unwrap();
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
    stopped_before_authorization(&h);
}

#[test]
fn wrong_principal_or_session_is_rejected_before_authorization() {
    let h = harness();
    let plan = prepare(&h);
    let other_session = client().with_session(9);
    assert!(apply(&h, &other_session, &plan).is_err());
    stopped_before_authorization(&h);
}

#[test]
fn concurrent_mutation_is_busy() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    let _held = h.coordinator.exclusive().unwrap();
    assert!(matches!(
        apply(&h, &client(), &plan),
        Err(CoordinatorError::MutationBusy)
    ));
    stopped_before_authorization(&h);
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
        apply(&h, &client(), &plan),
        Err(CoordinatorError::MutationLockPoisoned)
    ));
    stopped_before_authorization(&h);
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
        match apply(&h, &client(), &plan) {
            Err(CoordinatorError::Authorization(error)) => {
                assert_eq!(error.refusal, refusal);
                assert_eq!(error.source.to_string(), "injected native refusal");
            }
            other => panic!("expected authorization error, got {other:?}"),
        }
        assert_eq!(plan_state(&h, &plan_id), PlanState::Ready);
        assert_eq!(h.authorizer.observed().len(), 1, "{refusal:?}");
        assert_eq!(calls_after_prepare(&h), [], "{refusal:?}");
        no_intent_or_mutation(&h);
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
        apply(&h, &client(), &plan),
        Err(CoordinatorError::AuthorizationClassificationDrift { .. })
    ));
    stopped_before_authorization(&h);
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
    let mut h = harness();
    let clock = h.clock.clone();
    h.coordinator.authorizer = Arc::new(SlowAuthorizer { clock });
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    assert!(matches!(
        apply(&h, &client(), &plan),
        Err(CoordinatorError::ExpiredAfterAuthorization)
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Cancelled);
    assert_eq!(calls_after_prepare(&h), []);
    no_intent_or_mutation(&h);
}

// ============================================================================
// Drift after authorization cancels
// ============================================================================

#[test]
fn plan_and_durable_intent_commit_the_same_evidence_transcript() {
    let h = harness();
    h.backend.queue_inspection(&[0, 42, 255]);
    h.backend.queue_plan(derived(create_actions()));
    let plan = h.coordinator.prepare(&client(), &spec()).unwrap();
    // The fake's evidence is committed to as one byte string: `h'002aff'`.
    let expected = digest_of(&[&[0x43, 0x00, 0x2a, 0xff]]);
    assert_eq!(plan.evidence_digest(), &expected);
    h.authorizer.grant();
    h.backend.queue_inspection(&[0, 42, 255]);
    h.backend.queue_plan(derived(create_actions()));
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
    apply(&h, &client(), &plan).unwrap();
    assert!(matches!(
        h.journal.events().first(),
        Some(JournalEvent::Established { intent }) if intent.evidence_digest == expected
    ));
}

#[test]
fn equal_transcripts_cannot_hide_different_observations() {
    let h = harness();
    let plan = prepare(&h);
    let id = *plan.plan_id();
    h.authorizer.grant();
    h.backend
        .queue_evidence(FakeEvidence::omitted_field(b"evidence-1"));
    assert!(matches!(
        apply(&h, &client(), &plan),
        Err(CoordinatorError::EvidenceDrift)
    ));
    assert_eq!(plan_state(&h, &id), PlanState::Cancelled);
    assert_eq!(calls_after_prepare(&h), [BackendCall::Inspect]);
    no_intent_or_mutation(&h);
}

#[test]
fn encoding_refusal_releases_the_reservation_without_disclosing_adapter_details() {
    let h = harness();
    let (id, token, _) = prepare(&h).approve().into_parts();
    h.backend.queue_evidence(FakeEvidence::refused());
    let attempt = || {
        h.authorizer.grant();
        h.coordinator
            .apply(&client(), &id, &token, &AuthorizationEvidence::default())
    };
    let error = attempt().unwrap_err();
    assert_eq!(error.to_string(), "plan commitment encoding failed");
    assert_eq!(plan_state(&h, &id), PlanState::Ready);
    assert_eq!(calls_after_prepare(&h), [BackendCall::Inspect]);
    no_intent_or_mutation(&h);
    queue_successful_apply(&h);
    attempt().unwrap();
    assert_eq!(h.backend.applied(), ["create"]);
}

#[test]
fn evidence_drift_cancels_without_intent() {
    let h = harness();
    let plan = prepare(&h);
    let plan_id = *plan.plan_id();
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-2");
    assert!(matches!(
        apply(&h, &client(), &plan),
        Err(CoordinatorError::EvidenceDrift)
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Cancelled);
    no_intent_or_mutation(&h);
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
        apply(&h, &client(), &plan),
        Err(CoordinatorError::EffectDrift)
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Cancelled);
    no_intent_or_mutation(&h);
}

#[test]
fn conflict_on_reinspection_cancels_even_with_unchanged_evidence() {
    let h = harness();
    let plan = prepare(&h);
    let id = *plan.plan_id();
    h.authorizer.grant();
    h.backend
        .queue_inspection_state(state(StorageAvailability::Conflicting), b"evidence-1");
    assert!(matches!(
        apply(&h, &client(), &plan),
        Err(CoordinatorError::Conflict { .. })
    ));
    assert_eq!(calls_after_prepare(&h), [BackendCall::Inspect]);
    assert_eq!(plan_state(&h, &id), PlanState::Cancelled);
    no_intent_or_mutation(&h);
}

#[test]
fn expiry_during_materialization_prevents_establishment() {
    let h = harness();
    let plan = prepare(&h);
    let id = *plan.plan_id();
    h.authorizer.grant();
    queue_successful_apply(&h);
    h.backend
        .delay_materialization(h.clock.clone(), PLAN_LIFETIME);
    assert!(matches!(
        apply(&h, &client(), &plan),
        Err(CoordinatorError::ExpiredAfterAuthorization)
    ));
    assert!(matches!(
        calls_after_prepare(&h).as_slice(),
        [
            BackendCall::Inspect,
            BackendCall::Derive,
            BackendCall::PlanActions(_)
        ]
    ));
    assert_eq!(plan_state(&h, &id), PlanState::Cancelled);
    no_intent_or_mutation(&h);
}

#[test]
fn materialized_actions_must_match_the_authorized_effects() {
    let h = harness();
    let mut declared = derived(create_actions());
    declared.native_plan.0[0].effect = StorageEffect::DestroyStorage;
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(declared);
    let plan = h.coordinator.prepare(&client(), &spec()).unwrap();
    let id = *plan.plan_id();
    h.authorizer.grant();
    queue_successful_apply(&h);
    assert!(matches!(
        apply(&h, &client(), &plan),
        Err(CoordinatorError::EffectSemanticDrift)
    ));
    assert!(matches!(
        calls_after_prepare(&h).last(),
        Some(BackendCall::PlanActions(_))
    ));
    no_intent_or_mutation(&h);
    assert_eq!(plan_state(&h, &id), PlanState::Cancelled);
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
        apply(&h, &client(), &plan),
        Err(CoordinatorError::StorageIdentityChanged)
    ));
    no_intent_or_mutation(&h);
    assert_eq!(plan_state(&h, &plan_id), PlanState::Cancelled);
}

#[test]
fn retryable_prepublication_failures_preserve_the_original_authority() {
    use crate::v1::test_seams::backend::REFUSE_CONDITION;

    for expected in [Phase::Inspect, Phase::Derive, Phase::Materialize] {
        let h = harness();
        let (id, token, _) = prepare(&h).approve().into_parts();
        let attempt = || {
            h.authorizer.grant();
            h.coordinator
                .apply(&client(), &id, &token, &AuthorizationEvidence::default())
        };
        if expected != Phase::Inspect {
            h.backend.queue_inspection(b"evidence-1");
        }
        if expected == Phase::Materialize {
            h.backend.queue_plan(derived(create_actions()));
            REFUSE_CONDITION.set(Some(1));
        }
        assert!(matches!(
            attempt(),
            Err(CoordinatorError::Backend { phase, .. }) if phase == expected
        ));
        assert_eq!(plan_state(&h, &id), PlanState::Ready);
        assert_eq!(REFUSE_CONDITION.get(), None);
        no_intent_or_mutation(&h);
        queue_successful_apply(&h);
        attempt().unwrap();
        assert_eq!(plan_state(&h, &id), PlanState::Consumed);
        assert_eq!(h.backend.applied(), ["create"]);
    }
}

#[test]
fn reinspection_cannot_substitute_native_actions_or_backend_attribution() {
    let h = harness();
    let plan = prepare(&h);
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    let mut replacement = derived(vec![action(
        "substitute",
        StorageEffect::CreateStorage,
        RecoveryPolicy::RetryIfPreconditionsUnchanged,
    )]);
    replacement.backend_version =
        sesame_types::v1::exact::identifier::Build::new("replacement-2").unwrap();
    h.backend.queue_plan(replacement);
    queue_converging_creation(&h);
    let outcome = apply(&h, &client(), &plan).unwrap();
    let restored = h
        .journal
        .reload()
        .operation(*outcome.operation_id())
        .unwrap()
        .unwrap();
    assert_eq!(restored.intent.backend_version.as_ref(), "fake-1");
    assert_eq!(restored.intent.actions, create_actions());
    assert_eq!(h.backend.applied(), ["create"]);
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
        apply(&h, &client(), &plan),
        Err(CoordinatorError::Journal(_))
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Ready);
    no_intent_or_mutation(&h);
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
        apply(&h, &client(), &plan),
        Err(CoordinatorError::Journal(_))
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Reserved);
    assert_eq!(h.backend.applied(), Vec::<String>::new());
    assert!(matches!(
        h.journal.events().as_slice(),
        [JournalEvent::Established { intent }] if intent.plan_id == plan_id
    ));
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
        apply(&h, &client(), &plan),
        Err(CoordinatorError::Journal(_))
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Reserved);
    no_intent_or_mutation(&h);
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
    assert!(apply(&h, &client(), &plan).is_err());
    assert_eq!(h.backend.applied(), Vec::<String>::new());
    assert!(matches!(
        h.journal.events().as_slice(),
        [JournalEvent::Established { .. }]
    ));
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
    h.backend
        .queue_execution("create", Ok(ActionOutcome::Executed));
    for _ in 0..8 {
        h.backend.queue_condition("create.post", false);
    }
    h.backend.queue_condition("create.pre", true);
    assert!(matches!(
        apply(&h, &client(), &plan),
        Err(CoordinatorError::RecoveryRequired { .. })
    ));
    assert_eq!(plan_state(&h, &plan_id), PlanState::Consumed);
    let events = h.journal.events();
    assert!(events.iter().any(|event| matches!(
        event,
        JournalEvent::Action {
            state: ActionState::Failed,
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
    let outcome = apply(&h, &client(), &plan).unwrap();
    assert_eq!(outcome.already_satisfied(), &[StorageEffect::CreateStorage]);
    assert_eq!(outcome.completed().len(), 0);
    assert_eq!(outcome.deferred().len(), 0);
    assert_eq!(h.backend.applied(), Vec::<String>::new());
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
        Ok(ActionOutcome::Deferred(DeferralReason::ApprovalRequired)),
    );
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
    let outcome = apply(&h, &client(), &plan).unwrap();
    assert_eq!(outcome.interruption(), InterruptionRequirement::Approval);
}

fn command_failure() -> sesame_storage_backend::v1::BackendError {
    sesame_storage_backend::v1::BackendError::CommandFailed {
        tool: "fake",
        exit_code: Some(1),
        stderr: "resource busy".into(),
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

fn file_journal(
    path: &std::path::Path,
) -> crate::v1::journal::FileJournal<FakeAction, FakeCondition> {
    use crate::v1::journal::{FileJournal, JournalIdentity};
    use sesame_platform_unix::v1::custody::CustodyPolicy;
    use sesame_types::v1::exact::identifier::{Build, ProductDomain};
    FileJournal::open(
        Arc::new(sesame_types::v1::exact::driver::Governance::start()),
        path,
        CustodyPolicy::user_private(),
        "journal",
        &JournalIdentity {
            product_domain: ProductDomain::new("io.example.test").unwrap(),
            helper_version: Build::new("test").unwrap(),
        },
    )
    .unwrap()
}

fn escaped_device_identity() -> StorageIdentity {
    use sesame_storage_types::v1::identity::{BackingIdentity, DeviceIdentifier, ResourceUuid};

    StorageIdentity::LinuxDedicated {
        filesystem_uuid: ResourceUuid::new(uuid::Uuid::from_u128(1)).unwrap(),
        luks_uuid: None,
        backing: BackingIdentity::Device {
            persistent_id: DeviceIdentifier::new("\"".repeat(255)).unwrap(),
            size_bytes: sesame_types::v1::exact::Positive::new(4096).unwrap(),
        },
    }
}

#[test]
fn reserved_outcomes_survive_identity_admission_and_reopen() {
    use sesame_platform_unix::v1::test_seams::CustodyRoot;
    use sesame_storage_types::v1::operation::ActionId;

    enum Case {
        Success,
        Failure,
        EscapedIdentity,
        RefusedIdentity,
    }
    for case in [
        Case::Success,
        Case::Failure,
        Case::EscapedIdentity,
        Case::RefusedIdentity,
    ] {
        let root = CustodyRoot::new();
        let open = || file_journal(root.path());
        let mut h = harness();
        h.coordinator.journal = Arc::new(open());
        let plan = prepare(&h);
        queue_apply_up_to_the_first_application(&h);
        h.backend
            .queue_execution("create", Ok(ActionOutcome::Executed));
        let observed_identity = match case {
            Case::Success | Case::Failure => None,
            Case::EscapedIdentity | Case::RefusedIdentity => Some(escaped_device_identity()),
        };
        for _ in 0..5 {
            h.backend.queue_condition_result(
                "create.post",
                sesame_storage_backend::v1::ConditionResult {
                    satisfied: !matches!(case, Case::Failure),
                    observed_identity: observed_identity.clone(),
                },
            );
        }
        h.backend.queue_condition("create.pre", true);
        h.backend.queue_final(true);
        if matches!(case, Case::RefusedIdentity) {
            crate::v1::journal::REFUSE_IDENTITY.set(true);
        }
        let result = apply(&h, &client(), &plan);
        assert!(!crate::v1::journal::REFUSE_IDENTITY.get());
        assert_eq!(h.backend.applied(), ["create"]);
        let (id, failure) = match result {
            Ok(outcome) => {
                assert!(matches!(case, Case::Success | Case::EscapedIdentity));
                assert_eq!(outcome.completed()[0].completion, Completion::Executed);
                (*outcome.operation_id(), None)
            }
            Err(CoordinatorError::RecoveryRequired {
                operation_id,
                failure,
            }) => (operation_id, Some(failure)),
            Err(error) => panic!("lost reserved outcome: {error}"),
        };
        drop(h);
        let operation = open().operation(id).unwrap().unwrap();
        if let Some(reason) = failure {
            assert_eq!(operation.state, OperationState::RecoveryRequired { reason });
        }
        let action = &operation.actions[&ActionId::new("create").unwrap()];
        match case {
            Case::Success | Case::EscapedIdentity => {
                assert_eq!(operation.state, OperationState::Completed);
                assert!(
                    matches!(action, ActionState::Completed { observed_identity: saved, .. }
                    if saved == &observed_identity)
                );
            }
            Case::Failure => {
                assert_eq!(failure, Some(super::OperationFailure::Application));
                assert!(matches!(action, ActionState::Failed));
            }
            Case::RefusedIdentity => {
                assert_eq!(failure, Some(super::OperationFailure::Indeterminate));
                assert!(matches!(action, ActionState::Indeterminate));
            }
        }
    }
}

#[test]
fn failed_outcome_write_leaves_started_for_recovery_without_repeating_the_effect() {
    let h = harness();
    let plan = prepare(&h);
    let id = *plan.plan_id();
    queue_apply_up_to_the_first_application(&h);
    h.backend
        .queue_execution("create", Ok(ActionOutcome::Executed));
    // No postcondition result: the executor must record Indeterminate.
    h.journal.fail_append(2, InjectedFailure::NotWritten);
    assert!(matches!(
        apply(&h, &client(), &plan),
        Err(CoordinatorError::Journal(
            crate::v1::traits::JournalAppendError::NotWritten { .. }
        ))
    ));
    assert_eq!(plan_state(&h, &id), PlanState::Consumed);
    assert!(matches!(
        h.journal.events().last(),
        Some(JournalEvent::Action {
            state: ActionState::Started,
            ..
        })
    ));
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
    assert!(matches!(
        h.coordinator.recover_on_startup().unwrap().as_slice(),
        [(_, crate::v1::recovery::StartupResult::Completed(outcome))]
            if outcome.completed()[0].completion == Completion::VerifiedOnRecovery
    ));
    assert_eq!(h.backend.applied(), ["create"]);
}

#[test]
fn late_completion_during_backoff_prevents_a_second_application() {
    let h = harness();
    let plan = prepare(&h);
    queue_apply_up_to_the_first_application(&h);
    h.backend.queue_execution("create", Err(command_failure()));
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);
    let outcome = apply(&h, &client(), &plan).unwrap();
    assert_eq!(
        outcome.completed()[0].completion,
        Completion::ConvergedAfterError
    );
    assert_eq!(h.backend.applied(), ["create"]);
    assert_eq!(h.clock.sleeps(), [Duration::from_millis(500)]);
}

#[test]
fn precondition_lost_during_backoff_allows_only_observation() {
    for converges in [false, true] {
        let h = harness();
        let plan = prepare(&h);
        queue_apply_up_to_the_first_application(&h);
        h.backend.queue_execution("create", Err(command_failure()));
        for unchanged in [true, false] {
            h.backend.queue_condition("create.post", false);
            h.backend.queue_condition("create.pre", unchanged);
        }
        for _ in 0..4 {
            h.backend.queue_condition("create.post", converges);
        }
        h.backend.queue_condition("create.pre", false);
        h.backend.queue_final(true);
        let result = apply(&h, &client(), &plan);
        assert_eq!(h.backend.applied(), ["create"]);
        if converges {
            assert_eq!(result.unwrap().completed().len(), 1);
            assert_eq!(h.clock.sleeps(), [Duration::from_millis(500)]);
        } else {
            assert!(matches!(
                result,
                Err(CoordinatorError::RecoveryRequired { .. })
            ));
            assert_eq!(h.clock.sleeps(), [Duration::from_millis(500); 4]);
            assert!(h.journal.events().iter().any(|event| matches!(
                event,
                JournalEvent::Action {
                    state: ActionState::Indeterminate,
                    ..
                }
            )));
        }
    }
}

#[test]
fn a_failed_command_is_applied_again_while_its_precondition_holds() {
    let h = harness();
    let plan = prepare(&h);
    queue_apply_up_to_the_first_application(&h);
    h.backend.queue_execution("create", Err(command_failure()));
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend
        .queue_execution("create", Ok(ActionOutcome::Executed));
    h.backend.queue_condition("create.post", true);
    h.backend.queue_final(true);

    let outcome = apply(&h, &client(), &plan).unwrap();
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
        apply(&h, &client(), &plan),
        Err(CoordinatorError::RecoveryRequired { .. })
    ));
    assert_eq!(h.backend.applied(), ["create"]);
    assert!(h.journal.events().iter().any(|event| matches!(
        event,
        JournalEvent::Action {
            state: ActionState::Indeterminate,
            ..
        }
    )));
}

fn prepare_create_then_mount(h: &Harness) -> WorkspaceStoragePlan {
    let create_then_mount = || {
        let mut actions = create_actions();
        actions.push(action(
            "mount",
            StorageEffect::Mount,
            RecoveryPolicy::RetryIfPreconditionsUnchanged,
        ));
        derived(actions)
    };
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(create_then_mount());
    let plan = h.coordinator.prepare(&client(), &spec()).unwrap();
    h.authorizer.grant();
    h.backend.queue_inspection(b"evidence-1");
    h.backend.queue_plan(create_then_mount());
    plan
}

#[test]
fn final_verification_refuses_every_incomplete_action_without_publishing_success() {
    use sesame_storage_types::v1::operation::ActionId;

    let h = harness();
    let plan = prepare_create_then_mount(&h);
    h.backend.queue_condition("create.post", true);
    h.backend.queue_condition("mount.post", true);
    h.backend.queue_final(true);
    let outcome = apply(&h, &client(), &plan).unwrap();
    let id = *outcome.operation_id();
    for prior in [
        None,
        Some(ActionState::Started),
        Some(ActionState::Failed),
        Some(ActionState::Indeterminate),
    ] {
        let mut events = h.journal.events();
        events.truncate(1);
        let retry = Harness::new(FakeJournal::from_events(events), FakeEntropy::new());
        let mut snapshot = retry.coordinator.operation(id).unwrap();
        // Break the prefix invariant while keeping its length and final
        // entry intact. The fast cursor alone cannot detect this snapshot.
        let satisfied = || ActionState::AlreadySatisfied {
            observed_identity: None,
        };
        snapshot
            .actions
            .insert(ActionId::new("mount").unwrap(), satisfied());
        let (first, state) =
            prior.map_or_else(|| ("foreign", satisfied()), |state| ("create", state));
        snapshot
            .actions
            .insert(ActionId::new(first).unwrap(), state);
        assert!(snapshot.next_incomplete().is_none());
        retry.backend.queue_final(true);
        assert!(matches!(
            retry.coordinator.finish_operation(&snapshot),
            Err(CoordinatorError::RecoveryRequired {
                operation_id,
                failure: super::OperationFailure::Verification,
            }) if operation_id == id
        ));
        assert_eq!(
            retry.journal.reload().operation(id).unwrap().unwrap().state,
            OperationState::RecoveryRequired {
                reason: super::OperationFailure::Verification,
            }
        );
        assert_eq!(retry.backend.applied(), Vec::<String>::new());
    }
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
            h.backend.queue_condition("create.post", false);
            h.backend.queue_condition("create.pre", true);
        }
    }
    h.backend.queue_condition("create.pre", true);

    let Err(CoordinatorError::RecoveryRequired {
        operation_id,
        failure: super::OperationFailure::Application,
    }) = apply(&h, &client(), &plan)
    else {
        panic!("expected a verified application failure");
    };
    assert_eq!(
        h.journal
            .reload()
            .operation(operation_id)
            .unwrap()
            .unwrap()
            .state,
        OperationState::RecoveryRequired {
            reason: super::OperationFailure::Application,
        }
    );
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
            state: ActionState::Failed,
            ..
        }
    )));
}

#[test]
fn the_identity_an_action_observes_is_given_to_the_actions_after_it() {
    let h = harness();
    let plan = prepare_create_then_mount(&h);

    let created =
        StorageIdentity::apfs(uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2)).unwrap();
    h.backend.queue_condition("create.post", false);
    h.backend.queue_condition("create.pre", true);
    h.backend
        .queue_execution("create", Ok(ActionOutcome::Executed));
    h.backend.queue_condition_result(
        "create.post",
        sesame_storage_backend::v1::ConditionResult {
            satisfied: true,
            observed_identity: Some(created.clone()),
        },
    );
    h.backend.queue_condition("mount.post", false);
    h.backend.queue_condition("mount.pre", true);
    h.backend
        .queue_execution("mount", Ok(ActionOutcome::Executed));
    h.backend.queue_condition("mount.post", true);
    h.backend.queue_final(true);
    apply(&h, &client(), &plan).unwrap();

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
        apply(&h, &client(), &plan),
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
    stopped_before_authorization(&h);
}

#[test]
fn status_is_restricted_to_the_recovery_principal() {
    let h = harness();
    let plan = prepare(&h);
    h.authorizer.grant();
    queue_successful_apply(&h);
    let outcome = apply(&h, &client(), &plan).unwrap();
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
