//! The contract as a procedure.
//!
//! [`converge`] drives one backend from the state it is in to the state a
//! specification asks for through the shared [`Executor`], and holds
//! every clause of [`StorageBackend`] on the way. A clause that does not
//! hold is a [`Violation`] naming the clause, the action, and what the
//! backend reported. Each backend's tests run it against that backend, so
//! the contract has one statement and every implementer is held to it.
//!
//! The procedure mutates whatever the backend manages. It is run against
//! a backend rooted where a test owns everything it touches.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use sesame_storage_types::v1::diagnostic::StorageDiagnostic;
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_storage_types::v1::operation::{ActionId, Step};
use sesame_storage_types::v1::outcome::DeferralReason;
use sesame_storage_types::v1::plan::{OperationId, StorageEffect};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;

use super::executor::{Execution, Executor};
use super::{ActionOutcome, BackendError, StorageBackend, Verification};

struct Effects<'a>(&'a [StorageEffect]);

impl std::fmt::Display for Effects<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[")?;
        for (index, effect) in self.0.iter().enumerate() {
            if index != 0 {
                f.write_str(", ")?;
            }
            write!(f, "{effect}")?;
        }
        f.write_str("]")
    }
}

/// A clause of the contract that a backend does not hold.
#[derive(Debug, thiserror::Error)]
pub enum Violation {
    /// The backend fails where the contract gives it nothing to fail on.
    #[error("{} failed", .step.name())]
    Backend {
        step: Step,
        #[source]
        source: BackendError,
    },
    /// The fixture holds the host unchanged between the two inspections.
    #[error("two inspections of an unchanged host disagree")]
    EvidenceNotReproducible,
    /// The effects a plan declares are the effects of its actions, in
    /// order. The declared effects are what is authorized.
    #[error("the plan declares effects {} and its actions have effects {}", Effects(.declared), Effects(.actual))]
    EffectsDisagree {
        declared: Vec<StorageEffect>,
        actual: Vec<StorageEffect>,
    },
    /// One plan and one operation give one list of actions: recovery
    /// names what the operation's first attempt named.
    #[error("the actions of operation {operation} differ between two materializations")]
    ActionsNotReproducible { operation: OperationId },
    /// An action identifier names one action of an operation.
    #[error("action identifier {action_id} names two actions of one operation")]
    DuplicateActionIdentifier { action_id: ActionId },
    /// An action is applied only where its precondition holds.
    #[error("the precondition of {action_id} does not hold before it is applied")]
    PreconditionUnmet { action_id: ActionId },
    /// An applied action's postcondition holds within its convergence
    /// policy.
    #[error(
        "the postcondition of {action_id} does not hold {}ms after it is applied \
         (the action's deadline is {}ms)", .waited.as_millis(), .deadline.as_millis()
    )]
    PostconditionUnmet {
        action_id: ActionId,
        waited: Duration,
        deadline: Duration,
    },
    /// The action takes effect only after something outside the
    /// procedure. The procedure stops; nothing is wrong with the backend.
    #[error("{action_id} is deferred ({})", .reason.interruption())]
    Deferred {
        action_id: ActionId,
        reason: DeferralReason,
    },
    /// After every action, the whole state is the one asked for.
    #[error("the final state is not verified after every action is applied")]
    FinalStateUnverified { diagnostics: Vec<StorageDiagnostic> },
    /// A converged backend plans nothing.
    #[error("a fresh plan after convergence still has effects {}", Effects(.effects))]
    NotAFixedPoint { effects: Vec<StorageEffect> },
    /// Evidence covers what the plan depends on: actions that changed the
    /// state change the evidence, or drift between authorization and
    /// execution goes unseen.
    #[error("{applied} action(s) are applied and the evidence is unchanged")]
    EvidenceBlindToItsOwnEffects { applied: usize },
}

/// What a backend that holds the contract is brought to.
#[derive(Debug)]
pub struct Converged {
    /// The identifiers of the actions applied, in order.
    pub applied: Vec<String>,
    /// The final verification, with `all_satisfied` true.
    pub verification: Verification,
}

fn backend(step: Step) -> impl FnOnce(BackendError) -> Violation {
    move |source| Violation::Backend { step, source }
}

/// Bring `backend` to what `spec` asks for as `operation`, holding the
/// contract at every step.
///
/// # Errors
///
/// The first clause that does not hold, or [`Violation::Deferred`] when
/// an action waits on something outside the procedure.
pub fn converge<B: StorageBackend>(
    subject: &B,
    spec: &WorkspaceStorageSpec,
    operation: &OperationId,
) -> Result<Converged, Violation> {
    let inspect = || subject.inspect(spec).map_err(backend(Step::Inspect));
    let (_, before) = inspect()?;
    if before != inspect()?.1 {
        return Err(Violation::EvidenceNotReproducible);
    }

    let plan = subject
        .derive_plan(spec, &before)
        .map_err(backend(Step::DerivePlan))?;
    let actions = subject
        .plan_actions(&plan.native_plan, operation)
        .map_err(backend(Step::PlanActions))?;
    if !super::effects_match(&plan.effects, &actions) {
        return Err(Violation::EffectsDisagree {
            declared: plan.effects,
            actual: actions.iter().map(|action| action.effect).collect(),
        });
    }
    let rematerialized = subject
        .plan_actions(&plan.native_plan, operation)
        .map_err(backend(Step::PlanActions))?;
    if actions != rematerialized {
        return Err(Violation::ActionsNotReproducible {
            operation: *operation,
        });
    }
    let mut seen = BTreeSet::new();
    for action in &actions {
        if !seen.insert(action.action_id.as_str()) {
            return Err(Violation::DuplicateActionIdentifier {
                action_id: action.action_id.clone(),
            });
        }
    }

    // The identity the operation holds, as the driver keeps it: the
    // plan's until an action observes one, then the latest observed.
    let mut established = plan.storage_identity;
    let mut applied = Vec::with_capacity(actions.len());
    for action in &actions {
        let executor = Executor {
            backend: subject,
            spec,
            action,
            established: established.as_ref(),
        };
        if let Some(observed) = apply(&executor, &mut applied)? {
            established = Some(observed);
        }
    }

    let verification = subject
        .verify_final(spec, established.as_ref())
        .map_err(backend(Step::VerifyFinal))?;
    if !verification.all_satisfied {
        return Err(Violation::FinalStateUnverified {
            diagnostics: verification.state.diagnostics,
        });
    }

    let (_, after) = inspect()?;
    if !applied.is_empty() && after == before {
        return Err(Violation::EvidenceBlindToItsOwnEffects {
            applied: applied.len(),
        });
    }
    let remaining = subject
        .derive_plan(spec, &after)
        .map_err(backend(Step::DerivePlan))?;
    if !remaining.effects.is_empty() {
        return Err(Violation::NotAFixedPoint {
            effects: remaining.effects,
        });
    }

    Ok(Converged {
        applied,
        verification,
    })
}

/// Record actual attempts and project the executor's evidence onto contract clauses.
fn apply<B: StorageBackend>(
    executor: &Executor<'_, B>,
    applied: &mut Vec<String>,
) -> Result<Option<StorageIdentity>, Violation> {
    let action_id = || executor.action.action_id.clone();
    let admit = || {
        applied.push(executor.action.action_id.as_str().to_owned());
        Ok::<_, Violation>(())
    };
    match executor.execute(admit, Instant::now, std::thread::sleep)? {
        Execution::InspectionFailed(source) | Execution::ObservationLost(source) => {
            Err(backend(Step::InspectCondition)(source))
        }
        Execution::AlreadySatisfied(post) => Ok(post.observed_identity),
        Execution::PreconditionChanged => Err(Violation::PreconditionUnmet {
            action_id: action_id(),
        }),
        Execution::Attempted {
            command,
            post,
            waited,
        } => match command.map_err(backend(Step::ApplyAction))? {
            ActionOutcome::Deferred(reason) if post.satisfied => Err(Violation::Deferred {
                action_id: action_id(),
                reason,
            }),
            ActionOutcome::Executed if post.satisfied => Ok(post.observed_identity),
            ActionOutcome::Executed | ActionOutcome::Deferred(_) => {
                Err(Violation::PostconditionUnmet {
                    action_id: action_id(),
                    waited,
                    deadline: executor.action.convergence.deadline(),
                })
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, TryClone, TryReserveError};
    use sesame_storage_types::v1::plan::InterruptionRequirement;
    use sesame_storage_types::v1::recovery::{ConvergencePolicy, RecoveryPolicy};
    use sesame_storage_types::v1::scope::AccountName;
    use sesame_storage_types::v1::state::{
        BootIntegrationState, EncryptionState, MountState, OwnershipState, StorageAvailability,
        StorageHealth, StorageIdentityState, WorkspaceStorageCapabilities, WorkspaceStorageState,
    };

    use super::super::{
        ConditionResult, DerivedPlan, InvalidIntent, NativeAction, NativeIntent, ReplayError,
        StoredAction,
    };
    use super::*;
    use sesame_types::v1::exact::{self, EncodeError, Payload};

    /// One clause the model backend breaks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        None,
        EvidenceChangesPerCall,
        EffectNotDeclared,
        ActionsDifferPerCall,
        TwoActionsOneIdentifier,
        PreconditionNeverHolds,
        ActionDoesNothing,
        ActionDefers,
        DefersWithoutEffect,
        FinalNeverVerified,
        PlansAfterConvergence,
        EvidenceIgnoresState,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Make {
        Thing,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Is {
        Made(bool),
    }

    /// The durable form of both intents: a number.
    #[derive(PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
    struct Code(u8);

    impl Payload for Code {
        type Storage = Vec<u8>;
    }

    impl Payload for Make {
        type Storage = Vec<u8>;
    }

    impl Payload for Is {
        type Storage = Vec<u8>;
    }

    thread_local! {
        static RELEASES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static REMAINING: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    }

    fn acquire() -> Result<(), TryReserveError> {
        if let Some(left) = REMAINING.take() {
            if left == 0 {
                return Vec::<u8>::new().try_reserve_exact(usize::MAX);
            }
            REMAINING.set(Some(left - 1));
        }
        Ok(())
    }

    #[test]
    fn explicit_retirement_and_ordinary_drop_share_one_release_per_native_field() {
        use super::super::OwnedIntent;

        fn retire<T: NativeIntent>(field: OwnedIntent<T>, explicit: bool) {
            if explicit {
                field.reclaim();
            } else {
                drop(field);
            }
        }

        for mask in 0_u8..8 {
            RELEASES.set(0);
            let NativeAction {
                action,
                precondition,
                postcondition,
                ..
            } = Model::action("release");
            assert_eq!(RELEASES.get(), 0);
            retire(action, mask & 1 != 0);
            assert_eq!(RELEASES.get(), 1);
            retire(precondition, mask & 2 != 0);
            assert_eq!(RELEASES.get(), 2);
            retire(postcondition, mask & 4 != 0);
            assert_eq!(RELEASES.get(), 3);
        }
    }

    #[test]
    fn retiring_an_unpublished_action_reclaims_its_fields() {
        RELEASES.set(0);
        let action = Model::action("pending");
        assert_eq!(format!("{:?}", action.action), "Thing");
        assert_eq!(format!("{:?}", action.precondition), "Made(false)");
        let pending = async move {
            std::future::pending::<()>().await;
            action
        };
        assert_eq!(RELEASES.get(), 0);
        drop(pending);
        assert_eq!(RELEASES.get(), 3);
    }

    #[test]
    fn refusal_reclaims_only_the_acquired_native_fields() {
        let source = vec![Model::action("first"), Model::action("second")];
        for admitted in 0..6 {
            RELEASES.set(0);
            REMAINING.set(Some(admitted));
            assert!(source.try_clone().is_err());
            assert_eq!(RELEASES.get(), admitted);
            assert_eq!(REMAINING.get(), None);
            let retained = source.try_clone().unwrap();
            assert_eq!(retained, source);
            for (copy, original) in retained.into_iter().zip(&source) {
                assert_ne!(
                    copy.action_id.as_str().as_ptr(),
                    original.action_id.as_str().as_ptr()
                );
                drop(copy);
            }
            assert_eq!(RELEASES.get(), admitted + 6);
        }
    }

    impl TryClone for Make {
        fn try_clone(&self) -> Result<Self, TryReserveError> {
            acquire()?;
            Ok(Self::Thing)
        }
    }

    impl TryClone for Is {
        fn try_clone(&self) -> Result<Self, TryReserveError> {
            acquire()?;
            let Self::Made(value) = self;
            Ok(Self::Made(*value))
        }
    }

    impl NativeIntent for Make {
        type Durable = Code;

        fn durable(&self) -> &Code {
            &Code(2)
        }

        fn replay(stored: &Code) -> Result<Self, ReplayError> {
            if stored.0 == 2 {
                Ok(Self::Thing)
            } else {
                Err(InvalidIntent.into())
            }
        }

        fn reclaim(self) {
            RELEASES.set(RELEASES.get() + 1);
        }
    }

    impl NativeIntent for Is {
        type Durable = Code;

        fn durable(&self) -> &Code {
            match self {
                Self::Made(false) => &Code(0),
                Self::Made(true) => &Code(1),
            }
        }

        fn replay(stored: &Code) -> Result<Self, ReplayError> {
            match stored.0 {
                0 => Ok(Self::Made(false)),
                1 => Ok(Self::Made(true)),
                _ => Err(InvalidIntent.into()),
            }
        }

        fn reclaim(self) {
            RELEASES.set(RELEASES.get() + 1);
        }
    }

    impl sesame_types::v1::exact::driver::Contract for NativeAction<Make, Is> {
        const BYTES: usize = 1024;
    }

    /// `{0: "make", 1: 0, 2: 2, 3: 0, 4: 1, 5: 1,
    ///   6: {0: {0: 0, 1: 0}, 1: {0: 0, 1: 0}}}`: [`Model::action`] named
    /// `make`, its intents the codes 2, 0 and 1 at bytes 10, 12 and 14.
    const RECORDED: &[u8] = b"\xa7\x00\x64make\x01\x00\x02\x02\x03\x00\x04\x01\x05\x01\
        \x06\xa2\x00\xa2\x00\x00\x01\x00\x01\xa2\x00\x00\x01\x00";

    /// An action is recorded as its intents' durable forms, within its
    /// bound. A record is lent: the native action is replayed from it into
    /// storage of its own, and an intent outside its domain replays to
    /// nothing, reclaiming what was replayed before it.
    #[test]
    fn an_intent_is_recorded_in_its_durable_form_and_replayed_from_a_lent_record() {
        use sesame_types::v1::exact::test_seams::{complete, refuses};

        let action = Model::action("make");
        let owner = sesame_types::v1::exact::driver::Governance::start();
        let scope = owner.scope::<NativeAction<Make, Is>>();
        assert_eq!(exact::encode_bounded(&scope, &action).unwrap(), RECORDED);
        let length = RECORDED.len();
        assert_eq!(
            exact::encode_bounded(&scope.within_transport(length), &action).unwrap(),
            RECORDED
        );
        assert!(matches!(
            exact::encode_bounded(&scope.within_transport(length - 1), &action),
            Err(EncodeError::TooLarge)
        ));
        complete(RECORDED, |stored: &StoredAction<Make, Is>| {
            let replayed = NativeAction::<Make, Is>::replay(stored).unwrap();
            assert_eq!(replayed, action);
            assert_ne!(
                replayed.action_id.as_str().as_ptr(),
                stored.action_id.as_str().as_ptr()
            );
            RELEASES.set(0);
            drop(replayed);
            assert_eq!(RELEASES.get(), 3);
        });
        for (replayed_before, (field, at)) in
            [("action", 10), ("precondition", 12), ("postcondition", 14)]
                .into_iter()
                .enumerate()
        {
            let mut invalid = RECORDED.to_vec();
            invalid[at] = 3;
            complete(&invalid, |stored: &StoredAction<Make, Is>| {
                RELEASES.set(0);
                assert!(
                    matches!(
                        NativeAction::<Make, Is>::replay(stored),
                        Err(ReplayError::Invalid(InvalidIntent))
                    ),
                    "{field}"
                );
                assert_eq!(RELEASES.get(), replayed_before, "{field}");
            });
        }
        // An eighth key, and a record with no convergence.
        let mut extended = RECORDED.to_vec();
        extended[0] = 0xa8;
        extended.extend([0x07, 0x00]);
        refuses::<StoredAction<Make, Is>>(&extended);
        let mut cut = RECORDED[..15 + 2].to_vec();
        cut[0] = 0xa6;
        refuses::<StoredAction<Make, Is>>(&cut);
    }

    /// The smallest backend that holds the contract: one thing, made or
    /// not. Each [`Fault`] breaks exactly one clause, so each
    /// [`Violation`] is seen for the clause it names.
    struct Model {
        made: Mutex<bool>,
        calls: AtomicU32,
        fault: Fault,
    }

    impl Model {
        fn with(fault: Fault) -> Self {
            Self {
                made: Mutex::new(false),
                calls: AtomicU32::new(0),
                fault,
            }
        }

        fn made(&self) -> bool {
            *self.made.lock().unwrap()
        }

        fn state(&self) -> WorkspaceStorageState {
            WorkspaceStorageState {
                availability: if self.made() {
                    StorageAvailability::Available
                } else {
                    StorageAvailability::Absent
                },
                identity: StorageIdentityState::None,
                mount: MountState::NotApplicable,
                encryption: EncryptionState::NotApplicable,
                ownership: OwnershipState::NotApplicable,
                boot: BootIntegrationState::NotApplicable,
                health: StorageHealth::Unknown,
                capabilities: WorkspaceStorageCapabilities {
                    global_mount: false,
                    boot_mount: false,
                    dedicated_encryption: false,
                    platform_encryption: false,
                    privilege_escalation: false,
                },
                diagnostics: if self.fault == Fault::FinalNeverVerified {
                    vec![StorageDiagnostic::MalformedIdentity]
                } else {
                    Vec::new()
                },
            }
        }

        fn action(id: &str) -> NativeAction<Make, Is> {
            NativeAction {
                action_id: ActionId::new(id).unwrap(),
                effect: StorageEffect::CreateStorage,
                action: Make::Thing.into(),
                precondition: Is::Made(false).into(),
                postcondition: Is::Made(true).into(),
                recovery: RecoveryPolicy::RetryIfPreconditionsUnchanged,
                convergence: ConvergencePolicy::IMMEDIATE,
            }
        }
    }

    #[derive(PartialEq, Eq, CBORBoundedEncodable)]
    struct Observation(bool);

    impl sesame_types::v1::exact::Payload for Observation {
        type Storage = Vec<u8>;
    }

    impl StorageBackend for Model {
        type Evidence = Observation;
        type NativePlan = bool;
        type Action = Make;
        type Condition = Is;

        fn inspect(
            &self,
            _: &WorkspaceStorageSpec,
        ) -> Result<(WorkspaceStorageState, Observation), BackendError> {
            let evidence = match self.fault {
                Fault::EvidenceChangesPerCall => self.calls.fetch_add(1, Ordering::Relaxed) != 0,
                Fault::EvidenceIgnoresState => false,
                _ => self.made(),
            };
            Ok((self.state(), Observation(evidence)))
        }

        fn derive_plan(
            &self,
            _: &WorkspaceStorageSpec,
            evidence: &Observation,
        ) -> Result<DerivedPlan<bool>, BackendError> {
            let makes = !evidence.0 || self.fault == Fault::PlansAfterConvergence;
            let effects = match self.fault {
                _ if !makes => Vec::new(),
                Fault::EffectNotDeclared => Vec::new(),
                Fault::TwoActionsOneIdentifier => vec![StorageEffect::CreateStorage; 2],
                _ => vec![StorageEffect::CreateStorage],
            };
            Ok(DerivedPlan {
                effects,
                risks: Vec::new(),
                interruption: InterruptionRequirement::None,
                native_plan: makes,
                storage_identity: None,
                backend_version: sesame_types::v1::exact::identifier::Build::new("model")
                    .expect("a fixed label"),
            })
        }

        fn plan_actions(
            &self,
            makes: &bool,
            _: &OperationId,
        ) -> Result<Vec<NativeAction<Make, Is>>, BackendError> {
            if !*makes {
                return Ok(Vec::new());
            }
            Ok(match self.fault {
                Fault::ActionsDifferPerCall => {
                    let call = self.calls.fetch_add(1, Ordering::Relaxed);
                    vec![Self::action(&format!("make-{call}"))]
                }
                Fault::TwoActionsOneIdentifier => {
                    vec![Self::action("make"), Self::action("make")]
                }
                _ => vec![Self::action("make")],
            })
        }

        fn apply_action(
            &self,
            _: &Make,
            _: Option<&StorageIdentity>,
        ) -> Result<ActionOutcome, BackendError> {
            match self.fault {
                Fault::ActionDoesNothing => {}
                Fault::ActionDefers | Fault::DefersWithoutEffect => {
                    *self.made.lock().unwrap() = self.fault == Fault::ActionDefers;
                    return Ok(ActionOutcome::Deferred(DeferralReason::RebootRequired));
                }
                _ => *self.made.lock().unwrap() = true,
            }
            Ok(ActionOutcome::Executed)
        }

        fn inspect_condition(
            &self,
            _: &WorkspaceStorageSpec,
            condition: &Is,
            _: Option<&StorageIdentity>,
        ) -> Result<ConditionResult, BackendError> {
            let Is::Made(expected) = condition;
            let satisfied = self.made() == *expected && self.fault != Fault::PreconditionNeverHolds;
            Ok(ConditionResult {
                satisfied,
                observed_identity: None,
            })
        }

        fn verify_final(
            &self,
            _: &WorkspaceStorageSpec,
            _: Option<&StorageIdentity>,
        ) -> Result<Verification, BackendError> {
            Ok(Verification {
                state: self.state(),
                all_satisfied: self.made() && self.fault != Fault::FinalNeverVerified,
            })
        }
    }

    fn run(fault: Fault) -> Result<Converged, Violation> {
        let spec = WorkspaceStorageSpec::default_for_user(AccountName::new("test").unwrap());
        converge(&Model::with(fault), &spec, &OperationId::generate())
    }

    #[test]
    fn admission_refusal_prevents_mutation_and_satisfied_actions_never_seek_admission() {
        let model = Model::with(Fault::None);
        let spec = WorkspaceStorageSpec::default_for_user(AccountName::new("test").unwrap());
        let action = Model::action("make");
        let executor = Executor {
            backend: &model,
            spec: &spec,
            action: &action,
            established: None,
        };
        let refused = executor.execute(|| Err("not durable"), Instant::now, |_| panic!("wait"));
        assert!(matches!(refused, Err("not durable")));
        assert!(!model.made());

        *model.made.lock().unwrap() = true;
        let mut applied = Vec::new();
        assert_eq!(apply(&executor, &mut applied).unwrap(), None);
        assert_eq!(applied, Vec::<String>::new());
    }

    #[test]
    fn a_backend_that_holds_the_contract_converges_and_then_plans_nothing() {
        let converged = run(Fault::None).unwrap();
        assert_eq!(converged.applied, ["make"]);
        assert!(converged.verification.all_satisfied);

        let spec = WorkspaceStorageSpec::default_for_user(AccountName::new("test").unwrap());
        let model = Model::with(Fault::None);
        converge(&model, &spec, &OperationId::generate()).unwrap();
        let again = converge(&model, &spec, &OperationId::generate()).unwrap();
        assert!(
            again.applied.is_empty(),
            "a converged backend applies nothing"
        );
    }

    #[test]
    fn conformance_reports_ordered_effects_and_required_interruption() {
        assert_eq!(
            run(Fault::EffectNotDeclared).unwrap_err().to_string(),
            "the plan declares effects [] and its actions have effects [Create workspace storage]"
        );
        assert_eq!(
            Effects(&[StorageEffect::Mount, StorageEffect::Mount]).to_string(),
            "[Mount workspace, Mount workspace]"
        );
        assert_eq!(
            run(Fault::ActionDefers).unwrap_err().to_string(),
            "make is deferred (reboot required)"
        );
    }

    #[test]
    fn each_broken_clause_is_the_violation_that_names_it() {
        assert!(matches!(
            run(Fault::EvidenceChangesPerCall),
            Err(Violation::EvidenceNotReproducible)
        ));
        assert!(matches!(
            run(Fault::EffectNotDeclared),
            Err(Violation::EffectsDisagree { declared, actual })
                if declared.is_empty() && actual == [StorageEffect::CreateStorage]
        ));
        assert!(matches!(
            run(Fault::ActionsDifferPerCall),
            Err(Violation::ActionsNotReproducible { .. })
        ));
        assert!(matches!(
            run(Fault::TwoActionsOneIdentifier),
            Err(Violation::DuplicateActionIdentifier { action_id }) if action_id.as_str() == "make"
        ));
        assert!(matches!(
            run(Fault::PreconditionNeverHolds),
            Err(Violation::PreconditionUnmet { action_id }) if action_id.as_str() == "make"
        ));
        for fault in [Fault::ActionDoesNothing, Fault::DefersWithoutEffect] {
            assert!(matches!(
                run(fault),
                Err(Violation::PostconditionUnmet { action_id, .. }) if action_id.as_str() == "make"
            ));
        }
        assert!(matches!(
            run(Fault::ActionDefers),
            Err(Violation::Deferred {
                reason: DeferralReason::RebootRequired,
                action_id,
            }) if action_id.as_str() == "make"
        ));
        assert!(matches!(
            run(Fault::FinalNeverVerified),
            Err(Violation::FinalStateUnverified { diagnostics })
                if diagnostics == [StorageDiagnostic::MalformedIdentity]
        ));
        assert!(matches!(
            run(Fault::PlansAfterConvergence),
            Err(Violation::NotAFixedPoint { effects }) if effects == [StorageEffect::CreateStorage]
        ));
        assert!(matches!(
            run(Fault::EvidenceIgnoresState),
            Err(Violation::EvidenceBlindToItsOwnEffects { applied: 1 })
        ));
    }
}
