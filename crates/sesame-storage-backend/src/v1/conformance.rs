//! The contract as a procedure.
//!
//! [`converge`] drives one backend from the state it is in to the state a
//! specification asks for, the way the engine's executor does, and holds
//! every clause of [`StorageBackend`] on the way. A clause that does not
//! hold is a [`Violation`] naming the clause, the action, and what the
//! backend reported. Each backend's tests run it against that backend, so
//! the contract has one statement and every implementer is held to it.
//!
//! The procedure mutates whatever the backend manages. It is run against
//! a backend rooted where a test owns everything it touches.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_storage_types::v1::outcome::DeferralReason;
use sesame_storage_types::v1::plan::{OperationId, StorageEffect};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;

use super::{ActionOutcome, BackendError, NativeAction, StorageBackend, Verification};

/// The part of the contract a backend call belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Inspect,
    EvidenceDigest,
    DerivePlan,
    PlanActions,
    InspectCondition,
    ApplyAction,
    VerifyFinal,
}

/// A clause of the contract that a backend does not hold.
#[derive(Debug, thiserror::Error)]
pub enum Violation {
    /// The backend fails where the contract gives it nothing to fail on.
    #[error("{step:?} fails: {source}")]
    Backend {
        step: Step,
        #[source]
        source: BackendError,
    },
    /// The digest is a function of the evidence: one evidence, one digest.
    #[error("two digests of one evidence differ")]
    DigestNotAFunctionOfEvidence,
    /// The effects a plan declares are the effects of its actions, in
    /// order. The declared effects are what is authorized.
    #[error("the plan declares effects {declared:?} and its actions have effects {actual:?}")]
    EffectsDisagree {
        declared: Vec<StorageEffect>,
        actual: Vec<StorageEffect>,
    },
    /// One plan and one operation give one list of actions: recovery
    /// names what the operation's first attempt named.
    #[error("the actions of operation {operation} differ between two materializations")]
    ActionsNotReproducible { operation: OperationId },
    /// An action identifier names one action of an operation.
    #[error("action identifier {action_id:?} names two actions of one operation")]
    DuplicateActionIdentifier { action_id: String },
    /// An action is applied only where its precondition holds.
    #[error("the precondition of {action_id:?} does not hold before it is applied: {detail}")]
    PreconditionUnmet { action_id: String, detail: String },
    /// An applied action's postcondition holds within its convergence
    /// policy.
    #[error(
        "the postcondition of {action_id:?} does not hold {waited:?} after it is applied \
         (the action's deadline is {deadline:?}): {detail}"
    )]
    PostconditionUnmet {
        action_id: String,
        waited: Duration,
        deadline: Duration,
        detail: String,
    },
    /// The action takes effect only after something outside the
    /// procedure. The procedure stops; nothing is wrong with the backend.
    #[error("{action_id:?} is deferred ({reason:?}): {detail}")]
    Deferred {
        action_id: String,
        reason: DeferralReason,
        detail: String,
    },
    /// After every action, the whole state is the one asked for.
    #[error("the final state is not verified after every action is applied: {detail}")]
    FinalStateUnverified { detail: String },
    /// A converged backend plans nothing.
    #[error("a fresh plan after convergence still has effects {effects:?}")]
    NotAFixedPoint { effects: Vec<StorageEffect> },
    /// Evidence covers what the plan depends on: actions that changed the
    /// state change the evidence, or drift between authorization and
    /// execution goes unseen.
    #[error("{applied} action(s) are applied and the evidence digest is unchanged")]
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
    let (_, evidence) = subject.inspect(spec).map_err(backend(Step::Inspect))?;
    let before = subject
        .evidence_digest(&evidence)
        .map_err(backend(Step::EvidenceDigest))?;
    let again = subject
        .evidence_digest(&evidence)
        .map_err(backend(Step::EvidenceDigest))?;
    if before != again {
        return Err(Violation::DigestNotAFunctionOfEvidence);
    }

    let plan = subject
        .derive_plan(spec, &evidence)
        .map_err(backend(Step::DerivePlan))?;
    let actions = subject
        .plan_actions(&plan.native_plan, operation)
        .map_err(backend(Step::PlanActions))?;
    let actual: Vec<StorageEffect> = actions.iter().map(|action| action.effect).collect();
    if plan.effects != actual {
        return Err(Violation::EffectsDisagree {
            declared: plan.effects,
            actual,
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
                action_id: action.action_id.as_str().to_owned(),
            });
        }
    }

    // The identity the operation holds, as the driver keeps it: the
    // plan's until an action observes one, then the latest observed.
    let mut established = plan.storage_identity.clone();
    let mut applied = Vec::with_capacity(actions.len());
    for action in &actions {
        if let Some(observed) = apply(subject, spec, action, established.as_ref())? {
            established = Some(observed);
        }
        applied.push(action.action_id.as_str().to_owned());
    }

    let verification = subject
        .verify_final(spec, established.as_ref())
        .map_err(backend(Step::VerifyFinal))?;
    if !verification.all_satisfied {
        return Err(Violation::FinalStateUnverified {
            detail: verification.detail,
        });
    }

    let (_, evidence) = subject.inspect(spec).map_err(backend(Step::Inspect))?;
    let after = subject
        .evidence_digest(&evidence)
        .map_err(backend(Step::EvidenceDigest))?;
    if !applied.is_empty() && after == before {
        return Err(Violation::EvidenceBlindToItsOwnEffects {
            applied: applied.len(),
        });
    }
    let remaining = subject
        .derive_plan(spec, &evidence)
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

/// Apply one action as the executor does: its precondition first, then
/// the action, then its postcondition within its convergence policy.
/// Returns the identity the postcondition observes.
fn apply<B: StorageBackend>(
    subject: &B,
    spec: &WorkspaceStorageSpec,
    action: &NativeAction<B::Action, B::Condition>,
    established: Option<&StorageIdentity>,
) -> Result<Option<StorageIdentity>, Violation> {
    let action_id = || action.action_id.as_str().to_owned();
    let precondition = subject
        .inspect_condition(spec, &action.precondition, established)
        .map_err(backend(Step::InspectCondition))?;
    if !precondition.satisfied {
        return Err(Violation::PreconditionUnmet {
            action_id: action_id(),
            detail: precondition.detail,
        });
    }
    match subject
        .apply_action(&action.action, established)
        .map_err(backend(Step::ApplyAction))?
    {
        ActionOutcome::Executed { .. } => {}
        ActionOutcome::Deferred { reason, detail } => {
            return Err(Violation::Deferred {
                action_id: action_id(),
                reason,
                detail,
            });
        }
    }
    let deadline = action.convergence.deadline();
    let started = Instant::now();
    loop {
        let postcondition = subject
            .inspect_condition(spec, &action.postcondition, established)
            .map_err(backend(Step::InspectCondition))?;
        if postcondition.satisfied {
            return Ok(postcondition.observed_identity);
        }
        let waited = started.elapsed();
        if waited >= deadline {
            return Err(Violation::PostconditionUnmet {
                action_id: action_id(),
                waited,
                deadline,
                detail: postcondition.detail,
            });
        }
        std::thread::sleep(action.convergence.poll_interval());
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    use serde::{Deserialize, Serialize};
    use sesame_storage_types::v1::operation::ActionId;
    use sesame_storage_types::v1::plan::{Digest, InterruptionRequirement};
    use sesame_storage_types::v1::recovery::{ConvergencePolicy, RecoveryPolicy};
    use sesame_storage_types::v1::scope::AccountName;
    use sesame_storage_types::v1::state::{
        BootIntegrationState, EncryptionState, MountState, OwnershipState, StorageAvailability,
        StorageHealth, StorageIdentityState, WorkspaceStorageCapabilities, WorkspaceStorageState,
    };

    use super::super::{ConditionResult, DerivedPlan};
    use super::*;

    /// One clause the model backend breaks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        None,
        DigestChangesPerCall,
        EffectNotDeclared,
        ActionsDifferPerCall,
        TwoActionsOneIdentifier,
        PreconditionNeverHolds,
        ActionDoesNothing,
        ActionDefers,
        FinalNeverVerified,
        PlansAfterConvergence,
        DigestIgnoresState,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    enum Make {
        Thing,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    enum Is {
        Made(bool),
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
                diagnostics: Vec::new(),
            }
        }

        fn action(id: &str) -> NativeAction<Make, Is> {
            NativeAction {
                action_id: ActionId::new(id).unwrap(),
                effect: StorageEffect::CreateStorage,
                action: Make::Thing,
                precondition: Is::Made(false),
                postcondition: Is::Made(true),
                recovery: RecoveryPolicy::RetryIfPreconditionsUnchanged,
                convergence: ConvergencePolicy::IMMEDIATE,
            }
        }
    }

    impl StorageBackend for Model {
        type Evidence = bool;
        type NativePlan = bool;
        type Action = Make;
        type Condition = Is;

        fn inspect(
            &self,
            _: &WorkspaceStorageSpec,
        ) -> Result<(WorkspaceStorageState, bool), BackendError> {
            Ok((self.state(), self.made()))
        }

        fn evidence_digest(&self, evidence: &bool) -> Result<Digest, BackendError> {
            let byte = match self.fault {
                Fault::DigestChangesPerCall => {
                    u8::try_from(self.calls.fetch_add(1, Ordering::Relaxed) % 251).unwrap()
                }
                Fault::DigestIgnoresState => 0,
                _ => u8::from(*evidence),
            };
            Ok(Digest::from_bytes([byte; 32]))
        }

        fn derive_plan(
            &self,
            _: &WorkspaceStorageSpec,
            evidence: &bool,
        ) -> Result<DerivedPlan<bool>, BackendError> {
            let makes = !*evidence || self.fault == Fault::PlansAfterConvergence;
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
                backend_version: "model".into(),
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
                Fault::ActionDefers => {
                    return Ok(ActionOutcome::Deferred {
                        reason: DeferralReason::RebootRequired,
                        detail: "takes effect at the next boot".into(),
                    });
                }
                _ => *self.made.lock().unwrap() = true,
            }
            Ok(ActionOutcome::Executed {
                detail: "made".into(),
            })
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
                detail: format!("made: {}", self.made()),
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
                detail: format!("made: {}", self.made()),
            })
        }
    }

    fn run(fault: Fault) -> Result<Converged, Violation> {
        let spec = WorkspaceStorageSpec::default_for_user(AccountName::new("test").unwrap());
        converge(&Model::with(fault), &spec, &OperationId::generate())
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
    fn each_broken_clause_is_the_violation_that_names_it() {
        assert!(matches!(
            run(Fault::DigestChangesPerCall),
            Err(Violation::DigestNotAFunctionOfEvidence)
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
            Err(Violation::DuplicateActionIdentifier { action_id }) if action_id == "make"
        ));
        assert!(matches!(
            run(Fault::PreconditionNeverHolds),
            Err(Violation::PreconditionUnmet { action_id, .. }) if action_id == "make"
        ));
        assert!(matches!(
            run(Fault::ActionDoesNothing),
            Err(Violation::PostconditionUnmet { action_id, .. }) if action_id == "make"
        ));
        assert!(matches!(
            run(Fault::ActionDefers),
            Err(Violation::Deferred {
                reason: DeferralReason::RebootRequired,
                ..
            })
        ));
        assert!(matches!(
            run(Fault::FinalNeverVerified),
            Err(Violation::FinalStateUnverified { .. })
        ));
        assert!(matches!(
            run(Fault::PlansAfterConvergence),
            Err(Violation::NotAFixedPoint { effects }) if effects == [StorageEffect::CreateStorage]
        ));
        assert!(matches!(
            run(Fault::DigestIgnoresState),
            Err(Violation::EvidenceBlindToItsOwnEffects { applied: 1 })
        ));
    }
}
