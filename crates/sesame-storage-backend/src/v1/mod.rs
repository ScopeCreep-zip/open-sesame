//! Helper-private platform storage backend contract.
//!
//! Backends inspect native evidence, derive exact native intent, and
//! declare each action's typed pre/postconditions, convergence, and
//! recovery semantics. The coordinator and executor own authority,
//! ordering, exclusion, authorization, journaling, and recovery.
//!
//! Native intent is typed end to end: actions and conditions are backend
//! associated types, recorded in the journal in each one's durable form,
//! never as an untyped value.
//!
//! This crate is the contract and nothing of either side of it. The
//! engine drives a backend; a native storage adapter is one; the helper
//! composes them. It links the storage vocabulary and no engine, adapter,
//! platform crate, or wire protocol, which the architecture test holds
//! from its manifest (`sesame-arch-tests`, `Role::Contract`).
//!
//! [`conformance`] is the contract as a procedure: every backend runs it.
//! [`enrollment`] is the record a backend that establishes a volume's
//! identity keeps through the store the helper gives it. [`specification`]
//! is what every backend reads from a specification the same way.

pub mod conformance;
pub mod enrollment;
pub mod executor;
pub mod specification;

use std::collections::TryReserveError;
use std::fmt::Debug;
use std::time::Duration;

use dcbor::bounded::encoding::{Instruction, Schema};
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, TryClone};
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_storage_types::v1::operation::ActionId;
use sesame_storage_types::v1::outcome::DeferralReason;
use sesame_storage_types::v1::plan::{
    InterruptionRequirement, OperationId, PlanRisk, StorageEffect,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::recovery::{ConvergencePolicy, RecoveryPolicy};
use sesame_storage_types::v1::state::WorkspaceStorageState;
use sesame_types::v1::exact::{Decode, Encode, Payload};

/// Backend failure. Details are privileged diagnostics; the transport
/// bounds and sanitizes them before they leave the helper.
#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    /// A native action or condition could not be retained before execution.
    #[error("native action storage unavailable")]
    Reservation(#[source] TryReserveError),
    /// Evidence could not be read; never interpreted as absence.
    #[error("inaccessible {subject}")]
    Inaccessible {
        subject: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Native evidence was present but malformed or incomplete.
    #[error("malformed {tool} evidence: {detail}")]
    MalformedEvidence { tool: &'static str, detail: String },
    /// A bounded native command did not finish.
    #[error("{operation} timed out after {}ms", .elapsed.as_millis())]
    Timeout {
        operation: &'static str,
        elapsed: Duration,
    },
    /// A native command exited unsuccessfully.
    #[error("{tool} failed (exit {})", .exit_code.map_or_else(|| "unavailable".to_owned(), |code| code.to_string()))]
    CommandFailed {
        tool: &'static str,
        exit_code: Option<i32>,
        stderr: String,
    },
    /// Local I/O on helper-owned state failed.
    #[error("{operation} failed")]
    Io {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
    /// Evidence contradicts itself or the persisted intent.
    #[error("inconsistent state: {detail}")]
    Inconsistent { detail: String },
}

/// A native action or condition, and the durable form it is recorded in.
///
/// The durable form is borrowed for the writer's life and encoded as it
/// stands. A recorded one is lent by whoever decoded it: replay makes the
/// native value from that borrow, in storage of its own, and must reject
/// values outside the native domain.
///
/// An admitted value is copied through [`TryClone`], which reports refused
/// storage and releases whatever was copied before it.
///
/// Intent is recorded in ordinary storage, so it is declared public: a type
/// that holds a secret can be neither an action nor a condition.
pub trait NativeIntent:
    Payload<Storage = Vec<u8>> + TryClone + Debug + Eq + Send + Sync + 'static
{
    type Durable: Payload<Storage = Vec<u8>> + Encode + Decode + Eq;

    fn durable(&self) -> &Self::Durable;

    /// The native value `stored` names: validated, and independent of the
    /// record it was read from.
    ///
    /// # Errors
    /// Refuses an invalid native target or condition before recovery, and
    /// a refused reservation of the value's own storage.
    fn replay(stored: &Self::Durable) -> Result<Self, ReplayError>;

    /// Consume the field exactly once on retirement. In-place reclamation
    /// skips Rust destructors, so that owner must invoke this operation
    /// explicitly. Ordinary Rust ownership delegates here through `OwnedIntent`.
    fn reclaim(self);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid native intent")]
pub struct InvalidIntent;

/// Why a recorded intent did not become a native value.
#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    /// The record names a value outside the native domain.
    #[error(transparent)]
    Invalid(#[from] InvalidIntent),
    /// The native value's own storage was refused.
    #[error("native intent storage unavailable")]
    Storage(#[from] TryReserveError),
}

/// A replayed or materialized field owns its cleanup immediately. Only the
/// durable representation participates in the enclosing record: the field is
/// encoded as its durable form and as nothing else.
#[derive(PartialEq, Eq)]
pub struct OwnedIntent<T: NativeIntent> {
    // Present until the consuming retirement or the destructor takes custody.
    value: Option<T>,
}

impl<T: NativeIntent> OwnedIntent<T> {
    /// Release an initialized field under a construction owner that skips
    /// destructors. Consuming the handle precludes further access or release.
    ///
    /// ```compile_fail,E0382
    /// use sesame_storage_backend::v1::{NativeIntent, OwnedIntent};
    /// fn twice<T: NativeIntent>(field: OwnedIntent<T>) {
    ///     field.reclaim();
    ///     field.reclaim();
    /// }
    /// ```
    pub fn reclaim(mut self) {
        self.retire();
    }

    fn retire(&mut self) {
        if let Some(value) = self.value.take() {
            value.reclaim();
        }
    }
}

impl<T: NativeIntent> Debug for OwnedIntent<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_ref().fmt(formatter)
    }
}

impl<T: NativeIntent> From<T> for OwnedIntent<T> {
    fn from(value: T) -> Self {
        Self { value: Some(value) }
    }
}

impl<T: NativeIntent> AsRef<T> for OwnedIntent<T> {
    fn as_ref(&self) -> &T {
        self.value
            .as_ref()
            .expect("only retirement takes the native field")
    }
}

/// The copy owns its own cleanup, as the source does its own.
impl<T: NativeIntent> TryClone for OwnedIntent<T> {
    fn try_clone(&self) -> Result<Self, TryReserveError> {
        self.as_ref().try_clone().map(Self::from)
    }
}

impl<T: NativeIntent> Drop for OwnedIntent<T> {
    fn drop(&mut self) {
        self.retire();
    }
}

impl<T: NativeIntent> Payload for OwnedIntent<T> {
    type Storage = Vec<u8>;
}

/// The field's one encoding is its durable form's.
impl<T: NativeIntent> Schema for OwnedIntent<T> {
    fn instruction(&self, index: usize) -> Instruction<'_> {
        self.as_ref().durable().instruction(index)
    }
}

/// One backend-derived action with its complete durable semantics, over how
/// its intent is held: `X` the action and `Y` its two conditions. A closed
/// record, the same keys whichever way it is held.
///
/// In memory it holds native values ([`NativeAction`]) and is encoded as
/// their durable forms. Read back, it holds those durable forms
/// ([`StoredAction`]), lent by whoever decoded it, and becomes native again
/// only through [`NativeAction::replay`]. A copy refused part way reclaims
/// the intents copied before the refusal.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct ActionRecord<X, Y> {
    #[cbor(n = 0)]
    pub action_id: ActionId,
    #[cbor(n = 1)]
    pub effect: StorageEffect,
    #[cbor(n = 2)]
    pub action: X,
    #[cbor(n = 3)]
    pub precondition: Y,
    #[cbor(n = 4)]
    pub postcondition: Y,
    #[cbor(n = 5)]
    pub recovery: RecoveryPolicy,
    #[cbor(n = 6)]
    pub convergence: ConvergencePolicy,
}

/// An action as the engine holds and executes it.
///
/// ```compile_fail,E0599
/// use sesame_storage_backend::v1::{NativeAction, NativeIntent};
/// fn duplicate<A: NativeIntent, C: NativeIntent>(action: NativeAction<A, C>) {
///     let _ = action.clone();
/// }
/// ```
pub type NativeAction<A, C> = ActionRecord<OwnedIntent<A>, OwnedIntent<C>>;

/// An action as a journal record holds it: each intent in its durable form.
pub type StoredAction<A, C> =
    ActionRecord<<A as NativeIntent>::Durable, <C as NativeIntent>::Durable>;

/// A record is public only where both kinds of intent it holds are.
///
/// ```compile_fail,E0277
/// use sesame_storage_backend::v1::ActionRecord;
/// use sesame_types::v1::exact::Payload;
/// struct Unclassified;
/// fn public<T: Payload<Storage = Vec<u8>>>() {}
/// public::<ActionRecord<Unclassified, Unclassified>>();
/// ```
impl<X: Payload<Storage = Vec<u8>>, Y: Payload<Storage = Vec<u8>>> Payload for ActionRecord<X, Y> {
    type Storage = Vec<u8>;
}

impl<A: NativeIntent, C: NativeIntent> NativeAction<A, C> {
    /// The action a record states, each intent replayed from its durable
    /// form into storage of its own: the record stays with whoever lent it.
    ///
    /// # Errors
    /// A convergence policy whose fields do not bound each other, the first
    /// intent outside its native domain, or a refused reservation. Intents
    /// already replayed are reclaimed.
    pub fn replay(stored: &StoredAction<A, C>) -> Result<Self, ReplayError> {
        // The record's shape bounds each field alone; this bounds them
        // together, before any native value is made.
        stored.convergence.admitted().map_err(|_| InvalidIntent)?;
        Ok(Self {
            action_id: stored.action_id.try_clone()?,
            effect: stored.effect,
            action: A::replay(&stored.action)?.into(),
            precondition: C::replay(&stored.precondition)?.into(),
            postcondition: C::replay(&stored.postcondition)?.into(),
            recovery: stored.recovery,
            convergence: stored.convergence,
        })
    }

    /// The ordered actions a record states, each replayed: none is published
    /// unless all are.
    ///
    /// # Errors
    /// As [`Self::replay`], for the first action refused. The actions before
    /// it are reclaimed.
    pub fn replay_all(stored: &[StoredAction<A, C>]) -> Result<Vec<Self>, ReplayError> {
        let mut replayed = Vec::new();
        replayed.try_reserve_exact(stored.len())?;
        for entry in stored {
            replayed.push(Self::replay(entry)?);
        }
        Ok(replayed)
    }
}

/// Ordered native actions materialized from one backend plan.
pub type NativeActions<A, C> = Vec<NativeAction<A, C>>;

/// Every materialized action must account for exactly one authorized effect
/// in the reviewed order, including repeated effects.
#[must_use]
pub fn effects_match<A: NativeIntent, C: NativeIntent>(
    effects: &[StorageEffect],
    actions: &[NativeAction<A, C>],
) -> bool {
    effects
        .iter()
        .copied()
        .eq(actions.iter().map(|action| action.effect))
}

/// Backend-derived plan.
#[derive(Debug, Clone)]
pub struct DerivedPlan<P> {
    pub effects: Vec<StorageEffect>,
    pub risks: Vec<PlanRisk>,
    /// Interruption the plan will require once applied.
    pub interruption: InterruptionRequirement,
    pub native_plan: P,
    pub storage_identity: Option<StorageIdentity>,
    /// The backend build that derived the plan, as its durable intent
    /// records it: a label under the build rule from where it is stated.
    pub backend_version: sesame_types::v1::exact::identifier::Build,
}

/// Result of executing one native action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionOutcome {
    /// The command finished; the postcondition decides success.
    Executed,
    /// The change takes effect only after `reason` is resolved.
    Deferred(DeferralReason),
}

/// Freshly inspected condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionResult {
    pub satisfied: bool,
    /// Stable identity observed while inspecting, recorded as the
    /// back-pointer for actions that establish identity.
    pub observed_identity: Option<StorageIdentity>,
}

/// Final whole-state verification.
#[derive(Debug, Clone)]
pub struct Verification {
    pub state: WorkspaceStorageState,
    pub all_satisfied: bool,
}

/// Platform storage backend.
pub trait StorageBackend: Send + Sync + 'static {
    /// Every fact used to derive intent participates in equality and encoding.
    /// The engine commits this value and compares fresh observations.
    type Evidence: Eq + Payload<Storage = Vec<u8>> + Encode + Send + Sync;
    type NativePlan: Send + Sync;
    type Action: NativeIntent;
    type Condition: NativeIntent;

    /// Inspect normalized state and native evidence.
    ///
    /// # Errors
    ///
    /// Evidence that cannot be established; never absence.
    fn inspect(
        &self,
        spec: &WorkspaceStorageSpec,
    ) -> Result<(WorkspaceStorageState, Self::Evidence), BackendError>;

    /// Derive effects and the helper-private native plan.
    ///
    /// # Errors
    ///
    /// Conflicts and unsupported configurations.
    fn derive_plan(
        &self,
        spec: &WorkspaceStorageSpec,
        evidence: &Self::Evidence,
    ) -> Result<DerivedPlan<Self::NativePlan>, BackendError>;

    /// Materialize exact actions for `operation`. Identity-establishing
    /// actions embed reservations derived from `operation` so recovery
    /// can resolve exactly what this operation created.
    ///
    /// # Errors
    ///
    /// Plans that cannot be materialized.
    fn plan_actions(
        &self,
        plan: &Self::NativePlan,
        operation: &OperationId,
    ) -> Result<NativeActions<Self::Action, Self::Condition>, BackendError>;

    /// Execute one exact native action.
    ///
    /// `established` is the storage identity the operation holds when the
    /// action runs: the latest one a completed action of the operation
    /// observed, and before any does, the one the plan was derived for.
    /// An action planned before its subject exists names "the storage
    /// this operation establishes" and takes its identity from here; the
    /// driver keeps it in its durable record, so it is the same after a
    /// restart.
    ///
    /// An action is safe to execute again while its precondition holds
    /// and its postcondition does not: the driver does so when the
    /// command fails, until the action's deadline.
    ///
    /// # Errors
    ///
    /// Command failure or timeout. The executor inspects the
    /// postcondition regardless.
    fn apply_action(
        &self,
        action: &Self::Action,
        established: Option<&StorageIdentity>,
    ) -> Result<ActionOutcome, BackendError>;

    /// Inspect one typed condition against fresh evidence. `established`
    /// is as for [`StorageBackend::apply_action`].
    ///
    /// # Errors
    ///
    /// Evidence that cannot be established.
    fn inspect_condition(
        &self,
        spec: &WorkspaceStorageSpec,
        condition: &Self::Condition,
        established: Option<&StorageIdentity>,
    ) -> Result<ConditionResult, BackendError>;

    /// Verify the complete final state.
    ///
    /// # Errors
    ///
    /// Evidence that cannot be established.
    fn verify_final(
        &self,
        spec: &WorkspaceStorageSpec,
        identity: Option<&StorageIdentity>,
    ) -> Result<Verification, BackendError>;
}

#[cfg(test)]
mod tests {
    use sesame_storage_types::v1::recovery::ConvergencePolicyError;

    use super::*;

    #[test]
    fn command_failure_keeps_stderr_local() {
        for (exit_code, label) in [(None, "unavailable"), (Some(7), "7")] {
            let error = BackendError::CommandFailed {
                tool: "probe",
                exit_code,
                stderr: "private-marker".into(),
            };
            assert_eq!(error.to_string(), format!("probe failed (exit {label})"));
        }
    }

    #[test]
    fn convergence_policy_rejects_unbounded_polling() {
        assert_eq!(
            ConvergencePolicy::bounded(Duration::from_secs(5), Duration::ZERO),
            Err(ConvergencePolicyError::ZeroPollInterval)
        );
        assert_eq!(
            ConvergencePolicy::bounded(Duration::from_secs(1), Duration::from_secs(2)),
            Err(ConvergencePolicyError::IntervalExceedsDeadline)
        );
        assert!(
            ConvergencePolicy::bounded(Duration::from_secs(5), Duration::from_millis(100)).is_ok()
        );
    }

    /// The record's bytes, its bound and its replay are pinned over the
    /// conformance model's intents (`conformance.rs`).
    ///
    /// A recovery policy is its number: no right is named beside it.
    #[test]
    fn recovery_policy_carries_no_right_name() {
        use sesame_types::v1::exact::test_seams::{refuses, vector};
        vector(&RecoveryPolicy::RequiresFreshAuthorization, &[0x02]);
        refuses::<RecoveryPolicy>(b"\x82\x02\x65right");
    }
}
