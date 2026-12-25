//! Helper-private platform storage backend contract.
//!
//! Backends inspect native evidence, derive exact native intent, and
//! declare each action's typed pre/postconditions, convergence, and
//! recovery semantics. The coordinator and executor own authority,
//! ordering, exclusion, authorization, journaling, and recovery.
//!
//! Native intent is typed end to end: actions and conditions are
//! backend associated types serialized into the journal, never
//! untyped JSON.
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

use serde::{Deserialize, Serialize};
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

/// The representation is borrowed for the lifetime of the bounded writer.
/// Replay takes custody of the complete representation without duplicating
/// its allocations. It must reject values outside the native domain.
pub trait NativeIntent:
    Payload<Storage = Vec<u8>> + Sized + Debug + Eq + Send + Sync + 'static
{
    type Durable: Payload<Storage = Vec<u8>> + Eq;

    fn durable(&self) -> &Self::Durable;

    /// # Errors
    /// Refuses an invalid native target or condition before recovery.
    fn replay(value: Self::Durable) -> Result<Self, InvalidIntent>;

    /// Acquire independent storage for an already admitted native value.
    ///
    /// # Errors
    /// Returns the first failed reservation after releasing partial storage.
    fn try_retain(&self) -> Result<Self, TryReserveError>;

    /// Consume the field exactly once on retirement. In-place reclamation
    /// skips Rust destructors, so that owner must invoke this operation
    /// explicitly. Ordinary Rust ownership delegates here through `OwnedIntent`.
    fn reclaim(self);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid native intent")]
pub struct InvalidIntent;

/// A replayed or materialized field owns its cleanup immediately. Serde can
/// discard any prefix before constructing the action, action list or intent.
/// Only the durable representation participates in the enclosing record.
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

impl<T: NativeIntent> Drop for OwnedIntent<T> {
    fn drop(&mut self) {
        self.retire();
    }
}

impl<T: NativeIntent<Durable: Encode>> Serialize for OwnedIntent<T> {
    fn serialize<S: serde::Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        self.as_ref().durable().serialize(writer)
    }
}

impl<'de, T: NativeIntent<Durable: Decode<'de>>> Deserialize<'de> for OwnedIntent<T> {
    fn deserialize<D: serde::Deserializer<'de>>(reader: D) -> Result<Self, D::Error> {
        let stored = T::Durable::deserialize(reader)?;
        T::replay(stored)
            .map(Self::from)
            .map_err(serde::de::Error::custom)
    }
}

/// One backend-derived action with its complete durable semantics.
/// Keys: 0 `action_id`, 1 `effect`, 2 `action`, 3 `precondition`,
/// 4 `postcondition`, 5 `recovery`, 6 `convergence`.
///
/// ```compile_fail,E0599
/// use sesame_storage_backend::v1::{NativeAction, NativeIntent};
/// fn duplicate<A: NativeIntent, C: NativeIntent>(action: NativeAction<A, C>) {
///     let _ = action.clone();
/// }
/// ```
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(bound(
    serialize = "A: NativeIntent<Durable: Encode>, C: NativeIntent<Durable: Encode>",
    deserialize = "A: NativeIntent<Durable: Decode<'de>>, C: NativeIntent<Durable: Decode<'de>>"
))]
pub struct NativeAction<A: NativeIntent, C: NativeIntent> {
    pub action_id: ActionId,
    pub effect: StorageEffect,
    pub action: OwnedIntent<A>,
    pub precondition: OwnedIntent<C>,
    pub postcondition: OwnedIntent<C>,
    pub recovery: RecoveryPolicy,
    pub convergence: ConvergencePolicy,
}

impl<A: NativeIntent, C: NativeIntent> Payload for NativeAction<A, C> {
    type Storage = Vec<u8>;
}

impl<A: NativeIntent, C: NativeIntent> TryFrom<&Self> for NativeAction<A, C> {
    type Error = TryReserveError;

    fn try_from(source: &Self) -> Result<Self, Self::Error> {
        Ok(Self {
            action_id: ActionId::try_from(&source.action_id)?,
            action: source.action.as_ref().try_retain()?.into(),
            precondition: source.precondition.as_ref().try_retain()?.into(),
            postcondition: source.postcondition.as_ref().try_retain()?.into(),
            ..*source
        })
    }
}

impl<A: NativeIntent, C: NativeIntent> NativeAction<A, C> {
    /// Acquire an ordered action list without publishing a partial prefix.
    ///
    /// # Errors
    /// Reclaims all acquired native fields on reservation failure.
    pub fn retain_all(source: &[Self]) -> Result<Vec<Self>, TryReserveError> {
        let mut retained = Vec::new();
        retained.try_reserve_exact(source.len())?;
        for entry in source {
            retained.push(Self::try_from(entry)?);
        }
        Ok(retained)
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
    pub backend_version: String,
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

    #[test]
    fn storage_identity_rejects_malformed_uuid() {
        assert!(sesame_types::v1::archive::decode::<StorageIdentity>(
            br#"{"Apfs":{"container_uuid":"not-a-uuid","volume_uuid":"00000000-0000-0000-0000-000000000000"}}"#
        )
        .is_err());
    }

    #[test]
    fn recovery_policy_carries_no_right_name() {
        #[derive(Serialize)]
        struct Policy(RecoveryPolicy);
        impl sesame_types::v1::exact::Payload for Policy {
            type Storage = Vec<u8>;
        }
        impl sesame_types::v1::exact::driver::Contract for Policy {
            const BYTES: usize = 64;
        }
        let owner = sesame_types::v1::exact::driver::Governance::start();
        let expected = br#""RequiresFreshAuthorization""#;
        let policy = Policy(RecoveryPolicy::RequiresFreshAuthorization);
        assert_eq!(
            sesame_types::v1::archive::encode_public(&owner.scope(), &policy).unwrap(),
            expected
        );
    }
}
