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
pub mod specification;

use std::fmt::Debug;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_storage_types::v1::operation::ActionId;
use sesame_storage_types::v1::outcome::DeferralReason;
use sesame_storage_types::v1::plan::{
    Digest, InterruptionRequirement, OperationId, PlanRisk, StorageEffect,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::recovery::{ConvergencePolicy, RecoveryPolicy};
use sesame_storage_types::v1::state::WorkspaceStorageState;

/// Backend failure. Details are privileged diagnostics; the transport
/// bounds and sanitizes them before they leave the helper.
#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    /// Evidence could not be read; never interpreted as absence.
    #[error("inaccessible {subject}: {source}")]
    Inaccessible {
        subject: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Native evidence was present but malformed or incomplete.
    #[error("malformed {tool} evidence: {detail}")]
    MalformedEvidence { tool: &'static str, detail: String },
    /// A bounded native command did not finish.
    #[error("{operation} timed out after {elapsed:?}")]
    Timeout {
        operation: &'static str,
        elapsed: Duration,
    },
    /// A native command exited unsuccessfully.
    #[error("{tool} failed (exit {exit_code:?})")]
    CommandFailed {
        tool: &'static str,
        exit_code: Option<i32>,
        stderr: String,
    },
    /// Local I/O on helper-owned state failed.
    #[error("{operation}: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
    /// Evidence contradicts itself or the persisted intent.
    #[error("inconsistent state: {detail}")]
    Inconsistent { detail: String },
    /// Canonical serialization for digesting failed.
    #[error("canonical encoding failed: {detail}")]
    Encoding { detail: String },
}

/// Bound for serialized, journaled native intent.
pub trait NativeIntent:
    Clone + Debug + PartialEq + Eq + Serialize + DeserializeOwned + Send + Sync + 'static
{
}

impl<T> NativeIntent for T where
    T: Clone + Debug + PartialEq + Eq + Serialize + DeserializeOwned + Send + Sync + 'static
{
}

/// One backend-derived action with its complete durable semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(bound = "A: NativeIntent, C: NativeIntent")]
pub struct NativeAction<A, C> {
    pub action_id: ActionId,
    pub effect: StorageEffect,
    pub action: A,
    pub precondition: C,
    pub postcondition: C,
    pub recovery: RecoveryPolicy,
    pub convergence: ConvergencePolicy,
}

/// Ordered native actions materialized from one backend plan.
pub type NativeActions<A, C> = Vec<NativeAction<A, C>>;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionOutcome {
    /// The command finished; the postcondition decides success.
    Executed { detail: String },
    /// The change takes effect only after `reason` is resolved.
    Deferred {
        reason: DeferralReason,
        detail: String,
    },
}

/// Freshly inspected condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionResult {
    pub satisfied: bool,
    pub detail: String,
    /// Stable identity observed while inspecting, recorded as the
    /// back-pointer for actions that establish identity.
    pub observed_identity: Option<StorageIdentity>,
}

/// Final whole-state verification.
#[derive(Debug, Clone)]
pub struct Verification {
    pub state: WorkspaceStorageState,
    pub all_satisfied: bool,
    pub detail: String,
}

/// Platform storage backend.
pub trait StorageBackend: Send + Sync + 'static {
    type Evidence: Clone + Send + Sync;
    type NativePlan: Clone + Send + Sync;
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

    /// Canonical digest of native evidence.
    ///
    /// # Errors
    ///
    /// Canonical encoding failure.
    fn evidence_digest(&self, evidence: &Self::Evidence) -> Result<Digest, BackendError>;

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
        assert!(serde_json::from_str::<StorageIdentity>(
            r#"{"Apfs":{"container_uuid":"not-a-uuid","volume_uuid":"00000000-0000-0000-0000-000000000000"}}"#
        )
        .is_err());
    }

    #[test]
    fn recovery_policy_carries_no_right_name() {
        let json = serde_json::to_string(&RecoveryPolicy::RequiresFreshAuthorization).unwrap();
        assert_eq!(json, "\"RequiresFreshAuthorization\"");
    }
}
