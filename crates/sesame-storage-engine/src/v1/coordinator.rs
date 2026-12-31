//! Inspect → prepare → authorize → apply → converge → verify.
//!
//! Apply ordering (§14):
//!
//! ```text
//! try_lock shared apply/recovery mutex (WouldBlock ≠ Poisoned)
//! → reserve atomically (plan ID + token + exact principal)
//! → compare stored and freshly derived authorization classification
//! → platform authorizer
//! → recheck expiry
//! → reinspect, refuse conflicts, compare evidence digest and typed evidence
//! → rederive plan, compare effect digest and full effects
//! → compare storage identity
//! → materialize exact persisted actions for a new operation
//! → compare ordered action effects with authorized effects, recheck expiry
//! → append/sync Established intent
//! → consume reservation
//! → shared persisted-action executor
//! → final verification
//! → append terminal state
//! ```
//!
//! Reservation exits (§12, §14):
//!
//! | Failure | Reservation |
//! |---|---|
//! | authorization outcome | release |
//! | inspection / derivation / materialization error | release |
//! | classification, expiry, conflict, evidence, effects, identity drift | cancel |
//! | journal `Rejected` / `NotWritten` before intent | release |
//! | journal durability indeterminate or poisoned | quarantine (drop) |
//! | anything after durable `Established` | never released; recovery owns it |

use std::sync::{Arc, Mutex, TryLockError};

use dcbor::{TryClone, TryReserveError};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::operation::{
    ActionId, OperationFailure, OperationState, OperationStatus,
};
use sesame_storage_types::v1::outcome::{CompletedAction, DeferredAction, WorkspaceStorageOutcome};
use sesame_storage_types::v1::plan::{
    AuthorizationRequirement, Digest, InterruptionRequirement, OperationId, PlanFields, PlanId,
    PlanToken, StorageEffect, WorkspaceStoragePlan,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::recovery::RecoveryPolicy;
use sesame_storage_types::v1::state::{StorageAvailability, WorkspaceStorageState};

use super::authentication::{
    AuthenticatedClient, AuthorizationError, OperationAuthorization, OperationAuthorizer,
};
use super::executor::{ExecutionError, JournalDriver};
use super::journal::{ActionState, Disposition, FoldedOperation, JournalEvent, OperationIntent};
use super::plan_store::{PlanStore, PlanStoreError, PreparePlan, ReservedPlan};
use super::recovery::RecoveryGrant;
use super::traits::{Clock, Entropy, JournalAppendError, JournalStore};
use sesame_storage_backend::v1::{
    BackendError, DerivedPlan, NativeIntent, StorageBackend, Verification,
};
use sesame_storage_types::v1::authorization::effects::{
    machine_permissions_for_effects, requirement_for_effect, requirement_for_effects,
};
use sesame_storage_types::v1::authorization::principal::RecoveryPrincipalMismatch;
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_types::v1::exact;
use sesame_types::v1::exact::driver::{Contract, Governance};

/// How `Coordinator::drive` treats recovery policies.
pub(super) enum DriveMode<'a> {
    /// A freshly authorized apply: execute every action.
    Apply,
    /// Startup has no grant. Authorized recovery spends one on the first action.
    Recovery(Option<RecoveryGrant<'a>>),
}

impl DriveMode<'_> {
    fn permits_fresh(&mut self, operation_id: OperationId, action_id: &ActionId) -> bool {
        match self {
            Self::Apply => true,
            Self::Recovery(grant) => grant
                .take()
                .is_some_and(|grant| grant.admits(operation_id, action_id)),
        }
    }
}

/// Helper-private data retained with a prepared plan.
#[derive(Debug)]
pub struct PreparedPayload<E, P> {
    pub evidence: E,
    pub native_plan: P,
}

type Payload<B> =
    PreparedPayload<<B as StorageBackend>::Evidence, <B as StorageBackend>::NativePlan>;

/// Backend phase in which an error occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Inspect,
    Derive,
    Materialize,
    Verify,
}

impl Phase {
    const fn name(self) -> &'static str {
        use sesame_storage_types::v1::operation::Step;
        match self {
            Self::Inspect => Step::Inspect,
            Self::Derive => Step::DerivePlan,
            Self::Materialize => Step::PlanActions,
            Self::Verify => Step::VerifyFinal,
        }
        .name()
    }
}

/// Coordinator failure.
#[derive(Debug, thiserror::Error)]
pub enum CoordinatorError {
    #[error("backend {} failed", .phase.name())]
    Backend {
        phase: Phase,
        #[source]
        source: BackendError,
    },
    #[error("storage conflict")]
    Conflict {
        diagnostic: Option<sesame_storage_types::v1::StorageDiagnostic>,
    },
    #[error("plan store operation failed")]
    PlanStore(#[from] PlanStoreError),
    #[error("operation authorization failed")]
    Authorization(#[from] AuthorizationError),
    #[error("authorization class changed since preparation: stored {stored}, derived {derived}")]
    AuthorizationClassificationDrift {
        stored: AuthorizationRequirement,
        derived: AuthorizationRequirement,
    },
    #[error("plan expired before durable intent")]
    ExpiredAfterAuthorization,
    #[error("evidence changed since preparation")]
    EvidenceDrift,
    #[error("effect digest changed since preparation")]
    EffectDrift,
    #[error("effects changed since preparation")]
    EffectSemanticDrift,
    #[error("storage identity changed since preparation")]
    StorageIdentityChanged,
    #[error("another mutation or recovery is in progress")]
    MutationBusy,
    #[error("mutation lock poisoned; helper state is indeterminate")]
    MutationLockPoisoned,
    #[error("plan commitment encoding failed")]
    Digest,
    #[error("operation journal failed")]
    Journal(#[from] JournalAppendError),
    #[error("operation outcome storage unavailable")]
    OutcomeStorage(#[from] TryReserveError),
    #[error("operation {operation_id} requires recovery")]
    RecoveryRequired {
        operation_id: OperationId,
        failure: OperationFailure,
    },
    #[error("operation {operation_id} awaits fresh authorization for action {action_id}")]
    PendingAuthorization {
        operation_id: OperationId,
        action_id: ActionId,
    },
    #[error(
        "operation {operation_id} is not awaiting authorization for a fresh-authorization action"
    )]
    NotPendingAuthorization { operation_id: OperationId },
    #[error("unknown operation")]
    UnknownOperation,
    #[error("operation belongs to another principal: {0}")]
    PrincipalMismatch(RecoveryPrincipalMismatch),
}

/// Privileged coordinator. One instance per helper process.
pub struct Coordinator<B: StorageBackend> {
    owner: Arc<Governance>,
    pub(super) backend: Arc<B>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) plan_store: PlanStore<Payload<B>>,
    pub(super) journal: Arc<dyn JournalStore<B::Action, B::Condition>>,
    pub(super) authorizer: Arc<dyn OperationAuthorizer>,
    /// The version of the wire protocol the host speaks to its clients,
    /// recorded with each prepared plan and in each journaled intent. The
    /// engine records it and interprets nothing of it.
    pub(super) protocol_version: u32,
    pub(super) mutation_lock: Mutex<()>,
}

impl<B: StorageBackend> Coordinator<B> {
    /// A coordinator over `backend`, recording `protocol_version` (the
    /// host's wire protocol) with every plan it prepares.
    pub fn new(
        owner: Arc<Governance>,
        backend: Arc<B>,
        clock: Arc<dyn Clock>,
        entropy: Box<dyn Entropy>,
        journal: Arc<dyn JournalStore<B::Action, B::Condition>>,
        authorizer: Arc<dyn OperationAuthorizer>,
        protocol_version: u32,
    ) -> Self {
        Self {
            owner,
            backend,
            plan_store: PlanStore::new(Arc::clone(&clock), entropy),
            clock,
            journal,
            authorizer,
            protocol_version,
            mutation_lock: Mutex::new(()),
        }
    }

    /// Acquire the shared apply/recovery exclusion.
    pub(super) fn exclusive(&self) -> Result<std::sync::MutexGuard<'_, ()>, CoordinatorError> {
        match self.mutation_lock.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::WouldBlock) => Err(CoordinatorError::MutationBusy),
            Err(TryLockError::Poisoned(_)) => Err(CoordinatorError::MutationLockPoisoned),
        }
    }

    fn executor(&self) -> JournalDriver<'_, B> {
        JournalDriver {
            owner: &self.owner,
            backend: self.backend.as_ref(),
            journal: self.journal.as_ref(),
            clock: self.clock.as_ref(),
        }
    }

    // ========================================================================
    // Inspect
    // ========================================================================

    /// # Errors
    ///
    /// Evidence that cannot be established.
    pub fn inspect(
        &self,
        spec: &WorkspaceStorageSpec,
    ) -> Result<WorkspaceStorageState, CoordinatorError> {
        self.inspection(spec).map(|(state, _)| state)
    }

    fn inspection(
        &self,
        spec: &WorkspaceStorageSpec,
    ) -> Result<(WorkspaceStorageState, B::Evidence), CoordinatorError> {
        self.backend
            .inspect(spec)
            .map_err(|source| CoordinatorError::Backend {
                phase: Phase::Inspect,
                source,
            })
    }

    /// The digest of the backend's evidence, at preparation and again at
    /// apply.
    fn evidence_digest(&self, evidence: &B::Evidence) -> Result<Digest, CoordinatorError> {
        plan_digest::<NativeEvidence<B::Evidence>, _>(&self.owner, evidence)
    }

    fn derive(
        &self,
        spec: &WorkspaceStorageSpec,
        evidence: &B::Evidence,
    ) -> Result<DerivedPlan<B::NativePlan>, CoordinatorError> {
        self.backend
            .derive_plan(spec, evidence)
            .map_err(|source| CoordinatorError::Backend {
                phase: Phase::Derive,
                source,
            })
    }

    // ========================================================================
    // Prepare
    // ========================================================================

    /// # Errors
    ///
    /// Inspection, conflict, derivation, digest, and plan-store failures.
    pub fn prepare(
        &self,
        client: &dyn AuthenticatedClient,
        spec: &WorkspaceStorageSpec,
    ) -> Result<WorkspaceStoragePlan, CoordinatorError> {
        let (state, evidence) = self.inspection(spec)?;
        check_conflict(&state)?;
        let derived = self.derive(spec, &evidence)?;
        let spec_digest = plan_digest::<Specification, _>(&self.owner, spec)?;
        let evidence_digest = self.evidence_digest(&evidence)?;
        let effect_digest = effect_digest(&self.owner, &derived.effects)?;
        let prepared = self.plan_store.prepare(
            client,
            PreparePlan {
                canonical_spec: spec.try_clone().map_err(PlanStoreError::Storage)?,
                payload: PreparedPayload {
                    evidence,
                    native_plan: derived.native_plan,
                },
                spec_digest,
                evidence_digest,
                effect_digest,
                effects: derived.effects,
                storage_identity: derived.storage_identity,
                protocol_version: self.protocol_version,
                backend_version: derived.backend_version,
            },
        )?;
        Ok(WorkspaceStoragePlan::issue(PlanFields {
            plan_id: prepared.plan_id,
            token: prepared.token,
            spec_digest,
            evidence_digest,
            permissions: machine_permissions_for_effects(&prepared.effects),
            effects: prepared.effects,
            risks: derived.risks,
            authorization: prepared.authorization,
            interruption: derived.interruption,
            expires_at: prepared.wall_expiry,
            warnings: state.diagnostics,
        }))
    }

    // ========================================================================
    // Cancel
    // ========================================================================

    /// Cancel the prepared, unreserved plan `plan_id`, owned by `client`
    /// and named by its `token`.
    ///
    /// # Errors
    ///
    /// Token, principal, and state failures.
    pub fn cancel(
        &self,
        client: &dyn AuthenticatedClient,
        plan_id: &PlanId,
        token: &PlanToken,
    ) -> Result<(), CoordinatorError> {
        self.plan_store
            .cancel_prepared(plan_id, token, client)
            .map_err(CoordinatorError::PlanStore)
    }

    // ========================================================================
    // Apply
    // ========================================================================

    /// Apply the prepared plan `plan_id`, owned by `client` and named by
    /// its `token`, under the authorization `evidence` supports when the
    /// plan requires one.
    ///
    /// # Errors
    ///
    /// See the module table.
    pub fn apply(
        &self,
        client: &dyn AuthenticatedClient,
        plan_id: &PlanId,
        token: &PlanToken,
        evidence: &AuthorizationEvidence,
    ) -> Result<WorkspaceStorageOutcome, CoordinatorError> {
        let _exclusive = self.exclusive()?;
        let reserved = self.plan_store.reserve(plan_id, token, client)?;
        let record = reserved.record();

        let derived = requirement_for_effects(&record.effects);
        if derived != record.authorization {
            let stored = record.authorization;
            reserved.cancel()?;
            return Err(CoordinatorError::AuthorizationClassificationDrift { stored, derived });
        }

        let (reserved, ()) = reserved.retryable(|plan| {
            self.authorizer
                .authorize(OperationAuthorization {
                    principal: client,
                    requirement: plan.authorization,
                    evidence,
                })
                .map_err(CoordinatorError::Authorization)
        })?;

        let (reserved, (state, evidence)) =
            unexpired(reserved)?.retryable(|plan| self.inspection(&plan.canonical_spec))?;
        if let Err(conflict) = check_conflict(&state) {
            reserved.cancel()?;
            return Err(conflict);
        }
        drop(state);
        let (reserved, evidence_digest) =
            reserved.retryable(|_| self.evidence_digest(&evidence))?;
        let record = reserved.record();
        if evidence_digest != record.evidence_digest || evidence != record.payload.evidence {
            reserved.cancel()?;
            return Err(CoordinatorError::EvidenceDrift);
        }

        let (reserved, current) =
            reserved.retryable(|plan| self.derive(&plan.canonical_spec, &evidence))?;
        drop(evidence);
        let operation_id = self.materialize(client, reserved, current)?;
        self.drive(operation_id, DriveMode::Apply)
    }

    fn materialize(
        &self,
        client: &dyn AuthenticatedClient,
        reserved: ReservedPlan<'_, Payload<B>>,
        current: DerivedPlan<B::NativePlan>,
    ) -> Result<OperationId, CoordinatorError> {
        let (reserved, digest) =
            reserved.retryable(|_| effect_digest(&self.owner, &current.effects))?;
        let record = reserved.record();
        if digest != record.effect_digest {
            reserved.cancel()?;
            return Err(CoordinatorError::EffectDrift);
        }
        if current.effects != record.effects {
            reserved.cancel()?;
            return Err(CoordinatorError::EffectSemanticDrift);
        }
        if current.storage_identity != record.storage_identity {
            reserved.cancel()?;
            return Err(CoordinatorError::StorageIdentityChanged);
        }

        // Reuse only the values compared against the reservation. Native actions
        // and backend attribution must still come from the authorized plan.
        let DerivedPlan {
            effects,
            storage_identity,
            native_plan,
            ..
        } = current;
        drop(native_plan);
        let operation_id = OperationId::generate();
        let (reserved, actions) = reserved.retryable(|plan| {
            self.backend
                .plan_actions(&plan.payload.native_plan, &operation_id)
                .map_err(|source| CoordinatorError::Backend {
                    phase: Phase::Materialize,
                    source,
                })
        })?;
        if !sesame_storage_backend::v1::effects_match(&effects, &actions) {
            reserved.cancel()?;
            return Err(CoordinatorError::EffectSemanticDrift);
        }
        let (reserved, intent) = reserved.retryable(|record| {
            Ok::<_, PlanStoreError>(OperationIntent {
                operation_id,
                plan_id: record.plan_id,
                recovery_principal: client.recovery_principal(),
                canonical_spec: record.canonical_spec.try_clone()?,
                spec_digest: record.spec_digest,
                evidence_digest: record.evidence_digest,
                effect_digest: record.effect_digest,
                effects,
                storage_identity,
                protocol_version: record.protocol_version,
                backend_version: record.backend_version.try_clone()?,
                actions,
            })
        })?;

        self.establish(unexpired(reserved)?, intent)?;
        Ok(operation_id)
    }

    /// Transfer prepared authority to durable recovery custody.
    fn establish(
        &self,
        reserved: ReservedPlan<'_, Payload<B>>,
        intent: OperationIntent<B::Action, B::Condition>,
    ) -> Result<(), CoordinatorError> {
        let operation_id = intent.operation_id;
        match self.journal.append(JournalEvent::Established { intent }) {
            Ok(_) => {}
            Err(
                error @ (JournalAppendError::Rejected { .. }
                | JournalAppendError::NotWritten { .. }),
            ) => {
                reserved.release()?;
                return Err(CoordinatorError::Journal(error));
            }
            Err(
                error @ (JournalAppendError::DurabilityIndeterminate { .. }
                | JournalAppendError::Poisoned),
            ) => {
                // Quarantine: the reservation stays `Reserved`.
                drop(reserved);
                return Err(CoordinatorError::Journal(error));
            }
        }

        // Durable intent exists; recovery owns any failure from here.
        if let Err(error) = reserved.consume() {
            return Err(self.report_failure(
                operation_id,
                OperationFailure::PlanConsumption,
                sesame_types::v1::PrivateCause::errno(&error),
            ));
        }

        Ok(())
    }

    /// Execute the operation's incomplete actions in intent order through
    /// the shared executor, then verify and record the terminal state.
    ///
    /// `Apply` executes every action under the plan's authorization.
    /// `Recovery` applies each action's persisted recovery policy and
    /// executes a `RequiresFreshAuthorization` action only when it is the
    /// one just authorized.
    pub(super) fn drive(
        &self,
        operation_id: OperationId,
        mut mode: DriveMode<'_>,
    ) -> Result<WorkspaceStorageOutcome, CoordinatorError> {
        let executor = self.executor();
        loop {
            let operation = self.operation(operation_id)?;
            let Some(action) = operation.next_incomplete() else {
                return self.finish_operation(&operation);
            };
            let prior = operation.actions.get(&action.action_id);
            let established = observed_identity(&operation);
            let applying = matches!(mode, DriveMode::Apply);
            let authorized_now = mode.permits_fresh(operation_id, &action.action_id);
            let result = match action.recovery {
                RecoveryPolicy::RequiresFreshAuthorization if !authorized_now => {
                    let action_id = self.pause_for_authorization(&operation, &action.action_id)?;
                    return Err(CoordinatorError::PendingAuthorization {
                        operation_id,
                        action_id,
                    });
                }
                RecoveryPolicy::ManualInterventionOnIndeterminate
                    if !applying
                        && matches!(
                            prior,
                            Some(ActionState::Started | ActionState::Indeterminate)
                        ) =>
                {
                    return Err(self.report_failure(
                        operation_id,
                        OperationFailure::ManualIntervention,
                        None,
                    ));
                }
                RecoveryPolicy::VerifyOnly if !applying => executor.verify_only(
                    operation_id,
                    &operation.intent.canonical_spec,
                    action,
                    prior,
                    established,
                ),
                RecoveryPolicy::VerifyOnly
                | RecoveryPolicy::RequiresFreshAuthorization
                | RecoveryPolicy::ManualInterventionOnIndeterminate
                | RecoveryPolicy::RetryIfPreconditionsUnchanged => executor.execute(
                    operation_id,
                    &operation.intent.canonical_spec,
                    action,
                    prior,
                    established,
                ),
            };
            result.map_err(|error| match error {
                ExecutionError::Journal(error) => CoordinatorError::Journal(error),
                ExecutionError::Recovery { failure, errno } => {
                    self.report_failure(operation_id, failure, errno)
                }
            })?;
        }
    }

    fn finish_operation(
        &self,
        operation: &FoldedOperation<B::Action, B::Condition>,
    ) -> Result<WorkspaceStorageOutcome, CoordinatorError> {
        let operation_id = operation.intent.operation_id;
        let verification_failed =
            |errno| self.report_failure(operation_id, OperationFailure::Verification, errno);
        let verification = self.verify_operation(operation).map_err(|source| {
            verification_failed(sesame_types::v1::PrivateCause::errno(&source))
        })?;
        if !verification.all_satisfied {
            return Err(self.report_failure(
                operation_id,
                OperationFailure::PostconditionsUnmet,
                None,
            ));
        }
        let outcome =
            verified_outcome(operation, verification.state).map_err(|error| match error {
                VerifiedOutcomeError::Storage(error) => CoordinatorError::OutcomeStorage(error),
                VerifiedOutcomeError::Incomplete => verification_failed(None),
            })?;
        self.journal.append(JournalEvent::Transition {
            operation_id,
            state: OperationState::Completed,
        })?;
        Ok(outcome)
    }

    // Log the current observation even if an earlier failure owns the durable
    // state or the journal refuses the transition. Never render native text.
    fn report_failure(
        &self,
        operation_id: OperationId,
        failure: OperationFailure,
        errno: Option<i32>,
    ) -> CoordinatorError {
        tracing::error!(
            %operation_id, class = ?failure,
            errno,
            "storage operation requires recovery"
        );
        self.require_recovery(operation_id, failure)
    }

    /// Record `PendingAuthorization` for `action_id` (through
    /// `RecoveryRequired` when leaving a different `Recovering` action)
    /// before reporting the pause to the caller.
    fn pause_for_authorization(
        &self,
        operation: &FoldedOperation<B::Action, B::Condition>,
        action_id: &ActionId,
    ) -> Result<ActionId, CoordinatorError> {
        let pending = action_id.try_clone()?;
        let reply = action_id.try_clone()?;
        let operation_id = operation.intent.operation_id;
        if let OperationState::Recovering { action_id: current } = &operation.state
            && current != action_id
        {
            self.journal.append(JournalEvent::Transition {
                operation_id,
                state: OperationState::RecoveryRequired {
                    reason: OperationFailure::FreshAuthorization,
                },
            })?;
        }
        self.journal.append(JournalEvent::Transition {
            operation_id,
            state: OperationState::PendingAuthorization { action_id: pending },
        })?;
        Ok(reply)
    }

    /// Record `RecoveryRequired` (unless already recorded) and return the
    /// corresponding error. A journal failure is reported instead.
    fn require_recovery(
        &self,
        operation_id: OperationId,
        failure: OperationFailure,
    ) -> CoordinatorError {
        let operation = match self.operation(operation_id) {
            Ok(operation) => operation,
            Err(error) => return error,
        };
        if let OperationState::RecoveryRequired { reason } = operation.state {
            return CoordinatorError::RecoveryRequired {
                operation_id,
                failure: reason,
            };
        }
        if let Err(error) = self.journal.append(JournalEvent::Transition {
            operation_id,
            state: OperationState::RecoveryRequired { reason: failure },
        }) {
            return CoordinatorError::Journal(error);
        }
        CoordinatorError::RecoveryRequired {
            operation_id,
            failure,
        }
    }

    // ========================================================================
    // Status and verify
    // ========================================================================

    pub(super) fn operation(
        &self,
        operation_id: OperationId,
    ) -> Result<FoldedOperation<B::Action, B::Condition>, CoordinatorError> {
        self.journal
            .operation(operation_id)?
            .ok_or(CoordinatorError::UnknownOperation)
    }

    pub(super) fn owned_operation(
        &self,
        client: &dyn AuthenticatedClient,
        operation_id: OperationId,
    ) -> Result<FoldedOperation<B::Action, B::Condition>, CoordinatorError> {
        let operation = self.operation(operation_id)?;
        operation
            .intent
            .recovery_principal
            .admits(client)
            .map_err(CoordinatorError::PrincipalMismatch)?;
        Ok(operation)
    }

    /// Durable status of an operation owned by `client`.
    ///
    /// # Errors
    ///
    /// Unknown operation, principal mismatch, poisoned journal.
    pub fn status(
        &self,
        client: &dyn AuthenticatedClient,
        operation_id: OperationId,
    ) -> Result<OperationStatus, CoordinatorError> {
        let operation = self.owned_operation(client, operation_id)?;
        let pending_interruption = operation
            .actions
            .values()
            .filter_map(|state| match state {
                ActionState::Completed {
                    disposition: Disposition::Deferred(reason),
                    ..
                } => Some(reason.interruption()),
                ActionState::Started
                | ActionState::AlreadySatisfied { .. }
                | ActionState::Completed {
                    disposition: Disposition::Completed(_),
                    ..
                }
                | ActionState::Failed
                | ActionState::Indeterminate => None,
            })
            .max()
            .unwrap_or(InterruptionRequirement::None);
        let authorization = match &operation.state {
            OperationState::PendingAuthorization { action_id } => {
                pending_requirement(&operation, action_id)?
            }
            OperationState::Established
            | OperationState::Recovering { .. }
            | OperationState::RecoveryRequired { .. }
            | OperationState::Completed
            | OperationState::Failed { .. } => AuthorizationRequirement::None,
        };
        Ok(OperationStatus {
            operation_id,
            state: operation.state,
            pending_interruption,
            authorization,
        })
    }

    /// Freshly inspect an operation's final postconditions.
    ///
    /// # Errors
    ///
    /// Unknown operation, principal mismatch, inspection failure.
    pub fn verify(
        &self,
        client: &dyn AuthenticatedClient,
        operation_id: OperationId,
    ) -> Result<(WorkspaceStorageState, bool), CoordinatorError> {
        let operation = self.owned_operation(client, operation_id)?;
        let verification =
            self.verify_operation(&operation)
                .map_err(|source| CoordinatorError::Backend {
                    phase: Phase::Verify,
                    source,
                })?;
        Ok((verification.state, verification.all_satisfied))
    }

    fn verify_operation(
        &self,
        operation: &FoldedOperation<B::Action, B::Condition>,
    ) -> Result<Verification, BackendError> {
        self.backend.verify_final(
            &operation.intent.canonical_spec,
            observed_identity(operation),
        )
    }
}

#[derive(Debug)]
enum VerifiedOutcomeError {
    Incomplete,
    Storage(TryReserveError),
}

impl From<TryReserveError> for VerifiedOutcomeError {
    fn from(error: TryReserveError) -> Self {
        Self::Storage(error)
    }
}

// The journal is the sole source of attribution, including actions completed
// before a crash or authorization pause. Acquire the reply before committing
// the terminal transition so allocation failure leaves verification retryable.
fn verified_outcome<A: NativeIntent, C: NativeIntent>(
    operation: &FoldedOperation<A, C>,
    state: WorkspaceStorageState,
) -> Result<WorkspaceStorageOutcome, VerifiedOutcomeError> {
    let mut completed = Vec::new();
    let mut already_satisfied = Vec::new();
    let mut deferred = Vec::new();
    for action in &operation.intent.actions {
        let effect = action.effect;
        match operation.actions.get(&action.action_id) {
            Some(ActionState::AlreadySatisfied { .. }) => {
                already_satisfied.try_reserve(1)?;
                already_satisfied.push(effect);
            }
            Some(ActionState::Completed { disposition, .. }) => match *disposition {
                Disposition::Completed(completion) => {
                    completed.try_reserve(1)?;
                    completed.push(CompletedAction { effect, completion });
                }
                Disposition::Deferred(reason) => {
                    deferred.try_reserve(1)?;
                    deferred.push(DeferredAction { effect, reason });
                }
            },
            None
            | Some(ActionState::Started | ActionState::Failed | ActionState::Indeterminate) => {
                return Err(VerifiedOutcomeError::Incomplete);
            }
        }
    }
    Ok(WorkspaceStorageOutcome::new(
        operation.intent.operation_id,
        state,
        completed,
        already_satisfied,
        deferred,
        Vec::new(),
    ))
}

/// Status and authorization must refer to the same unfinished action.
pub(super) fn pending_requirement<A: NativeIntent, C: NativeIntent>(
    operation: &FoldedOperation<A, C>,
    action_id: &ActionId,
) -> Result<AuthorizationRequirement, CoordinatorError> {
    operation
        .authorization_effect(action_id)
        .map(requirement_for_effect)
        .ok_or(CoordinatorError::NotPendingAuthorization {
            operation_id: operation.intent.operation_id,
        })
}

fn unexpired<P>(reserved: ReservedPlan<'_, P>) -> Result<ReservedPlan<'_, P>, CoordinatorError> {
    if reserved.is_expired() {
        reserved.cancel()?;
        return Err(CoordinatorError::ExpiredAfterAuthorization);
    }
    Ok(reserved)
}

fn check_conflict(state: &WorkspaceStorageState) -> Result<(), CoordinatorError> {
    if state.availability == StorageAvailability::Conflicting {
        return Err(CoordinatorError::Conflict {
            diagnostic: state
                .diagnostics
                .iter()
                .find(|entry| {
                    entry.severity() == sesame_storage_types::v1::DiagnosticSeverity::Error
                })
                .copied(),
        });
    }
    Ok(())
}

/// The identity recorded in intent, or the latest identity observed by
/// an action (the creation back-pointer).
pub(super) fn observed_identity<A: NativeIntent, C: NativeIntent>(
    operation: &FoldedOperation<A, C>,
) -> Option<&StorageIdentity> {
    operation
        .intent
        .actions
        .iter()
        .rev()
        .find_map(|action| match operation.actions.get(&action.action_id) {
            Some(
                ActionState::AlreadySatisfied { observed_identity }
                | ActionState::Completed {
                    observed_identity, ..
                },
            ) => observed_identity.as_ref(),
            Some(ActionState::Started | ActionState::Failed | ActionState::Indeterminate)
            | None => None,
        })
        .or(operation.intent.storage_identity.as_ref())
}

#[cfg(test)]
#[path = "coordinator_tests.rs"]
mod tests;

// What a plan commits to, each a transcript of its own: the specification,
// the backend's evidence, and the effects in their order. Each purpose has
// independent admission, including when a backend's evidence happens to
// have the same shape as the specification. The journal bounds the complete
// intent frame independently of these transcripts, even when the byte
// ceilings coincide.
enum Specification {}

impl Contract for Specification {
    const BYTES: usize = 4 * 1024 * 1024;
}

impl exact::Commits<WorkspaceStorageSpec> for Specification {}

/// The effects as a list: their order is part of what is committed to.
enum OrderedEffects {}

impl Contract for OrderedEffects {
    const BYTES: usize = 4 * 1024 * 1024;
}

impl exact::Commits<[StorageEffect]> for OrderedEffects {}

/// The transcript contract of a backend's evidence `T`, whatever its shape.
/// Never a value: it names the scope the evidence is committed under.
pub struct NativeEvidence<T>(std::marker::PhantomData<fn() -> T>);

impl<T> Contract for NativeEvidence<T> {
    const BYTES: usize = 4 * 1024 * 1024;
}

impl<T: exact::Encode> exact::Commits<T> for NativeEvidence<T> {}

/// The digest of `effects` in their order, at preparation and again at
/// apply.
fn effect_digest(
    owner: &Governance,
    effects: &[StorageEffect],
) -> Result<Digest, CoordinatorError> {
    plan_digest::<OrderedEffects, _>(owner, effects)
}

/// The digest of `value` under the transcript contract `C`: of its one
/// encoding, so a value reinspected equal has the digest it had. Nothing is
/// committed to where the value does not encode within the contract.
fn plan_digest<C: exact::Commits<T>, T: exact::Encode + ?Sized>(
    owner: &Governance,
    value: &T,
) -> Result<Digest, CoordinatorError> {
    exact::commitment(&owner.scope::<C>(), value)
        .map(Digest::from_bytes)
        .map_err(|_| CoordinatorError::Digest)
}
