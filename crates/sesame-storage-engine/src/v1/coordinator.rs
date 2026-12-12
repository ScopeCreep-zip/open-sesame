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
//! → reinspect evidence, compare evidence digest
//! → rederive plan, compare effect digest and full effects
//! → compare storage identity
//! → materialize exact persisted actions for a new operation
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
//! | classification, expiry, evidence, effects, identity drift | cancel |
//! | journal `Rejected` / `NotWritten` before intent | release |
//! | journal durability indeterminate or poisoned | quarantine (drop) |
//! | anything after durable `Established` | never released; recovery owns it |

use std::sync::{Arc, Mutex, TryLockError};

use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::operation::{OperationState, OperationStatus};
use sesame_storage_types::v1::outcome::WorkspaceStorageOutcome;
use sesame_storage_types::v1::plan::{
    AuthorizationRequirement, Digest, InterruptionRequirement, OperationId, PlanFields, PlanId,
    PlanToken, WorkspaceStoragePlan,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::recovery::RecoveryPolicy;
use sesame_storage_types::v1::state::{StorageAvailability, WorkspaceStorageState};

use super::authentication::{
    AuthenticatedClient, AuthorizationError, OperationAuthorization, OperationAuthorizer,
};
use super::executor::{ExecutionError, Executor};
use super::journal::{ActionState, FoldedOperation, JournalEvent, OperationIntent};
use super::plan_store::{PlanStore, PlanStoreError, PreparePlan, ReservedPlan};
use super::traits::{Clock, Entropy, JournalAppendError, JournalStore};
use sesame_storage_backend::v1::{BackendError, NativeIntent, StorageBackend};
use sesame_storage_types::v1::authorization::effects::{
    machine_permissions_for_effects, requirement_for_effect, requirement_for_effects,
};
use sesame_storage_types::v1::authorization::principal::RecoveryPrincipalMismatch;
use sesame_storage_types::v1::identity::StorageIdentity;

/// How [`Coordinator::drive`] treats recovery policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveMode {
    /// A freshly authorized apply: execute every action.
    Apply,
    /// Startup or authorized recovery: honor persisted policies.
    Recovery,
}

/// Helper-private data retained with a prepared plan.
#[derive(Debug, Clone)]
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
    Digest,
    Derive,
    Materialize,
    Verify,
}

/// Coordinator failure.
#[derive(Debug, thiserror::Error)]
pub enum CoordinatorError {
    #[error("backend {phase:?} failed: {source}")]
    Backend {
        phase: Phase,
        #[source]
        source: BackendError,
    },
    #[error("storage conflict: {detail}")]
    Conflict { detail: String },
    #[error("plan: {0}")]
    PlanStore(#[from] PlanStoreError),
    #[error("authorization: {0}")]
    Authorization(#[from] AuthorizationError),
    #[error(
        "authorization class changed since preparation: stored {stored:?}, derived {derived:?}"
    )]
    AuthorizationClassificationDrift {
        stored: AuthorizationRequirement,
        derived: AuthorizationRequirement,
    },
    #[error("plan expired during authorization")]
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
    #[error("canonical digest failed: {detail}")]
    Digest { detail: String },
    #[error("journal: {0}")]
    Journal(#[from] JournalAppendError),
    #[error("operation {operation_id} requires recovery: {reason}")]
    RecoveryRequired {
        operation_id: OperationId,
        reason: String,
    },
    #[error("operation {operation_id} awaits fresh authorization for action {action_id}")]
    PendingAuthorization {
        operation_id: OperationId,
        action_id: sesame_storage_types::v1::operation::ActionId,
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
        backend: Arc<B>,
        clock: Arc<dyn Clock>,
        entropy: Box<dyn Entropy>,
        journal: Arc<dyn JournalStore<B::Action, B::Condition>>,
        authorizer: Arc<dyn OperationAuthorizer>,
        protocol_version: u32,
    ) -> Self {
        Self {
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

    pub(super) fn executor(&self) -> Executor<'_, B> {
        Executor {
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
        self.backend
            .inspect(spec)
            .map(|(state, _)| state)
            .map_err(|source| CoordinatorError::Backend {
                phase: Phase::Inspect,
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
        let (state, evidence) =
            self.backend
                .inspect(spec)
                .map_err(|source| CoordinatorError::Backend {
                    phase: Phase::Inspect,
                    source,
                })?;
        if state.availability == StorageAvailability::Conflicting {
            return Err(CoordinatorError::Conflict {
                detail: state.diagnostics.first().map_or_else(
                    || "unresolved conflict".to_owned(),
                    |diagnostic| diagnostic.summary.clone(),
                ),
            });
        }
        let derived = self
            .backend
            .derive_plan(spec, &evidence)
            .map_err(|source| CoordinatorError::Backend {
                phase: Phase::Derive,
                source,
            })?;
        let spec_digest = canonical_digest(spec)?;
        let evidence_digest = self.backend.evidence_digest(&evidence).map_err(|source| {
            CoordinatorError::Backend {
                phase: Phase::Digest,
                source,
            }
        })?;
        let effect_digest = canonical_digest(&derived.effects)?;
        let prepared = self.plan_store.prepare(
            client,
            PreparePlan {
                canonical_spec: spec.clone(),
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
        let record = reserved.record().clone();

        let derived = requirement_for_effects(&record.effects);
        if derived != record.authorization {
            reserved.cancel()?;
            return Err(CoordinatorError::AuthorizationClassificationDrift {
                stored: record.authorization,
                derived,
            });
        }

        if let Err(error) = self.authorizer.authorize(OperationAuthorization {
            principal: client,
            requirement: record.authorization,
            evidence,
        }) {
            reserved.release()?;
            return Err(CoordinatorError::Authorization(error));
        }

        if reserved.is_expired() {
            reserved.cancel()?;
            return Err(CoordinatorError::ExpiredAfterAuthorization);
        }

        let evidence = match self.backend.inspect(&record.canonical_spec) {
            Ok((_, evidence)) => evidence,
            Err(source) => {
                reserved.release()?;
                return Err(CoordinatorError::Backend {
                    phase: Phase::Inspect,
                    source,
                });
            }
        };
        let evidence_digest = match self.backend.evidence_digest(&evidence) {
            Ok(digest) => digest,
            Err(source) => {
                reserved.release()?;
                return Err(CoordinatorError::Backend {
                    phase: Phase::Digest,
                    source,
                });
            }
        };
        if evidence_digest != record.evidence_digest {
            reserved.cancel()?;
            return Err(CoordinatorError::EvidenceDrift);
        }

        let current = match self.backend.derive_plan(&record.canonical_spec, &evidence) {
            Ok(current) => current,
            Err(source) => {
                reserved.release()?;
                return Err(CoordinatorError::Backend {
                    phase: Phase::Derive,
                    source,
                });
            }
        };
        if canonical_digest(&current.effects)? != record.effect_digest {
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

        let operation_id = OperationId::generate();
        let actions = match self
            .backend
            .plan_actions(&record.payload.native_plan, &operation_id)
        {
            Ok(actions) => actions,
            Err(source) => {
                reserved.release()?;
                return Err(CoordinatorError::Backend {
                    phase: Phase::Materialize,
                    source,
                });
            }
        };
        let intent = OperationIntent {
            operation_id,
            plan_id: record.plan_id,
            recovery_principal: client.recovery_principal(),
            canonical_spec: record.canonical_spec.clone(),
            spec_digest: record.spec_digest,
            evidence_digest: record.evidence_digest,
            effect_digest: record.effect_digest,
            effects: record.effects.clone(),
            storage_identity: record.storage_identity,
            protocol_version: record.protocol_version,
            backend_version: record.backend_version.clone(),
            actions,
        };

        self.establish(reserved, intent)?;
        self.drive(operation_id, DriveMode::Apply)
    }

    /// Transfer prepared authority to durable recovery custody.
    fn establish(
        &self,
        reserved: ReservedPlan<'_, Payload<B>>,
        intent: OperationIntent<B::Action, B::Condition>,
    ) -> Result<(), CoordinatorError> {
        let operation_id = intent.operation_id;
        match self.journal.append(JournalEvent::Established {
            intent: Box::new(intent),
        }) {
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
            return Err(
                self.require_recovery(operation_id, format!("plan consumption failed: {error}"))
            );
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
        mode: DriveMode,
    ) -> Result<WorkspaceStorageOutcome, CoordinatorError> {
        let executor = self.executor();
        let mut completed = Vec::new();
        let mut already_satisfied = Vec::new();
        let mut deferred = Vec::new();

        loop {
            let folded = self.journal.folded()?;
            let operation = folded
                .operations
                .get(&operation_id)
                .ok_or(CoordinatorError::UnknownOperation)?;
            let Some(action) = operation.next_incomplete() else {
                let identity = observed_identity(operation);
                let spec = operation.intent.canonical_spec.clone();
                let verification = match self.backend.verify_final(&spec, identity) {
                    Ok(verification) => verification,
                    Err(source) => {
                        return Err(self.require_recovery(
                            operation_id,
                            format!("final verification failed: {source}"),
                        ));
                    }
                };
                if !verification.all_satisfied {
                    return Err(self.require_recovery(operation_id, verification.detail));
                }
                self.journal.append(JournalEvent::Transition {
                    operation_id,
                    state: OperationState::Completed,
                })?;
                return Ok(WorkspaceStorageOutcome::new(
                    operation_id,
                    verification.state,
                    completed,
                    already_satisfied,
                    deferred,
                    Vec::new(),
                ));
            };
            let prior = operation.actions.get(&action.action_id);
            let established = observed_identity(operation);
            let authorized_now = match (&mode, &operation.state) {
                (DriveMode::Apply, _) => true,
                (DriveMode::Recovery, OperationState::Recovering { action_id }) => {
                    action_id == &action.action_id
                }
                (DriveMode::Recovery, _) => false,
            };

            // The recovery arms first: none matches an apply, which executes
            // every action under the plan's authorization (the last arm).
            let result = match (action.recovery, &mode) {
                (RecoveryPolicy::RequiresFreshAuthorization, DriveMode::Recovery)
                    if !authorized_now =>
                {
                    return Err(self.pause_for_authorization(operation, action.action_id.clone()));
                }
                (RecoveryPolicy::ManualInterventionOnIndeterminate, DriveMode::Recovery)
                    if matches!(
                        prior,
                        Some(ActionState::Started | ActionState::Indeterminate { .. })
                    ) =>
                {
                    return Err(self.require_recovery(
                        operation_id,
                        format!("action {} needs manual intervention", action.action_id),
                    ));
                }
                (RecoveryPolicy::VerifyOnly, DriveMode::Recovery) => executor.verify_only(
                    operation_id,
                    &operation.intent.canonical_spec,
                    action,
                    prior,
                    established,
                ),
                (_, DriveMode::Apply)
                | (
                    RecoveryPolicy::RequiresFreshAuthorization
                    | RecoveryPolicy::ManualInterventionOnIndeterminate
                    | RecoveryPolicy::RetryIfPreconditionsUnchanged,
                    DriveMode::Recovery,
                ) => executor.execute(
                    operation_id,
                    &operation.intent.canonical_spec,
                    action,
                    prior,
                    established,
                ),
            };
            match result {
                Ok(result) => result.collect(&mut completed, &mut already_satisfied, &mut deferred),
                Err(ExecutionError::Journal(error)) => {
                    return Err(CoordinatorError::Journal(error));
                }
                Err(error) => return Err(self.require_recovery(operation_id, error.to_string())),
            }
        }
    }

    /// Record `PendingAuthorization` for `action_id` (through
    /// `RecoveryRequired` when leaving a different `Recovering` action)
    /// and return the corresponding error.
    fn pause_for_authorization(
        &self,
        operation: &FoldedOperation<B::Action, B::Condition>,
        action_id: sesame_storage_types::v1::operation::ActionId,
    ) -> CoordinatorError {
        let operation_id = operation.intent.operation_id;
        if let OperationState::Recovering { action_id: current } = &operation.state
            && current != &action_id
            && let Err(error) = self.journal.append(JournalEvent::Transition {
                operation_id,
                state: OperationState::RecoveryRequired {
                    reason: Some(format!("action {action_id} requires fresh authorization")),
                },
            })
        {
            return CoordinatorError::Journal(error);
        }
        match self.journal.append(JournalEvent::Transition {
            operation_id,
            state: OperationState::PendingAuthorization {
                action_id: action_id.clone(),
            },
        }) {
            Ok(_) => CoordinatorError::PendingAuthorization {
                operation_id,
                action_id,
            },
            Err(error) => CoordinatorError::Journal(error),
        }
    }

    /// Record `RecoveryRequired` (unless already recorded) and return the
    /// corresponding error. A journal failure is reported instead.
    pub(super) fn require_recovery(
        &self,
        operation_id: OperationId,
        reason: String,
    ) -> CoordinatorError {
        let already = match self.journal.folded() {
            Ok(folded) => folded
                .operations
                .get(&operation_id)
                .is_some_and(|operation| {
                    matches!(operation.state, OperationState::RecoveryRequired { .. })
                }),
            Err(error) => return CoordinatorError::Journal(error),
        };
        if !already
            && let Err(error) = self.journal.append(JournalEvent::Transition {
                operation_id,
                state: OperationState::RecoveryRequired {
                    reason: Some(reason.clone()),
                },
            })
        {
            return CoordinatorError::Journal(error);
        }
        CoordinatorError::RecoveryRequired {
            operation_id,
            reason,
        }
    }

    // ========================================================================
    // Status and verify
    // ========================================================================

    fn owned_operation(
        &self,
        client: &dyn AuthenticatedClient,
        operation_id: OperationId,
    ) -> Result<FoldedOperation<B::Action, B::Condition>, CoordinatorError> {
        let folded = self.journal.folded()?;
        let operation = folded
            .operations
            .get(&operation_id)
            .ok_or(CoordinatorError::UnknownOperation)?
            .clone();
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
                    deferred: Some(reason),
                    ..
                } => Some(reason.interruption()),
                ActionState::Started
                | ActionState::AlreadySatisfied { .. }
                | ActionState::Completed { deferred: None, .. }
                | ActionState::Failed { .. }
                | ActionState::Indeterminate { .. } => None,
            })
            .max()
            .unwrap_or(InterruptionRequirement::None);
        let authorization = match &operation.state {
            OperationState::PendingAuthorization { action_id } => operation
                .intent
                .action(action_id)
                .map(|action| requirement_for_effect(action.effect))
                .ok_or(CoordinatorError::NotPendingAuthorization { operation_id })?,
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
        let identity = observed_identity(&operation);
        let verification = self
            .backend
            .verify_final(&operation.intent.canonical_spec, identity)
            .map_err(|source| CoordinatorError::Backend {
                phase: Phase::Verify,
                source,
            })?;
        Ok((verification.state, verification.all_satisfied))
    }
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
            Some(
                ActionState::Started
                | ActionState::Failed { .. }
                | ActionState::Indeterminate { .. },
            )
            | None => None,
        })
        .or(operation.intent.storage_identity.as_ref())
}

#[cfg(test)]
#[path = "coordinator_tests.rs"]
mod tests;

/// BLAKE3 over canonical JSON.
pub(super) fn canonical_digest<T: serde::Serialize>(value: &T) -> Result<Digest, CoordinatorError> {
    let bytes = serde_json::to_vec(value).map_err(|error| CoordinatorError::Digest {
        detail: error.to_string(),
    })?;
    Ok(Digest::from_bytes(*blake3::hash(&bytes).as_bytes()))
}
