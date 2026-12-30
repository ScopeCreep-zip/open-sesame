//! Persisted-action executor shared by apply and recovery.
//!
//! Accepts only persisted intent and the backend. Never derives a
//! plan. For one action:
//!
//! ```text
//! inspect postcondition
//! → already satisfied: record AlreadySatisfied (first record) or
//!   Completed (after an earlier attempt)
//! → inspect precondition; changed → conflict (Indeterminate if an
//!   earlier attempt may have acted)
//! → a dangling Started (crash mid-action) is closed as Indeterminate
//! → append/sync Started before mutation
//! → apply exact persisted native action
//! → the command reports success: poll the postcondition under the
//!   persisted convergence policy
//! → the command fails: while the postcondition is unmet and the
//!   precondition still holds, apply again after a wait that starts at
//!   the poll interval and doubles, until the persisted deadline
//! → append Completed, Failed (precondition unchanged), or
//!   Indeterminate (anything else)
//! ```
//!
//! Every backend call is given the identity the operation holds
//! (`established`): the latest one a completed action observed in the
//! journal, and before any does, the intent's.

use dcbor::TryClone;
use sesame_storage_types::v1::operation::{ActionId, OperationFailure};
use sesame_storage_types::v1::outcome::Completion;
use sesame_storage_types::v1::plan::OperationId;
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;

use super::journal::{ActionState, Disposition, JournalEvent, admits_identity};
use super::traits::{Clock, JournalAppendError, JournalStore};
use sesame_storage_backend::v1::executor::{Execution, Executor};
use sesame_storage_backend::v1::{
    ActionOutcome, BackendError, ConditionResult, NativeAction, StorageBackend,
};
use sesame_storage_types::v1::identity::StorageIdentity;

/// Why an action did not complete.
#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    /// The action is identified by the journal's next incomplete entry.
    /// Only the operation class and the native error number leave the backend.
    #[error("action requires recovery")]
    Recovery {
        failure: OperationFailure,
        errno: Option<i32>,
    },
    /// The journal refused or could not durably record a transition.
    #[error("action journal failed")]
    Journal(#[from] JournalAppendError),
}

impl ExecutionError {
    fn recovery(failure: OperationFailure, source: Option<&BackendError>) -> Self {
        Self::Recovery {
            failure,
            errno: source.and_then(|error| sesame_types::v1::PrivateCause::errno(error)),
        }
    }
}

/// Executes persisted actions against a backend.
pub(super) struct JournalDriver<'a, B: StorageBackend> {
    /// The binary's codec authority: an observed identity is measured
    /// against a state record's room before it is recorded.
    pub owner: &'a sesame_types::v1::exact::driver::Governance,
    pub backend: &'a B,
    pub journal: &'a dyn JournalStore<B::Action, B::Condition>,
    pub clock: &'a dyn Clock,
}

impl<B: StorageBackend> JournalDriver<'_, B> {
    /// Execute one persisted action whose current journal state is
    /// `prior`. The action must be the operation's next incomplete
    /// action (enforced by the journal).
    ///
    /// # Errors
    ///
    /// See [`ExecutionError`].
    pub fn execute(
        &self,
        operation_id: OperationId,
        spec: &WorkspaceStorageSpec,
        action: &NativeAction<B::Action, B::Condition>,
        prior: Option<&ActionState>,
        established: Option<&StorageIdentity>,
    ) -> Result<(), ExecutionError> {
        let action_id = &action.action_id;
        let executor = Executor {
            backend: self.backend,
            spec,
            action,
            established,
        };
        let start = || {
            if matches!(prior, Some(ActionState::Started)) {
                self.record(operation_id, action_id, ActionState::Indeterminate)?;
            }
            self.record(operation_id, action_id, ActionState::Started)
        };
        match executor.execute(
            start,
            || self.clock.monotonic_now(),
            |wait| self.clock.sleep(wait),
        )? {
            Execution::InspectionFailed(source) => Err(ExecutionError::recovery(
                OperationFailure::Inspection,
                Some(&source),
            )),
            Execution::AlreadySatisfied(post) => {
                self.record_satisfied(operation_id, action, prior, post)
            }
            Execution::PreconditionChanged if matches!(prior, Some(ActionState::Started)) => {
                Err(self.indeterminate(operation_id, action_id, None))
            }
            Execution::PreconditionChanged => Err(ExecutionError::recovery(
                OperationFailure::PreconditionChanged,
                None,
            )),
            Execution::ObservationLost(source) => {
                Err(self.indeterminate(operation_id, action_id, Some(&source)))
            }
            Execution::Attempted { command, post, .. } => self.finish_attempt(
                operation_id,
                spec,
                action,
                established,
                command.as_ref(),
                post,
            ),
        }
    }

    fn finish_attempt(
        &self,
        operation_id: OperationId,
        spec: &WorkspaceStorageSpec,
        action: &NativeAction<B::Action, B::Condition>,
        established: Option<&StorageIdentity>,
        execution: Result<&ActionOutcome, &BackendError>,
        converged: ConditionResult,
    ) -> Result<(), ExecutionError> {
        let action_id = &action.action_id;
        if converged.satisfied {
            self.check_identity(
                operation_id,
                action_id,
                &converged,
                Some(&ActionState::Started),
            )?;
            let completion = match execution {
                Ok(ActionOutcome::Executed) => Disposition::Completed(Completion::Executed),
                Ok(ActionOutcome::Deferred(reason)) => Disposition::Deferred(*reason),
                Err(_) => Disposition::Completed(Completion::ConvergedAfterError),
            };
            return self.record_completion(operation_id, action, converged, completion);
        }

        let source = execution.err();
        match self
            .backend
            .inspect_condition(spec, action.precondition.as_ref(), established)
        {
            Ok(pre) if pre.satisfied => {
                self.record(operation_id, action_id, ActionState::Failed)?;
                Err(ExecutionError::recovery(
                    OperationFailure::Application,
                    source,
                ))
            }
            Ok(_) => Err(self.indeterminate(operation_id, action_id, source)),
            Err(cause) => Err(self.indeterminate(operation_id, action_id, Some(&cause))),
        }
    }

    /// A failed journal write takes precedence over the intended outcome.
    fn indeterminate(
        &self,
        operation_id: OperationId,
        action_id: &ActionId,
        source: Option<&BackendError>,
    ) -> ExecutionError {
        match self.record(operation_id, action_id, ActionState::Indeterminate) {
            Ok(()) => ExecutionError::recovery(OperationFailure::Indeterminate, source),
            Err(source) => ExecutionError::Journal(source),
        }
    }

    /// `VerifyOnly` recovery: inspect the postcondition, record it if it
    /// holds, and never execute.
    ///
    /// # Errors
    ///
    /// [`OperationFailure::ManualIntervention`] when the postcondition is
    /// unmet; inspection and journal failures.
    pub fn verify_only(
        &self,
        operation_id: OperationId,
        spec: &WorkspaceStorageSpec,
        action: &NativeAction<B::Action, B::Condition>,
        prior: Option<&ActionState>,
        established: Option<&StorageIdentity>,
    ) -> Result<(), ExecutionError> {
        let post = self
            .backend
            .inspect_condition(spec, action.postcondition.as_ref(), established)
            .map_err(|source| {
                ExecutionError::recovery(OperationFailure::Inspection, Some(&source))
            })?;
        if !post.satisfied {
            return Err(ExecutionError::recovery(
                OperationFailure::ManualIntervention,
                None,
            ));
        }
        self.record_satisfied(operation_id, action, prior, post)
    }

    fn check_identity(
        &self,
        operation_id: OperationId,
        action_id: &ActionId,
        post: &ConditionResult,
        prior: Option<&ActionState>,
    ) -> Result<(), ExecutionError> {
        let admitted = |identity| admits_identity(self.owner, identity);
        if post.observed_identity.as_ref().is_none_or(admitted) {
            return Ok(());
        }
        if matches!(prior, Some(ActionState::Started)) {
            return Err(self.indeterminate(operation_id, action_id, None));
        }
        Err(ExecutionError::recovery(
            OperationFailure::Indeterminate,
            None,
        ))
    }

    fn record_satisfied(
        &self,
        operation_id: OperationId,
        action: &NativeAction<B::Action, B::Condition>,
        prior: Option<&ActionState>,
        post: ConditionResult,
    ) -> Result<(), ExecutionError> {
        self.check_identity(operation_id, &action.action_id, &post, prior)?;
        if prior.is_some() {
            return self.record_completion(
                operation_id,
                action,
                post,
                Disposition::Completed(Completion::VerifiedOnRecovery),
            );
        }
        self.record(
            operation_id,
            &action.action_id,
            ActionState::AlreadySatisfied {
                observed_identity: post.observed_identity,
            },
        )
        .map_err(ExecutionError::Journal)
    }

    fn record_completion(
        &self,
        operation_id: OperationId,
        action: &NativeAction<B::Action, B::Condition>,
        post: ConditionResult,
        disposition: Disposition,
    ) -> Result<(), ExecutionError> {
        self.record(
            operation_id,
            &action.action_id,
            ActionState::Completed {
                observed_identity: post.observed_identity,
                disposition,
            },
        )
        .map_err(ExecutionError::Journal)
    }

    fn record(
        &self,
        operation_id: OperationId,
        action_id: &ActionId,
        state: ActionState,
    ) -> Result<(), JournalAppendError> {
        self.journal
            .append(JournalEvent::Action {
                operation_id,
                action_id: action_id.try_clone()?,
                state,
            })
            .map(|_| ())
    }
}
