//! Postcondition-driven recovery of journaled operations.
//!
//! Recovery never replans: it executes exact persisted intent through
//! the shared executor under the same exclusion as apply
//! ([`Coordinator::drive`] in `DriveMode::Recovery`).
//!
//! Startup ([`Coordinator::recover_on_startup`]):
//! - `Recovering(a)` becomes `PendingAuthorization(a)` before anything
//!   else; startup never resumes an authorized action.
//! - `PendingAuthorization` operations wait for an authenticated client.
//! - Every other incomplete operation is driven; an action requiring
//!   fresh authorization pauses the operation without mutation.
//!
//! Authorized resumption ([`Coordinator::authorize_recovery`]):
//! 1. Acquire exclusive lock and re-fold.
//! 2. Require `PendingAuthorization(a)` for the next incomplete action.
//! 3. Require that action's fresh-authorization recovery policy.
//! 4. Check recovery ownership and derive the persisted effect's requirement.
//! 5. Evaluate platform authorization and append `Recovering(a)`.
//! 6. Drive exact persisted intent, verify, and record terminal state.
//!
//! Proofs and authorization success are never journaled.

use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::operation::OperationState;
use sesame_storage_types::v1::outcome::WorkspaceStorageOutcome;
use sesame_storage_types::v1::plan::OperationId;
use sesame_storage_types::v1::recovery::RecoveryPolicy;

use super::authentication::{AuthenticatedClient, OperationAuthorization};
use super::coordinator::{Coordinator, CoordinatorError, DriveMode};
use super::journal::JournalEvent;
use sesame_storage_backend::v1::StorageBackend;
use sesame_storage_types::v1::authorization::effects::requirement_for_effect;

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod tests;

/// Result of recovering one operation at startup.
#[derive(Debug)]
pub enum StartupResult {
    Completed(Box<WorkspaceStorageOutcome>),
    AwaitingAuthorization,
    Failed(CoordinatorError),
}

impl<B: StorageBackend> Coordinator<B> {
    /// Recover every incomplete operation, in creation order.
    ///
    /// # Errors
    ///
    /// Exclusion failures and journal failures that prevent reading
    /// state. Per-operation outcomes are returned in the report.
    pub fn recover_on_startup(
        &self,
    ) -> Result<Vec<(OperationId, StartupResult)>, CoordinatorError> {
        let _exclusive = self.exclusive()?;
        let folded = self.journal.folded()?;
        let incomplete: Vec<(OperationId, OperationState)> = folded
            .incomplete()
            .into_iter()
            .map(|operation| (operation.intent.operation_id, operation.state.clone()))
            .collect();

        let mut report = Vec::with_capacity(incomplete.len());
        for (operation_id, state) in incomplete {
            let result = match state {
                OperationState::Recovering { action_id } => {
                    match self.journal.append(JournalEvent::Transition {
                        operation_id,
                        state: OperationState::PendingAuthorization { action_id },
                    }) {
                        Ok(_) => StartupResult::AwaitingAuthorization,
                        Err(error) => StartupResult::Failed(CoordinatorError::Journal(error)),
                    }
                }
                OperationState::PendingAuthorization { .. } => StartupResult::AwaitingAuthorization,
                OperationState::Established | OperationState::RecoveryRequired { .. } => {
                    match self.drive(operation_id, DriveMode::Recovery) {
                        Ok(outcome) => StartupResult::Completed(Box::new(outcome)),
                        Err(CoordinatorError::PendingAuthorization { .. }) => {
                            StartupResult::AwaitingAuthorization
                        }
                        Err(error) => StartupResult::Failed(error),
                    }
                }
                OperationState::Completed | OperationState::Failed { .. } => continue,
            };
            report.push((operation_id, result));
        }
        Ok(report)
    }

    /// Resume operation `operation_id`, paused for fresh authorization,
    /// under the authorization `evidence` supports.
    ///
    /// # Errors
    ///
    /// Busy/poisoned exclusion, unknown or non-pending operation,
    /// principal mismatch, authorization outcomes, and execution
    /// failures (which leave the operation `RecoveryRequired` or
    /// pending again).
    pub fn authorize_recovery(
        &self,
        client: &dyn AuthenticatedClient,
        operation_id: OperationId,
        evidence: &AuthorizationEvidence,
    ) -> Result<WorkspaceStorageOutcome, CoordinatorError> {
        let _exclusive = self.exclusive()?;
        let folded = self.journal.folded()?;
        let operation = folded
            .operations
            .get(&operation_id)
            .ok_or(CoordinatorError::UnknownOperation)?;

        let OperationState::PendingAuthorization { action_id } = &operation.state else {
            return Err(CoordinatorError::NotPendingAuthorization { operation_id });
        };
        let action = operation
            .intent
            .action(action_id)
            .ok_or(CoordinatorError::NotPendingAuthorization { operation_id })?;
        if operation.next_incomplete().map(|next| &next.action_id) != Some(action_id) {
            return Err(CoordinatorError::NotPendingAuthorization { operation_id });
        }
        if action.recovery != RecoveryPolicy::RequiresFreshAuthorization {
            return Err(CoordinatorError::NotPendingAuthorization { operation_id });
        }

        operation
            .intent
            .recovery_principal
            .admits(client)
            .map_err(CoordinatorError::PrincipalMismatch)?;

        self.authorizer.authorize(OperationAuthorization {
            principal: client,
            requirement: requirement_for_effect(action.effect),
            evidence,
        })?;

        self.journal.append(JournalEvent::Transition {
            operation_id,
            state: OperationState::Recovering {
                action_id: action_id.clone(),
            },
        })?;

        self.drive(operation_id, DriveMode::Recovery)
    }
}
