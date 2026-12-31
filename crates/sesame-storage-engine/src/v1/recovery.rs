//! Postcondition-driven recovery of journaled operations.
//!
//! Recovery never replans: it executes exact persisted intent through
//! the shared executor under the same exclusion as apply
//! (`Coordinator::drive` in `DriveMode::Recovery`).
//!
//! Startup ([`Coordinator::recover_on_startup`]):
//! - An unfinished `Recovering(a)` returns to `PendingAuthorization(a)`.
//!   Once `a` is durably complete, recovery continues at the next action
//!   under its own policy, or proceeds to final verification.
//! - `PendingAuthorization` operations wait for an authenticated client.
//! - Every other incomplete operation is driven; an action requiring
//!   fresh authorization pauses the operation without mutation.
//!
//! Authorized resumption ([`Coordinator::authorize_recovery`]):
//! 1. Acquire exclusive lock and check ownership of the operation.
//! 2. Require `PendingAuthorization(a)` for the next incomplete action.
//! 3. Require that action's fresh-authorization recovery policy.
//! 4. Derive the persisted effect's requirement as reported by status.
//! 5. Evaluate platform authorization and append `Recovering(a)`.
//! 6. Drive exact persisted intent, verify, and record terminal state.
//!
//! Proofs and authorization success are never journaled.

use dcbor::TryClone;
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::operation::{ActionId, OperationState};
use sesame_storage_types::v1::outcome::WorkspaceStorageOutcome;
use sesame_storage_types::v1::plan::OperationId;

use super::authentication::{AuthenticatedClient, OperationAuthorization};
use super::coordinator::{Coordinator, CoordinatorError, DriveMode, pending_requirement};
use super::journal::JournalEvent;
use sesame_storage_backend::v1::StorageBackend;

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

/// Only a successful live authorization followed by a durable transition
/// creates a grant. A restarted helper has no grant to spend.
pub(super) struct RecoveryGrant<'a> {
    operation_id: OperationId,
    action_id: &'a ActionId,
}

impl RecoveryGrant<'_> {
    pub(super) fn admits(self, operation_id: OperationId, action_id: &ActionId) -> bool {
        self.operation_id == operation_id && self.action_id == action_id
    }
}

impl<B: StorageBackend> Coordinator<B> {
    /// Recover every incomplete operation, in identifier order.
    ///
    /// # Errors
    ///
    /// Exclusion failures and journal failures that prevent reading
    /// state. Per-operation outcomes are returned in the report.
    pub fn recover_on_startup(
        &self,
    ) -> Result<Vec<(OperationId, StartupResult)>, CoordinatorError> {
        let _exclusive = self.exclusive()?;
        let incomplete = self.journal.incomplete()?;

        let mut report = Vec::new();
        report.try_reserve_exact(incomplete.len())?;
        for operation_id in incomplete {
            let operation = self.operation(operation_id)?;
            let result = match &operation.state {
                OperationState::PendingAuthorization { .. } => StartupResult::AwaitingAuthorization,
                OperationState::Established
                | OperationState::RecoveryRequired { .. }
                | OperationState::Recovering { .. } => {
                    drop(operation);
                    match self.drive(operation_id, DriveMode::Recovery(None)) {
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
        let operation = self.owned_operation(client, operation_id)?;

        let OperationState::PendingAuthorization { action_id } = &operation.state else {
            return Err(CoordinatorError::NotPendingAuthorization { operation_id });
        };
        let requirement = pending_requirement(&operation, action_id)?;
        let recovering = action_id.try_clone()?;
        drop(operation.actions);
        drop(operation.intent);
        self.authorizer.authorize(OperationAuthorization {
            principal: client,
            requirement,
            evidence,
        })?;

        self.journal.append(JournalEvent::Transition {
            operation_id,
            state: OperationState::Recovering {
                action_id: recovering,
            },
        })?;

        let grant = RecoveryGrant {
            operation_id,
            action_id,
        };
        self.drive(operation_id, DriveMode::Recovery(Some(grant)))
    }
}
