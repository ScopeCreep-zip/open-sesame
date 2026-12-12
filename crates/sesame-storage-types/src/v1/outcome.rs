//! Results of workspace storage operations.
//!
//! An outcome distinguishes actions the helper performed, actions
//! whose postconditions already held (never attributed to or reverted
//! by the helper), and actions deferred for a typed reason. The
//! required interruption is derived from the deferrals, never set
//! independently.

use serde::{Deserialize, Serialize};

use super::diagnostic::StorageDiagnostic;
use super::plan::{InterruptionRequirement, OperationId, StorageEffect};
use super::state::WorkspaceStorageState;

/// Portable result classification. Numeric process exit codes belong to the
/// application; this vocabulary preserves distinctions across interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageOutcomeKind {
    Converged,
    Changed,
    Deferred,
    Busy,
    Denied,
    Stale,
    Failed,
    Indeterminate,
}

/// Result of applying or recovering a workspace storage operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceStorageOutcome {
    operation_id: OperationId,
    state: WorkspaceStorageState,
    completed: Vec<CompletedAction>,
    already_satisfied: Vec<StorageEffect>,
    deferred: Vec<DeferredAction>,
    warnings: Vec<StorageDiagnostic>,
}

impl WorkspaceStorageOutcome {
    #[must_use]
    pub fn new(
        operation_id: OperationId,
        state: WorkspaceStorageState,
        completed: Vec<CompletedAction>,
        already_satisfied: Vec<StorageEffect>,
        deferred: Vec<DeferredAction>,
        warnings: Vec<StorageDiagnostic>,
    ) -> Self {
        Self {
            operation_id,
            state,
            completed,
            already_satisfied,
            deferred,
            warnings,
        }
    }

    #[must_use]
    pub const fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }

    /// Verified state after the operation.
    #[must_use]
    pub const fn state(&self) -> &WorkspaceStorageState {
        &self.state
    }

    /// Actions the helper performed.
    #[must_use]
    pub fn completed(&self) -> &[CompletedAction] {
        &self.completed
    }

    /// Effects whose postconditions held before the helper acted.
    #[must_use]
    pub fn already_satisfied(&self) -> &[StorageEffect] {
        &self.already_satisfied
    }

    /// Actions that take effect only after user or system action.
    #[must_use]
    pub fn deferred(&self) -> &[DeferredAction] {
        &self.deferred
    }

    #[must_use]
    pub fn warnings(&self) -> &[StorageDiagnostic] {
        &self.warnings
    }

    /// The strongest interruption any deferral requires.
    #[must_use]
    pub fn interruption(&self) -> InterruptionRequirement {
        self.deferred
            .iter()
            .map(|deferred| deferred.reason.interruption())
            .max()
            .unwrap_or(InterruptionRequirement::None)
    }
}

/// A storage action the helper performed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletedAction {
    pub effect: StorageEffect,
    /// Human-readable description of what happened.
    pub detail: String,
}

/// Why an action takes effect only later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeferralReason {
    /// A reboot activates the change (for example `synthetic.conf`).
    RebootRequired,
    /// A background item awaits user approval
    /// (`SMAppService` `RequiresApproval`).
    ApprovalRequired,
}

impl DeferralReason {
    /// Interruption implied by this reason.
    #[must_use]
    pub const fn interruption(self) -> InterruptionRequirement {
        match self {
            Self::RebootRequired => InterruptionRequirement::Reboot,
            Self::ApprovalRequired => InterruptionRequirement::Approval,
        }
    }

    /// What the user must do.
    #[must_use]
    pub const fn user_action(self) -> &'static str {
        match self {
            Self::RebootRequired => "Restart the computer",
            Self::ApprovalRequired => {
                "Approve Open Sesame in System Settings > General > Login Items"
            }
        }
    }
}

/// An action that takes effect only after user or system action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeferredAction {
    pub effect: StorageEffect,
    pub reason: DeferralReason,
    /// Human-readable detail of what was staged.
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::state::{
        BootIntegrationState, EncryptionState, MountState, OwnershipState, StorageAvailability,
        StorageHealth, StorageIdentityState, WorkspaceStorageCapabilities,
    };

    fn state() -> WorkspaceStorageState {
        WorkspaceStorageState {
            availability: StorageAvailability::Available,
            identity: StorageIdentityState::None,
            mount: MountState::NotApplicable,
            encryption: EncryptionState::NotApplicable,
            ownership: OwnershipState::NotApplicable,
            boot: BootIntegrationState::NotApplicable,
            health: StorageHealth::Healthy,
            capabilities: WorkspaceStorageCapabilities {
                global_mount: true,
                boot_mount: true,
                dedicated_encryption: true,
                platform_encryption: false,
                privilege_escalation: true,
            },
            diagnostics: Vec::new(),
        }
    }

    fn outcome(deferred: Vec<DeferredAction>) -> WorkspaceStorageOutcome {
        WorkspaceStorageOutcome::new(
            OperationId::generate(),
            state(),
            Vec::new(),
            Vec::new(),
            deferred,
            Vec::new(),
        )
    }

    fn deferred(reason: DeferralReason) -> DeferredAction {
        DeferredAction {
            effect: StorageEffect::ConfigureMountPoint,
            reason,
            detail: "staged".into(),
        }
    }

    #[test]
    fn no_deferral_means_no_interruption() {
        assert_eq!(
            outcome(Vec::new()).interruption(),
            InterruptionRequirement::None
        );
    }

    #[test]
    fn approval_is_not_reported_as_reboot() {
        assert_eq!(
            outcome(vec![deferred(DeferralReason::ApprovalRequired)]).interruption(),
            InterruptionRequirement::Approval
        );
    }

    #[test]
    fn reboot_dominates_approval() {
        assert_eq!(
            outcome(vec![
                deferred(DeferralReason::ApprovalRequired),
                deferred(DeferralReason::RebootRequired),
            ])
            .interruption(),
            InterruptionRequirement::Reboot
        );
    }

    #[test]
    fn every_reason_has_distinct_user_action() {
        assert_ne!(
            DeferralReason::RebootRequired.user_action(),
            DeferralReason::ApprovalRequired.user_action()
        );
    }
}
