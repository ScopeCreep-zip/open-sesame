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
/// Wire variants: 0 converged, 1 changed, 2 deferred, 3 busy, 4 denied,
/// 5 stale, 6 failed, 7 indeterminate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum StorageOutcomeKind {
    Converged = 0,
    Changed = 1,
    Deferred = 2,
    Busy = 3,
    Denied = 4,
    Stale = 5,
    Failed = 6,
    Indeterminate = 7,
}

/// Result of applying or recovering a workspace storage operation.
/// Wire keys: 0 operation, 1 state, 2 completed, 3 already satisfied, 4 deferred, 5 warnings.
#[derive(Debug, Clone)]
#[cfg_attr(unix, derive(Serialize, Deserialize), serde(deny_unknown_fields))]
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

/// How the helper established the postcondition after an attempt.
/// Wire variants: 0 executed, 1 converged despite command failure, 2 verified on recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Completion {
    Executed = 0,
    ConvergedAfterError = 1,
    VerifiedOnRecovery = 2,
}

/// Wire keys: 0 effect, 1 completion evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletedAction {
    pub effect: StorageEffect,
    pub completion: Completion,
}

/// Why an action takes effect only later.
/// Wire variants: 0 reboot, 1 approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum DeferralReason {
    /// A reboot activates the change (for example `synthetic.conf`).
    RebootRequired = 0,
    /// A background item awaits user approval
    /// (`SMAppService` `RequiresApproval`).
    ApprovalRequired = 1,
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
}

/// An action that takes effect only after user or system action.
/// Wire keys: 0 effect, 1 reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeferredAction {
    pub effect: StorageEffect,
    pub reason: DeferralReason,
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
    fn outcomes_admit_only_the_effect_and_its_typed_evidence() {
        use sesame_types::v1::{archive, exact};
        for (code, completion) in [
            (0, Completion::Executed),
            (1, Completion::ConvergedAfterError),
            (2, Completion::VerifiedOnRecovery),
        ] {
            assert_eq!(
                exact::decode::<CompletedAction>(&[4, code]).unwrap(),
                CompletedAction {
                    effect: StorageEffect::Mount,
                    completion
                }
            );
        }
        assert_eq!(
            exact::decode::<DeferredAction>(&[1, 1]).unwrap(),
            deferred(DeferralReason::ApprovalRequired)
        );
        for bytes in [&[14, 0][..], &[1], &[1, 3], &[1, 0, 0]] {
            assert!(exact::decode::<CompletedAction>(bytes).is_err());
            assert!(exact::decode::<DeferredAction>(bytes).is_err());
        }
        assert!(exact::decode::<DeferredAction>(&[1, 2]).is_err());
        assert!(
            archive::decode::<CompletedAction>(
                br#"{"effect":"Mount","completion":"Executed","detail":"private"}"#
            )
            .is_err()
        );
        assert!(
            archive::decode::<DeferredAction>(
                br#"{"effect":"Mount","reason":"RebootRequired","detail":"private"}"#
            )
            .is_err()
        );
    }
}
