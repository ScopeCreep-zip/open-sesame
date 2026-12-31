//! Results of workspace storage operations.
//!
//! An outcome distinguishes actions the helper performed, actions
//! whose postconditions already held (never attributed to or reverted
//! by the helper), and actions deferred for a typed reason. The
//! required interruption is derived from the deferrals, never set
//! independently.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};

use super::diagnostic::StorageDiagnostic;
use super::plan::{InterruptionRequirement, OperationId, StorageEffect};
use super::state::WorkspaceStorageState;

/// Portable result classification. Numeric process exit codes belong to the
/// application; this vocabulary preserves distinctions across interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum StorageOutcomeKind {
    #[cbor(n = 0)]
    Converged,
    #[cbor(n = 1)]
    Changed,
    #[cbor(n = 2)]
    Deferred,
    #[cbor(n = 3)]
    Busy,
    #[cbor(n = 4)]
    Denied,
    #[cbor(n = 5)]
    Stale,
    #[cbor(n = 6)]
    Failed,
    #[cbor(n = 7)]
    Indeterminate,
}

/// Result of applying or recovering a workspace storage operation. A closed
/// record; every list is stated, empty or not.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct WorkspaceStorageOutcome {
    #[cbor(n = 0)]
    operation_id: OperationId,
    #[cbor(n = 1)]
    state: WorkspaceStorageState,
    #[cbor(n = 2)]
    completed: Vec<CompletedAction>,
    #[cbor(n = 3)]
    already_satisfied: Vec<StorageEffect>,
    #[cbor(n = 4)]
    deferred: Vec<DeferredAction>,
    #[cbor(n = 5)]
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
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum Completion {
    #[cbor(n = 0)]
    Executed,
    /// The postcondition held although the command failed.
    #[cbor(n = 1)]
    ConvergedAfterError,
    #[cbor(n = 2)]
    VerifiedOnRecovery,
}

/// An effect and the evidence of its completion: a closed record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct CompletedAction {
    #[cbor(n = 0)]
    pub effect: StorageEffect,
    #[cbor(n = 1)]
    pub completion: Completion,
}

/// Why an action takes effect only later.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum DeferralReason {
    /// A reboot activates the change (for example `synthetic.conf`).
    #[cbor(n = 0)]
    RebootRequired,
    /// A background item awaits user approval
    /// (`SMAppService` `RequiresApproval`).
    #[cbor(n = 1)]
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
}

/// An action that takes effect only after user or system action: a closed
/// record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct DeferredAction {
    #[cbor(n = 0)]
    pub effect: StorageEffect,
    #[cbor(n = 1)]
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
        use sesame_types::v1::exact::test_seams::{refuses, vector, wire_cases};
        wire_cases(&[
            (&[0x00][..], Completion::Executed),
            (&[0x01], Completion::ConvergedAfterError),
            (&[0x02], Completion::VerifiedOnRecovery),
        ]);
        wire_cases(&[
            (&[0x00][..], DeferralReason::RebootRequired),
            (&[0x01], DeferralReason::ApprovalRequired),
        ]);
        // `{0: 4, 1: n}`: a mount and how it was completed.
        for (code, completion) in [
            (0, Completion::Executed),
            (1, Completion::ConvergedAfterError),
            (2, Completion::VerifiedOnRecovery),
        ] {
            vector(
                &CompletedAction {
                    effect: StorageEffect::Mount,
                    completion,
                },
                &[0xa2, 0x00, 0x04, 0x01, code],
            );
        }
        vector(
            &deferred(DeferralReason::ApprovalRequired),
            &[0xa2, 0x00, 0x01, 0x01, 0x01],
        );
        for refused in [
            // An effect past the last, no evidence, evidence past the last,
            // a narrative beside it, and the positional pair.
            &[0xa2, 0x00, 0x0e, 0x01, 0x00][..],
            &[0xa1, 0x00, 0x01],
            &[0xa2, 0x00, 0x01, 0x01, 0x03],
            b"\xa3\x00\x01\x01\x00\x02\x67private",
            &[0x82, 0x01, 0x00],
        ] {
            refuses::<CompletedAction>(refused);
            refuses::<DeferredAction>(refused);
        }
        refuses::<DeferredAction>(&[0xa2, 0x00, 0x01, 0x01, 0x02]);
    }

    #[test]
    fn a_result_is_classified_by_number() {
        use StorageOutcomeKind::{
            Busy, Changed, Converged, Deferred, Denied, Failed, Indeterminate, Stale,
        };
        sesame_types::v1::exact::test_seams::wire_cases(&[
            (&[0x00][..], Converged),
            (&[0x01], Changed),
            (&[0x02], Deferred),
            (&[0x03], Busy),
            (&[0x04], Denied),
            (&[0x05], Stale),
            (&[0x06], Failed),
            (&[0x07], Indeterminate),
        ]);
    }
}
