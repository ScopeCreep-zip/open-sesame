//! Normalized observed workspace storage state (not mutation authority).
//!
//! These types describe what the workspace storage currently looks
//! like, as observed by the platform adapter. The state is
//! platform-neutral — native evidence (APFS UUIDs, LUKS mapper
//! names, `BitLocker` protector IDs) remains in the adapter.
//! Portable code receives these normalized facts for UI, policy
//! decisions, and plan generation.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::diagnostic::StorageDiagnostic;

/// Native observation status. Failed inspection is never represented as
/// absence; an in-progress result is never represented as a completed change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Inspection<T> {
    Observed(T),
    Absent,
    Inaccessible { detail: String },
    InProgress { detail: String },
    Conflicting { detail: String },
    Unknown { detail: String },
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipObservation {
    pub scope: super::scope::EffectScope,
    pub expected_owner: super::scope::AccountName,
    pub observed_owner: super::scope::AccountName,
    pub expected_mode: super::specification::PermissionMode,
    pub observed_mode: super::specification::PermissionMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum UnlockState {
    Unlocked,
    Locked {
        credential_available: Inspection<bool>,
    },
    Unlocking,
    Unknown,
    NotApplicable,
}

/// Complete observation envelope for lifecycle consumers. Each observation
/// preserves its own uncertainty instead of inheriting an overall health label.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageInspection {
    pub identity: Inspection<super::identity::StorageIdentity>,
    pub mount: Inspection<super::activation::MountOwnership>,
    pub encryption: Inspection<EncryptionState>,
    pub unlock: UnlockState,
    pub shared_root: Inspection<OwnershipObservation>,
    pub account_subtrees: Vec<Inspection<OwnershipObservation>>,
    pub persistent_integration: Inspection<BootIntegrationState>,
    pub health: StorageHealth,
    pub capabilities: WorkspaceStorageCapabilities,
    pub diagnostics: Vec<StorageDiagnostic>,
}

/// Observed state of workspace storage.
///
/// Produced by `WorkspaceStorage::inspect`. Contains normalized
/// facts used by portable UI and policy. Native evidence is
/// retained by the platform adapter and not exposed here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceStorageState {
    /// Whether workspace storage exists and what kind.
    pub availability: StorageAvailability,

    /// Stable identity of the storage, if known.
    pub identity: StorageIdentityState,

    /// Current mount state.
    pub mount: MountState,

    /// Observed encryption state.
    pub encryption: EncryptionState,

    /// Ownership of the workspace root directory.
    pub ownership: OwnershipState,

    /// Boot-time integration state.
    pub boot: BootIntegrationState,

    /// Overall health assessment.
    pub health: StorageHealth,

    /// Platform capabilities relevant to workspace storage.
    pub capabilities: WorkspaceStorageCapabilities,

    /// Structured diagnostics from the inspection.
    pub diagnostics: Vec<StorageDiagnostic>,
}

/// Whether workspace storage exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageAvailability {
    /// No workspace storage exists. Fresh provisioning is needed.
    Absent,
    /// Storage exists and is in a usable state.
    Available,
    /// Storage exists but is in a degraded or partially configured
    /// state that may be repairable.
    Degraded,
    /// Storage exists but is in a conflicting state that requires
    /// explicit resolution.
    Conflicting,
    /// The platform does not support dedicated workspace storage.
    ApplicationManaged,
}

/// Stable identity of the workspace storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageIdentityState {
    /// No storage identity established.
    None,
    /// Storage has a known stable identity that matches a
    /// recorded receipt.
    Known {
        /// Platform-neutral display string for the identity
        /// (e.g. UUID formatted as a string).
        display: String,
    },
    /// Storage exists but its identity does not match the
    /// recorded receipt.
    Mismatched { expected: String, observed: String },
    /// Storage identity could not be determined.
    Unknown,
}

/// Current mount state of the workspace volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountState {
    /// Mounted at the expected mount point.
    Mounted { path: PathBuf },
    /// Mounted at an incorrect location.
    MountedElsewhere { expected: PathBuf, actual: PathBuf },
    /// Not currently mounted.
    Unmounted,
    /// The mount point does not exist (e.g. `synthetic.conf` not
    /// yet processed, reboot required).
    MountPointAbsent,
    /// A different volume is mounted at the expected path.
    OccupiedByOther,
    /// Not applicable (application-managed storage).
    NotApplicable,
}

/// Observed encryption state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionState {
    /// The workspace volume is encrypted and verified.
    Encrypted,
    /// The workspace volume is not encrypted.
    Unencrypted,
    /// Encryption state cannot be determined.
    Unknown,
    /// The volume is encrypted but the unlock credential is
    /// unavailable. Cannot be mounted without recovery.
    EncryptedCredentialUnavailable,
    /// Not applicable (application-managed storage inherits
    /// device encryption).
    NotApplicable,
}

/// Ownership state of the workspace root directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwnershipState {
    /// Owned by the expected principal with expected permissions.
    Correct,
    /// Owned by a different principal or with incorrect
    /// permissions.
    Incorrect {
        expected_owner: String,
        actual_owner: String,
    },
    /// Ownership cannot be determined.
    Unknown,
    /// Not applicable (application-managed storage).
    NotApplicable,
}

/// Boot-time integration state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BootIntegrationState {
    /// All boot-time components are installed and operational.
    Installed,
    /// Components are installed but require user approval before
    /// they will activate (macOS `SMAppService` approval).
    RequiresApproval,
    /// Components are partially installed or stale.
    Degraded,
    /// No boot-time components are installed.
    Absent,
    /// Boot-time integration is not needed.
    NotApplicable,
    /// A reboot is required for configuration changes to take
    /// effect.
    RebootRequired,
}

/// Overall health of the workspace storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageHealth {
    /// Everything is functioning correctly.
    Healthy,
    /// Usable but has non-critical issues.
    Warning,
    /// Unusable or has critical issues.
    Error,
    /// Health cannot be determined.
    Unknown,
}

/// Platform capabilities relevant to workspace storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "five independent platform capabilities, each reported on its own"
)]
pub struct WorkspaceStorageCapabilities {
    /// Whether the platform supports global mount points.
    pub global_mount: bool,
    /// Whether the platform supports boot-time mounting.
    pub boot_mount: bool,
    /// Whether the platform supports dedicated encrypted volumes.
    pub dedicated_encryption: bool,
    /// Whether the platform supports platform-managed encryption.
    pub platform_encryption: bool,
    /// Whether the platform supports privilege escalation for
    /// storage provisioning.
    pub privilege_escalation: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_availability_variants_distinct() {
        let variants = [
            StorageAvailability::Absent,
            StorageAvailability::Available,
            StorageAvailability::Degraded,
            StorageAvailability::Conflicting,
            StorageAvailability::ApplicationManaged,
        ];
        for (i, a) in variants.iter().enumerate() {
            for (j, b) in variants.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b);
                }
            }
        }
    }

    #[test]
    fn mount_state_mounted_elsewhere() {
        let state = MountState::MountedElsewhere {
            expected: PathBuf::from("/workspace"),
            actual: PathBuf::from("/Volumes/Workspace"),
        };
        assert!(matches!(state, MountState::MountedElsewhere { .. }));
    }

    #[test]
    fn identity_mismatch() {
        let state = StorageIdentityState::Mismatched {
            expected: "uuid-aaa".into(),
            observed: "uuid-bbb".into(),
        };
        assert!(matches!(state, StorageIdentityState::Mismatched { .. }));
    }

    #[test]
    fn encryption_credential_unavailable_is_distinct() {
        assert_ne!(
            EncryptionState::EncryptedCredentialUnavailable,
            EncryptionState::Encrypted,
        );
        assert_ne!(
            EncryptionState::EncryptedCredentialUnavailable,
            EncryptionState::Unencrypted,
        );
        assert_ne!(
            EncryptionState::EncryptedCredentialUnavailable,
            EncryptionState::Unknown,
        );
    }

    #[test]
    fn boot_integration_reboot_required_is_distinct() {
        assert_ne!(
            BootIntegrationState::RebootRequired,
            BootIntegrationState::Installed,
        );
        assert_ne!(
            BootIntegrationState::RebootRequired,
            BootIntegrationState::Absent,
        );
    }

    #[test]
    fn capabilities_all_false_represents_mobile() {
        let caps = WorkspaceStorageCapabilities {
            global_mount: false,
            boot_mount: false,
            dedicated_encryption: false,
            platform_encryption: true,
            privilege_escalation: false,
        };
        assert!(!caps.global_mount);
        assert!(caps.platform_encryption);
    }
}
