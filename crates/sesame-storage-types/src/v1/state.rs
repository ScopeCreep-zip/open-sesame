//! Normalized observed workspace storage state (not mutation authority).
//!
//! These types describe what the workspace storage currently looks
//! like, as observed by the platform adapter. The state is
//! platform-neutral — native evidence (APFS UUIDs, LUKS mapper
//! names, `BitLocker` protector IDs) remains in the adapter.
//! Portable code receives these normalized facts for UI, policy
//! decisions, and plan generation.

use serde::{Deserialize, Serialize};

use super::authorization::principal::{GroupId, UserId};
use super::diagnostic::StorageDiagnostic;
use super::identity::StorageIdentity;
use super::policy::WorkspaceMountPoint;
use super::specification::PermissionMode;

/// Observed state of workspace storage.
///
/// Produced by `StorageBackend::inspect`. Contains normalized
/// facts used by portable UI and policy. Native evidence is
/// retained by the platform adapter and not exposed here.
/// Wire keys: 0 availability, 1 identity, 2 mount, 3 encryption, 4 ownership,
/// 5 boot, 6 health, 7 capabilities, 8 diagnostics.
#[derive(Debug, Clone)]
#[cfg_attr(unix, derive(Serialize, Deserialize), serde(deny_unknown_fields))]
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
/// Wire variants: 0 absent, 1 available, 2 degraded, 3 conflicting, 4 application managed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum StorageAvailability {
    /// No workspace storage exists. Fresh provisioning is needed.
    Absent = 0,
    /// Storage exists and is in a usable state.
    Available = 1,
    /// Storage exists but is in a degraded or partially configured
    /// state that may be repairable.
    Degraded = 2,
    /// Storage exists but is in a conflicting state that requires
    /// explicit resolution.
    Conflicting = 3,
    /// The platform does not support dedicated workspace storage.
    ApplicationManaged = 4,
}

/// Stable identity of the workspace storage.
/// Wire variants: 0 none, 1 known (0 identity), 2 mismatch (0 expected, 1 observed), 3 unknown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum StorageIdentityState {
    /// No storage identity established.
    None = 0,
    /// Storage has a known stable identity that matches a
    /// recorded receipt.
    Known { identity: StorageIdentity } = 1,
    /// Storage exists but its identity does not match the
    /// recorded receipt.
    Mismatched {
        expected: StorageIdentity,
        observed: StorageIdentity,
    } = 2,
    /// Storage identity could not be determined.
    Unknown = 3,
}

/// Current mount state of the workspace volume.
/// Wire variants: 0 mounted (0 path), 1 elsewhere (0 expected, 1 actual), 2 unmounted,
/// 3 absent, 4 occupied, 5 inapplicable, 6 directory target (0 inspected path).
#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(u8)]
#[cfg_attr(unix, derive(Serialize, Deserialize), serde(deny_unknown_fields))]
pub enum MountState {
    /// Mounted at the expected mount point.
    Mounted { path: WorkspaceMountPoint } = 0,
    /// Mounted at an incorrect location.
    MountedElsewhere {
        expected: WorkspaceMountPoint,
        actual: WorkspaceMountPoint,
    } = 1,
    /// Not currently mounted.
    Unmounted = 2,
    /// The mount point does not exist (e.g. `synthetic.conf` not
    /// yet processed, reboot required).
    MountPointAbsent = 3,
    /// A different volume is mounted at the expected path.
    OccupiedByOther = 4,
    /// Application-managed storage.
    NotApplicable = 5,
    /// Directory backend: inspection does not imply a volume was mounted.
    DirectoryTarget { path: WorkspaceMountPoint } = 6,
}

impl MountState {
    #[must_use]
    pub fn inspected_path(&self) -> Option<&std::path::Path> {
        match self {
            Self::Mounted { path }
            | Self::DirectoryTarget { path }
            | Self::MountedElsewhere { expected: path, .. } => Some(path.as_path()),
            Self::Unmounted
            | Self::MountPointAbsent
            | Self::OccupiedByOther
            | Self::NotApplicable => None,
        }
    }
}

/// Observed encryption state.
/// Wire variants: 0 encrypted, 1 unencrypted, 2 unknown, 3 credential unavailable, 4 inapplicable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EncryptionState {
    /// The workspace volume is encrypted and verified.
    Encrypted = 0,
    /// The workspace volume is not encrypted.
    Unencrypted = 1,
    /// Encryption state cannot be determined.
    Unknown = 2,
    /// The encrypted volume cannot be unlocked without recovery.
    EncryptedCredentialUnavailable = 3,
    /// Application-managed storage inherits device encryption.
    NotApplicable = 4,
}

/// Wire keys: 0 user ID, 1 group ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryOwner {
    pub uid: UserId,
    pub gid: GroupId,
}

impl DirectoryOwner {
    #[must_use]
    pub const fn new(uid: u32, gid: u32) -> Self {
        Self {
            uid: UserId::new(uid),
            gid: GroupId::new(gid),
        }
    }
}

/// Ownership state of the workspace root directory.
/// Wire variants: 0 correct, 1 incorrect (0 expected owner, 1 actual owner,
/// 2 expected mode, 3 actual mode), 2 unknown, 3 inapplicable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum OwnershipState {
    Correct = 0,
    Incorrect {
        expected_owner: DirectoryOwner,
        actual_owner: DirectoryOwner,
        expected_mode: PermissionMode,
        actual_mode: PermissionMode,
    } = 1,
    Unknown = 2,
    NotApplicable = 3,
}

/// Boot-time integration state.
/// Wire variants: 0 installed, 1 approval required, 2 degraded, 3 absent, 4 inapplicable, 5 reboot required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BootIntegrationState {
    /// All boot-time components are installed and operational.
    Installed = 0,
    /// Components are installed but require user approval before
    /// they will activate (macOS `SMAppService` approval).
    RequiresApproval = 1,
    /// Components are partially installed or stale.
    Degraded = 2,
    /// No boot-time components are installed.
    Absent = 3,
    /// Boot-time integration is not needed.
    NotApplicable = 4,
    /// A reboot is required for configuration changes to take
    /// effect.
    RebootRequired = 5,
}

/// Overall health of the workspace storage.
/// Wire variants: 0 healthy, 1 warning, 2 error, 3 unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum StorageHealth {
    /// Everything is functioning correctly.
    Healthy = 0,
    /// Usable but has non-critical issues.
    Warning = 1,
    /// Unusable or has critical issues.
    Error = 2,
    /// Health cannot be determined.
    Unknown = 3,
}

/// Platform capabilities relevant to workspace storage.
/// Wire keys: 0 global mount, 1 boot mount, 2 dedicated encryption,
/// 3 platform encryption, 4 privilege escalation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

    #[cfg(unix)]
    #[test]
    fn workspace_observation_has_one_closed_wire_shape() {
        use sesame_types::v1::exact;

        let bytes = [2, 3, 4, 3, 2, 5, 1, 1, 0, 1, 0, 1, 0];
        let state = exact::decode::<WorkspaceStorageState>(&bytes).unwrap();
        assert_eq!(state.availability, StorageAvailability::Degraded);
        assert_eq!(state.identity, StorageIdentityState::Unknown);
        assert_eq!(state.mount, MountState::OccupiedByOther);
        assert_eq!(
            state.encryption,
            EncryptionState::EncryptedCredentialUnavailable
        );
        assert_eq!(state.ownership, OwnershipState::Unknown);
        assert_eq!(state.boot, BootIntegrationState::RebootRequired);
        assert_eq!(state.health, StorageHealth::Warning);
        assert!(state.capabilities.global_mount);
        assert!(!state.capabilities.boot_mount);
        assert!(state.capabilities.dedicated_encryption);
        assert!(!state.capabilities.platform_encryption);
        assert!(state.capabilities.privilege_escalation);
        assert_eq!(state.diagnostics, []);
        for (field, code) in [5, 4, 7, 5, 4, 6, 4, 2, 2, 2, 2, 2, 1]
            .into_iter()
            .enumerate()
        {
            let mut invalid = bytes;
            invalid[field] = code;
            assert!(
                exact::decode::<WorkspaceStorageState>(&invalid).is_err(),
                "field {field}"
            );
        }
        for end in 0..bytes.len() {
            assert!(exact::decode::<WorkspaceStorageState>(&bytes[..end]).is_err());
        }
        let mut extended = bytes.to_vec();
        extended.push(0);
        assert!(exact::decode::<WorkspaceStorageState>(&extended).is_err());
    }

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
            expected: WorkspaceMountPoint::new("/workspace").unwrap(),
            actual: WorkspaceMountPoint::new("/Volumes/Workspace").unwrap(),
        };
        assert!(matches!(state, MountState::MountedElsewhere { .. }));
        assert_eq!(
            state.inspected_path(),
            Some(std::path::Path::new("/workspace"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn every_mount_path_requires_an_absolute_native_spelling() {
        use sesame_types::v1::exact;
        use std::os::unix::ffi::OsStrExt;
        for bytes in [
            b"\0\x02/\xff".as_slice(),
            b"\x06\x02/\xff",
            b"\x01\x02/\xff\x02/a",
        ] {
            let state = exact::decode::<MountState>(bytes).unwrap();
            assert_eq!(
                state.inspected_path().unwrap().as_os_str().as_bytes(),
                b"/\xff"
            );
        }
        for bytes in [
            b"\0\x01x".as_slice(),
            b"\x06\x02/\0",
            b"\x01\x01x\x01/",
            b"\x01\x01/\x03/..",
        ] {
            assert!(exact::decode::<MountState>(bytes).is_err());
        }
    }

    #[test]
    fn identity_mismatch() {
        let state = StorageIdentityState::Mismatched {
            expected: StorageIdentity::apfs(uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(3))
                .unwrap(),
            observed: StorageIdentity::apfs(uuid::Uuid::from_u128(2), uuid::Uuid::from_u128(3))
                .unwrap(),
        };
        assert!(matches!(state, StorageIdentityState::Mismatched { .. }));
        for bytes in [
            br#"{"Known":{"display":"private"}}"#.as_slice(),
            br#"{"Mismatched":{"expected":"private","observed":"private"}}"#,
        ] {
            assert!(sesame_types::v1::archive::decode::<StorageIdentityState>(bytes).is_err());
        }
    }

    #[test]
    fn ownership_requires_two_accounts_and_checked_modes() {
        use sesame_types::v1::exact;
        assert_eq!(
            exact::decode::<OwnershipState>(&[1, 1, 2, 3, 4, 5, 6]).unwrap(),
            OwnershipState::Incorrect {
                expected_owner: DirectoryOwner::new(1, 2),
                actual_owner: DirectoryOwner::new(3, 4),
                expected_mode: PermissionMode::new(5).unwrap(),
                actual_mode: PermissionMode::new(6).unwrap(),
            }
        );
        for bytes in [
            &[1, 1][..],
            &[1, 1, 2, 3],
            &[1, 1, 2, 3, 4, 128, 32, 0],
            &[1, 1, 2, 3, 4, 0, 128, 32],
        ] {
            assert!(exact::decode::<OwnershipState>(bytes).is_err());
        }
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
