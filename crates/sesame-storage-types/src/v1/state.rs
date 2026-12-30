//! Normalized observed workspace storage state (not mutation authority).
//!
//! These types describe what the workspace storage currently looks
//! like, as observed by the platform adapter. The state is
//! platform-neutral — native evidence (APFS UUIDs, LUKS mapper
//! names, `BitLocker` protector IDs) remains in the adapter.
//! Portable code receives these normalized facts for UI, policy
//! decisions, and plan generation.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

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
/// A closed record.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct WorkspaceStorageState {
    /// Whether workspace storage exists and what kind.
    #[cbor(n = 0)]
    pub availability: StorageAvailability,

    /// Stable identity of the storage, if known.
    #[cbor(n = 1)]
    pub identity: StorageIdentityState,

    /// Current mount state.
    #[cbor(n = 2)]
    pub mount: MountState,

    /// Observed encryption state.
    #[cbor(n = 3)]
    pub encryption: EncryptionState,

    /// Ownership of the workspace root directory.
    #[cbor(n = 4)]
    pub ownership: OwnershipState,

    /// Boot-time integration state.
    #[cbor(n = 5)]
    pub boot: BootIntegrationState,

    /// Overall health assessment.
    #[cbor(n = 6)]
    pub health: StorageHealth,

    /// Platform capabilities relevant to workspace storage.
    #[cbor(n = 7)]
    pub capabilities: WorkspaceStorageCapabilities,

    /// Structured diagnostics from the inspection.
    #[cbor(n = 8)]
    pub diagnostics: Vec<StorageDiagnostic>,
}

/// Whether workspace storage exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum StorageAvailability {
    /// No workspace storage exists. Fresh provisioning is needed.
    #[cbor(n = 0)]
    Absent,
    /// Storage exists and is in a usable state.
    #[cbor(n = 1)]
    Available,
    /// Storage exists but is in a degraded or partially configured
    /// state that may be repairable.
    #[cbor(n = 2)]
    Degraded,
    /// Storage exists but is in a conflicting state that requires
    /// explicit resolution.
    #[cbor(n = 3)]
    Conflicting,
    /// The platform does not support dedicated workspace storage.
    #[cbor(n = 4)]
    ApplicationManaged,
}

/// Stable identity of the workspace storage.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum StorageIdentityState {
    /// No storage identity established.
    #[cbor(n = 0)]
    None,
    /// Storage has a known stable identity that matches a
    /// recorded receipt.
    #[cbor(n = 1)]
    Known {
        #[cbor(n = 0)]
        identity: StorageIdentity,
    },
    /// Storage exists but its identity does not match the
    /// recorded receipt.
    #[cbor(n = 2)]
    Mismatched {
        #[cbor(n = 0)]
        expected: StorageIdentity,
        #[cbor(n = 1)]
        observed: StorageIdentity,
    },
    /// Storage identity could not be determined.
    #[cbor(n = 3)]
    Unknown,
}

/// Current mount state of the workspace volume.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum MountState {
    /// Mounted at the expected mount point.
    #[cbor(n = 0)]
    Mounted {
        #[cbor(n = 0)]
        path: WorkspaceMountPoint,
    },
    /// Mounted at an incorrect location.
    #[cbor(n = 1)]
    MountedElsewhere {
        #[cbor(n = 0)]
        expected: WorkspaceMountPoint,
        #[cbor(n = 1)]
        actual: WorkspaceMountPoint,
    },
    /// Not currently mounted.
    #[cbor(n = 2)]
    Unmounted,
    /// The mount point does not exist (e.g. `synthetic.conf` not
    /// yet processed, reboot required).
    #[cbor(n = 3)]
    MountPointAbsent,
    /// A different volume is mounted at the expected path.
    #[cbor(n = 4)]
    OccupiedByOther,
    /// Application-managed storage.
    #[cbor(n = 5)]
    NotApplicable,
    /// Directory backend: inspection does not imply a volume was mounted.
    #[cbor(n = 6)]
    DirectoryTarget {
        /// The path inspected.
        #[cbor(n = 0)]
        path: WorkspaceMountPoint,
    },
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum EncryptionState {
    /// The workspace volume is encrypted and verified.
    #[cbor(n = 0)]
    Encrypted,
    /// The workspace volume is not encrypted.
    #[cbor(n = 1)]
    Unencrypted,
    /// Encryption state cannot be determined.
    #[cbor(n = 2)]
    Unknown,
    /// The encrypted volume cannot be unlocked without recovery.
    #[cbor(n = 3)]
    EncryptedCredentialUnavailable,
    /// Application-managed storage inherits device encryption.
    #[cbor(n = 4)]
    NotApplicable,
}

/// A directory's user and group: a closed record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct DirectoryOwner {
    #[cbor(n = 0)]
    pub uid: UserId,
    #[cbor(n = 1)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum OwnershipState {
    #[cbor(n = 0)]
    Correct,
    #[cbor(n = 1)]
    Incorrect {
        #[cbor(n = 0)]
        expected_owner: DirectoryOwner,
        #[cbor(n = 1)]
        actual_owner: DirectoryOwner,
        #[cbor(n = 2)]
        expected_mode: PermissionMode,
        #[cbor(n = 3)]
        actual_mode: PermissionMode,
    },
    #[cbor(n = 2)]
    Unknown,
    #[cbor(n = 3)]
    NotApplicable,
}

/// Boot-time integration state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum BootIntegrationState {
    /// All boot-time components are installed and operational.
    #[cbor(n = 0)]
    Installed,
    /// Components are installed but require user approval before
    /// they will activate (macOS `SMAppService` approval).
    #[cbor(n = 1)]
    RequiresApproval,
    /// Components are partially installed or stale.
    #[cbor(n = 2)]
    Degraded,
    /// No boot-time components are installed.
    #[cbor(n = 3)]
    Absent,
    /// Boot-time integration is not needed.
    #[cbor(n = 4)]
    NotApplicable,
    /// A reboot is required for configuration changes to take
    /// effect.
    #[cbor(n = 5)]
    RebootRequired,
}

/// Overall health of the workspace storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum StorageHealth {
    /// Everything is functioning correctly.
    #[cbor(n = 0)]
    Healthy,
    /// Usable but has non-critical issues.
    #[cbor(n = 1)]
    Warning,
    /// Unusable or has critical issues.
    #[cbor(n = 2)]
    Error,
    /// Health cannot be determined.
    #[cbor(n = 3)]
    Unknown,
}

/// Platform capabilities relevant to workspace storage: a closed record,
/// every capability stated.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "five independent platform capabilities, each reported on its own"
)]
pub struct WorkspaceStorageCapabilities {
    /// Whether the platform supports global mount points.
    #[cbor(n = 0)]
    pub global_mount: bool,
    /// Whether the platform supports boot-time mounting.
    #[cbor(n = 1)]
    pub boot_mount: bool,
    /// Whether the platform supports dedicated encrypted volumes.
    #[cbor(n = 2)]
    pub dedicated_encryption: bool,
    /// Whether the platform supports platform-managed encryption.
    #[cbor(n = 3)]
    pub platform_encryption: bool,
    /// Whether the platform supports privilege escalation for
    /// storage provisioning.
    #[cbor(n = 4)]
    pub privilege_escalation: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    use sesame_types::v1::exact::test_seams::{complete, refuses, vector, wire_cases};

    /// `{0: a, 1: i, 2: m, 3: e, 4: o, 5: b, 6: h, 7: {0..4: capabilities},
    /// 8: diagnostics}`: an observation whose seven states are the bare
    /// numbers `states`.
    fn observed(states: [u8; 7], capabilities: [u8; 5], diagnostics: u8) -> Vec<u8> {
        let mut wire = vec![0xa9];
        for (key, state) in (0..).zip(states) {
            wire.extend_from_slice(&[key, state]);
        }
        wire.extend_from_slice(&[0x07, 0xa5]);
        for (key, capability) in (0..).zip(capabilities) {
            wire.extend_from_slice(&[key, capability]);
        }
        wire.extend_from_slice(&[0x08, diagnostics]);
        wire
    }

    #[test]
    fn workspace_observation_has_one_closed_wire_shape() {
        const STATES: [u8; 7] = [2, 3, 4, 3, 2, 5, 1];
        const CAPABILITIES: [u8; 5] = [0xf5, 0xf4, 0xf5, 0xf4, 0xf5];
        complete(
            &observed(STATES, CAPABILITIES, 0x80),
            |state: &WorkspaceStorageState| check(state),
        );
        // Each state past its last number, and the two that hold fields
        // stated bare.
        for (field, code) in [5, 4, 7, 5, 4, 6, 4].into_iter().enumerate() {
            let mut states = STATES;
            states[field] = code;
            refuses::<WorkspaceStorageState>(&observed(states, CAPABILITIES, 0x80));
        }
        for (field, code) in [(1, 1), (1, 2), (2, 0), (2, 1), (2, 6), (4, 1)] {
            let mut states = STATES;
            states[field] = code;
            refuses::<WorkspaceStorageState>(&observed(states, CAPABILITIES, 0x80));
        }
        // A number in a capability's place, and one in the diagnostics'.
        for field in 0..CAPABILITIES.len() {
            let mut capabilities = CAPABILITIES;
            capabilities[field] = 0x01;
            refuses::<WorkspaceStorageState>(&observed(STATES, capabilities, 0x80));
        }
        refuses::<WorkspaceStorageState>(&observed(STATES, CAPABILITIES, 0x00));
    }

    fn check(state: &WorkspaceStorageState) {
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
    }

    #[test]
    fn the_states_without_fields_are_their_numbers() {
        use BootIntegrationState::{Installed, RebootRequired, RequiresApproval};
        wire_cases(&[
            (&[0x00][..], StorageAvailability::Absent),
            (&[0x01], StorageAvailability::Available),
            (&[0x02], StorageAvailability::Degraded),
            (&[0x03], StorageAvailability::Conflicting),
            (&[0x04], StorageAvailability::ApplicationManaged),
        ]);
        wire_cases(&[
            (&[0x00][..], EncryptionState::Encrypted),
            (&[0x01], EncryptionState::Unencrypted),
            (&[0x02], EncryptionState::Unknown),
            (&[0x03], EncryptionState::EncryptedCredentialUnavailable),
            (&[0x04], EncryptionState::NotApplicable),
        ]);
        wire_cases(&[
            (&[0x00][..], Installed),
            (&[0x01], RequiresApproval),
            (&[0x02], BootIntegrationState::Degraded),
            (&[0x03], BootIntegrationState::Absent),
            (&[0x04], BootIntegrationState::NotApplicable),
            (&[0x05], RebootRequired),
        ]);
        wire_cases(&[
            (&[0x00][..], StorageHealth::Healthy),
            (&[0x01], StorageHealth::Warning),
            (&[0x02], StorageHealth::Error),
            (&[0x03], StorageHealth::Unknown),
        ]);
        refuses::<StorageHealth>(b"\x67Healthy");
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
        use std::os::unix::ffi::OsStrExt;
        // `[0, {0: h'2fff'}]`, `[6, {0: h'2fff'}]` and
        // `[1, {0: h'2fff', 1: h'2f61'}]`: a path that is no text.
        for wire in [
            b"\x82\x00\xa1\x00\x42/\xff".as_slice(),
            b"\x82\x06\xa1\x00\x42/\xff",
            b"\x82\x01\xa2\x00\x42/\xff\x01\x42/a",
        ] {
            complete(wire, |state: &MountState| {
                assert_eq!(
                    state.inspected_path().unwrap().as_os_str().as_bytes(),
                    b"/\xff"
                );
            });
        }
        for refused in [
            // A relative path, a NUL, a relative expectation, a parent
            // component, a text in the path's place, and no second path.
            b"\x82\x00\xa1\x00\x41x".as_slice(),
            b"\x82\x06\xa1\x00\x42/\0",
            b"\x82\x01\xa2\x00\x41x\x01\x41/",
            b"\x82\x01\xa2\x00\x41/\x01\x43/..",
            b"\x82\x00\xa1\x00\x62/a",
            b"\x82\x01\xa1\x00\x41/",
        ] {
            refuses::<MountState>(refused);
        }
        for (wire, state) in [
            (0x02, MountState::Unmounted),
            (0x03, MountState::MountPointAbsent),
            (0x04, MountState::OccupiedByOther),
            (0x05, MountState::NotApplicable),
        ] {
            vector(&state, &[wire]);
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
        vector(&StorageIdentityState::None, &[0x00]);
        vector(&StorageIdentityState::Unknown, &[0x03]);
        for refused in [
            // A display text in an identity's place, in each state that
            // holds one, and a mismatch that states one identity.
            b"\x82\x01\xa1\x00\x67private".as_slice(),
            b"\x82\x02\xa2\x00\x67private\x01\x67private",
            b"\x82\x02\xa1\x00\x67private",
            b"\x04",
        ] {
            refuses::<StorageIdentityState>(refused);
        }
    }

    /// `[1, {0: {0: 1, 1: 2}, 1: {0: 3, 1: 4}, 2: 5, 3: m}]`: an owner of
    /// 1:2 where 3:4 was found, and mode 5 where `mode` was.
    fn incorrect(count: u8, mode: &[u8]) -> Vec<u8> {
        [
            &[0x82, 0x01, 0xa0 | count][..],
            &[0x00, 0xa2, 0x00, 0x01, 0x01, 0x02],
            &[0x01, 0xa2, 0x00, 0x03, 0x01, 0x04],
            &[0x02, 0x05, 0x03],
            mode,
        ]
        .concat()
    }

    #[test]
    fn ownership_requires_two_accounts_and_checked_modes() {
        wire_cases(&[
            (&[0x00][..], OwnershipState::Correct),
            (
                incorrect(4, &[0x06]).as_slice(),
                OwnershipState::Incorrect {
                    expected_owner: DirectoryOwner::new(1, 2),
                    actual_owner: DirectoryOwner::new(3, 4),
                    expected_mode: PermissionMode::new(5).unwrap(),
                    actual_mode: PermissionMode::new(6).unwrap(),
                },
            ),
            (&[0x02], OwnershipState::Unknown),
            (&[0x03], OwnershipState::NotApplicable),
        ]);
        // The greatest mode, and one bit past it in the actual mode's place.
        vector(
            &OwnershipState::Incorrect {
                expected_owner: DirectoryOwner::new(1, 2),
                actual_owner: DirectoryOwner::new(3, 4),
                expected_mode: PermissionMode::new(5).unwrap(),
                actual_mode: PermissionMode::new(0o7777).unwrap(),
            },
            &incorrect(4, &[0x19, 0x0f, 0xff]),
        );
        refuses::<OwnershipState>(&incorrect(4, &[0x19, 0x10, 0x00]));
        for refused in [
            // One account, both accounts without a mode, and a group that is
            // missing from an account.
            &[0x82, 0x01, 0xa1, 0x00, 0xa2, 0x00, 0x01, 0x01, 0x02][..],
            &[
                0x82, 0x01, 0xa2, 0x00, 0xa2, 0x00, 0x01, 0x01, 0x02, 0x01, 0xa2, 0x00, 0x03, 0x01,
                0x04,
            ],
            &[0x82, 0x01, 0xa1, 0x00, 0xa1, 0x00, 0x01],
        ] {
            refuses::<OwnershipState>(refused);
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
