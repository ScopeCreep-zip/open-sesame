//! Explicit lifecycle intent, independent of conflict-handling preferences.

use dcbor::deranged::RangedU32;
use dcbor::{
    CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, Rule, RuledText, State, Step,
    ValueRule, Verbatim,
};
use sesame_types::v1::exact::Positive;
use sesame_types::v1::exact::identifier::Lookup;

pub use super::lifecycle::RequestedOutcome;
use super::policy::{AdoptionPolicy, AvailabilityPolicy, EncryptionPolicy, UnlockPolicy};
pub use super::policy::{MountPointError, WorkspaceMountPoint, WorkspaceStorageSpec};
use super::scope::AccountTarget;

#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum StorageShape {
    #[cbor(n = 0)]
    Directory,
    #[cbor(n = 1)]
    Dedicated {
        #[cbor(n = 0)]
        backing: BackingSelection,
        #[cbor(n = 1)]
        filesystem: LinuxFilesystem,
    },
    #[cbor(n = 2)]
    Apfs,
}

#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum BackingSelection {
    /// The helper chooses custody and location from administrative policy.
    #[cbor(n = 0)]
    ManagedImage {
        #[cbor(n = 0)]
        size_bytes: Positive,
    },
    /// Names an administrator-defined device selection, not a native pathname.
    #[cbor(n = 1)]
    ApprovedDevice {
        #[cbor(n = 0)]
        selection: DeviceSelection,
    },
}

/// Identifier in administrator-controlled device policy, never an OS path.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct DeviceSelection(RuledText<DeviceSelectionRule>);

/// The one statement of a device selection's rule.
pub enum DeviceSelectionRule {}

/// No selection ends after `.` or `..` alone.
impl ValueRule for DeviceSelectionRule {
    const RULE: Rule = {
        const ANY: &[Step] = &[
            Step::chars('-', '.', 3),
            Step::chars('0', '9', 3),
            Step::chars('A', 'Z', 3),
            Step::chars('_', '_', 3),
            Step::chars('a', 'z', 3),
        ];
        Rule::new(&[
            State::open(&[
                Step::chars('-', '-', 3),
                Step::chars('.', '.', 1),
                Step::chars('0', '9', 3),
                Step::chars('A', 'Z', 3),
                Step::chars('_', '_', 3),
                Step::chars('a', 'z', 3),
            ]),
            State::open(&[
                Step::chars('-', '-', 3),
                Step::chars('.', '.', 2),
                Step::chars('0', '9', 3),
                Step::chars('A', 'Z', 3),
                Step::chars('_', '_', 3),
                Step::chars('a', 'z', 3),
            ]),
            State::open(ANY),
            State::ending(ANY),
        ])
        .length(1, 128)
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "device selection must be 1..=128 ASCII letters, digits, dots, underscores, or hyphens; dot and dot-dot are forbidden"
)]
pub struct InvalidDeviceSelection;

impl DeviceSelection {
    /// Construct an administrator-defined selection identifier.
    ///
    /// # Errors
    /// Rejects empty or overlong values, `.`/`..`, and characters outside
    /// ASCII letters, digits, dots, underscores, and hyphens.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidDeviceSelection> {
        RuledText::new(value)
            .map(Self)
            .map_err(|_| InvalidDeviceSelection)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for DeviceSelection {
    type Error = InvalidDeviceSelection;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<DeviceSelection> for String {
    fn from(value: DeviceSelection) -> Self {
        value.0.into_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum LinuxFilesystem {
    #[cbor(n = 0)]
    Ext4,
    #[cbor(n = 1)]
    Btrfs,
}

#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct StorageRequest {
    #[cbor(n = 0)]
    pub outcome: RequestedOutcome,
    #[cbor(n = 1)]
    pub target: AccountTarget,
    #[cbor(n = 2)]
    pub shape: StorageShape,
    #[cbor(n = 3)]
    pub configuration: StorageConfiguration,
    #[cbor(n = 4)]
    pub adoption: AdoptionPolicy,
}

/// Desired configuration, with no destructive intent or caller identity.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct StorageConfiguration {
    #[cbor(n = 0)]
    pub mount_point: WorkspaceMountPoint,
    #[cbor(n = 1)]
    pub volume_name: VolumeName,
    #[cbor(n = 2)]
    pub encryption: EncryptionPolicy,
    #[cbor(n = 3)]
    pub unlock: UnlockPolicy,
    #[cbor(n = 4)]
    pub availability: AvailabilityPolicy,
    #[cbor(n = 5)]
    pub case_sensitive: bool,
    #[cbor(n = 6)]
    pub shared_root_mode: PermissionMode,
    #[cbor(n = 7)]
    pub account_subtree_mode: PermissionMode,
}

/// Display label only. It must never be used as a durable resource identity.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct VolumeName(Verbatim<String, Lookup<255>>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("volume name must be 1..=255 UTF-8 bytes without control characters")]
pub struct InvalidVolumeName;

impl VolumeName {
    /// Construct a display label.
    ///
    /// # Errors
    /// Rejects empty labels, labels exceeding 255 UTF-8 bytes, and controls.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidVolumeName> {
        Verbatim::new(value)
            .map(Self)
            .map_err(|_| InvalidVolumeName)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<String> for VolumeName {
    type Error = InvalidVolumeName;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<VolumeName> for String {
    fn from(value: VolumeName) -> Self {
        value.0.into_inner()
    }
}

/// POSIX permission and special-mode bits. Platform support and policy are
/// evaluated separately; this representation cannot encode file-type bits.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct PermissionMode(RangedU32<0, 0o7777>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("permission mode contains bits outside 0o7777")]
pub struct InvalidPermissionMode;

impl PermissionMode {
    pub const SHARED_ROOT: Self = Self(RangedU32::new_static::<0o755>());
    pub const PRIVATE_SUBTREE: Self = Self(RangedU32::new_static::<0o700>());

    /// Construct a permission mode from POSIX permission and special-mode bits.
    ///
    /// # Errors
    /// Rejects any bits outside `0o7777`.
    pub const fn new(value: u32) -> Result<Self, InvalidPermissionMode> {
        match RangedU32::new(value) {
            Some(mode) => Ok(Self(mode)),
            None => Err(InvalidPermissionMode),
        }
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0.get()
    }
}

impl TryFrom<u32> for PermissionMode {
    type Error = InvalidPermissionMode;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PermissionMode> for u32 {
    fn from(value: PermissionMode) -> Self {
        value.bits()
    }
}
