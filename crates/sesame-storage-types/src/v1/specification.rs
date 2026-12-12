//! Explicit lifecycle intent, independent of conflict-handling preferences.

use serde::{Deserialize, Serialize};

pub use super::lifecycle::RequestedOutcome;
use super::policy::{AdoptionPolicy, AvailabilityPolicy, EncryptionPolicy, UnlockPolicy};
pub use super::policy::{MountPointError, WorkspaceMountPoint, WorkspaceStorageSpec};
use super::scope::AccountTarget;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum StorageShape {
    Directory,
    Dedicated {
        backing: BackingSelection,
        filesystem: LinuxFilesystem,
    },
    Apfs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BackingSelection {
    /// The helper chooses custody and location from administrative policy.
    ManagedImage { size_bytes: std::num::NonZeroU64 },
    /// Names an administrator-defined device selection, not a native pathname.
    ApprovedDevice { selection: DeviceSelection },
}

/// Identifier in administrator-controlled device policy, never an OS path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DeviceSelection(String);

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
        let value = value.into();
        if value.is_empty()
            || value.len() > 128
            || value == "."
            || value == ".."
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(InvalidDeviceSelection);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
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
        value.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinuxFilesystem {
    Ext4,
    Btrfs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageRequest {
    pub outcome: RequestedOutcome,
    pub target: AccountTarget,
    pub shape: StorageShape,
    pub configuration: StorageConfiguration,
    pub adoption: AdoptionPolicy,
}

/// Desired configuration, with no destructive intent or caller identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfiguration {
    pub mount_point: WorkspaceMountPoint,
    pub volume_name: VolumeName,
    pub encryption: EncryptionPolicy,
    pub unlock: UnlockPolicy,
    pub availability: AvailabilityPolicy,
    pub case_sensitive: bool,
    pub shared_root_mode: PermissionMode,
    pub account_subtree_mode: PermissionMode,
}

/// Display label only. It must never be used as a durable resource identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VolumeName(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("volume name must be 1..=255 UTF-8 bytes without control characters")]
pub struct InvalidVolumeName;

impl VolumeName {
    /// Construct a display label.
    ///
    /// # Errors
    /// Rejects empty labels, labels exceeding 255 UTF-8 bytes, and controls.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidVolumeName> {
        let value = value.into();
        if value.is_empty() || value.len() > 255 || value.chars().any(char::is_control) {
            return Err(InvalidVolumeName);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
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
        value.0
    }
}

/// POSIX permission and special-mode bits. Platform support and policy are
/// evaluated separately; this representation cannot encode file-type bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct PermissionMode(u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("permission mode contains bits outside 0o7777")]
pub struct InvalidPermissionMode;

impl PermissionMode {
    pub const SHARED_ROOT: Self = Self(0o755);
    pub const PRIVATE_SUBTREE: Self = Self(0o700);

    /// Construct a permission mode from POSIX permission and special-mode bits.
    ///
    /// # Errors
    /// Rejects any bits outside `0o7777`.
    pub const fn new(value: u32) -> Result<Self, InvalidPermissionMode> {
        if value & !0o7777 != 0 {
            Err(InvalidPermissionMode)
        } else {
            Ok(Self(value))
        }
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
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
        value.0
    }
}
