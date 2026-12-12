//! Desired workspace storage policy.
//!
//! These types describe what the workspace storage should look like,
//! not what it currently looks like. Platform adapters compare the
//! desired specification against observed state to produce a
//! reconciliation plan.
//!
//! The policy vocabulary is shaped by all five target platforms:
//!
//! - **Linux**: LUKS2 encrypted partition/loopback with systemd
//!   cryptsetup and mount units.
//! - **macOS**: APFS volume with `FileVault` container encryption,
//!   `synthetic.conf`, fstab, and `LaunchDaemon` boot mounting.
//! - **Windows**: BitLocker-encrypted VHDX or dedicated volume with
//!   Windows Service and mount manager.
//! - **iOS**: Application-container storage, no global mount.
//! - **Android**: Application-container storage, no global mount.

use std::path::PathBuf;

use super::scope::AccountName;
use serde::{Deserialize, Serialize};

/// Desired workspace storage specification.
///
/// Constructed by the application from validated configuration.
/// Passed to `WorkspaceStorage::inspect` and `WorkspaceStorage::plan`
/// to drive reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StorageSpecRepresentation")]
pub struct WorkspaceStorageSpec {
    /// The canonical mount point for the workspace volume.
    pub mount_point: WorkspaceMountPoint,

    /// The principal who should own the workspace storage.
    pub owner: AccountName,

    /// Encryption requirements.
    pub encryption: EncryptionPolicy,

    /// When the workspace volume should be available.
    pub availability: AvailabilityPolicy,

    /// Display name for the workspace volume.
    ///
    /// Used as the APFS volume label, LUKS label, or VHDX
    /// filename. Not used as stable identity — UUID is the
    /// stable identity after creation.
    pub volume_name: String,

    /// Whether the filesystem should be case-sensitive.
    ///
    /// macOS APFS supports both case-sensitive and
    /// case-insensitive volumes. Linux filesystems are typically
    /// case-sensitive. Windows NTFS is case-insensitive by
    /// default but supports case-sensitive directories.
    pub case_sensitive: bool,

    /// Permission mode for the workspace root directory.
    ///
    /// Expressed as a POSIX-style octal mode. On Windows this is
    /// translated to an equivalent ACL.
    pub root_mode: u32,

    /// How to handle an existing volume that matches by name but
    /// has no recorded receipt or has a different UUID than
    /// expected.
    pub conflict_resolution: ConflictResolution,

    /// What happens to data when the workspace is uninstalled.
    pub destruction: DestructionPolicy,
}

impl WorkspaceStorageSpec {
    /// Representation validation only; supported native combinations and
    /// account authorization are evaluated by the helper.
    ///
    /// # Errors
    /// Rejects empty, overlong, or control-containing volume names and root
    /// modes containing bits outside `0o7777`.
    pub fn validate(&self) -> Result<(), SpecificationError> {
        if self.volume_name.is_empty()
            || self.volume_name.len() > 255
            || self.volume_name.chars().any(char::is_control)
        {
            return Err(SpecificationError::VolumeName);
        }
        if self.root_mode & !0o7777 != 0 {
            return Err(SpecificationError::RootMode);
        }
        Ok(())
    }

    /// Default specification matching the bash prototype behavior:
    /// `/workspace`, preferred platform encryption, boot availability,
    /// case-insensitive, mode 755.
    ///
    /// # Panics
    /// Panics if the mount-point validator rejects the constant `/workspace`.
    #[must_use]
    // The literal "/workspace" is absolute, NUL-free, and has no `..`
    // component, so `WorkspaceMountPoint::new` cannot reject it.
    pub fn default_for_user(owner: AccountName) -> Self {
        Self {
            mount_point: WorkspaceMountPoint::new("/workspace")
                .expect("/workspace is a valid absolute path"),
            owner,
            encryption: EncryptionPolicy {
                enforcement: EncryptionEnforcement::Preferred,
                scope: EncryptionScope::PlatformManaged,
            },
            availability: AvailabilityPolicy::AtBoot,
            volume_name: "Workspace".into(),
            case_sensitive: false,
            root_mode: 0o755,
            conflict_resolution: ConflictResolution::Reject,
            destruction: DestructionPolicy::PreserveData,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SpecificationError {
    #[error("volume name must be 1..=255 UTF-8 bytes without control characters")]
    VolumeName,
    #[error("root mode contains bits outside the POSIX permission and special-mode bits")]
    RootMode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StorageSpecRepresentation {
    mount_point: WorkspaceMountPoint,
    owner: AccountName,
    encryption: EncryptionPolicy,
    availability: AvailabilityPolicy,
    volume_name: String,
    case_sensitive: bool,
    root_mode: u32,
    conflict_resolution: ConflictResolution,
    destruction: DestructionPolicy,
}

impl TryFrom<StorageSpecRepresentation> for WorkspaceStorageSpec {
    type Error = SpecificationError;

    fn try_from(value: StorageSpecRepresentation) -> Result<Self, Self::Error> {
        let spec = Self {
            mount_point: value.mount_point,
            owner: value.owner,
            encryption: value.encryption,
            availability: value.availability,
            volume_name: value.volume_name,
            case_sensitive: value.case_sensitive,
            root_mode: value.root_mode,
            conflict_resolution: value.conflict_resolution,
            destruction: value.destruction,
        };
        spec.validate()?;
        Ok(spec)
    }
}

/// Validated mount point for the workspace volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "MountPointRepresentation")]
pub struct WorkspaceMountPoint {
    path: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MountPointRepresentation {
    path: PathBuf,
}

impl TryFrom<MountPointRepresentation> for WorkspaceMountPoint {
    type Error = MountPointError;

    fn try_from(value: MountPointRepresentation) -> Result<Self, Self::Error> {
        Self::new(value.path)
    }
}

impl WorkspaceMountPoint {
    /// Create a validated mount point from an absolute path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is not absolute, contains null
    /// bytes, or contains traversal components.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, MountPointError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(MountPointError::NotAbsolute(path));
        }
        if let Some(s) = path.to_str()
            && s.contains('\0')
        {
            return Err(MountPointError::NullByte(path));
        }
        for component in path.components() {
            if matches!(component, std::path::Component::ParentDir) {
                return Err(MountPointError::Traversal(path));
            }
        }
        Ok(Self { path })
    }

    /// The validated path.
    #[must_use]
    pub fn as_path(&self) -> &std::path::Path {
        &self.path
    }
}

impl std::fmt::Display for WorkspaceMountPoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.path.display())
    }
}

/// Errors from mount point validation.
#[derive(Debug, thiserror::Error)]
pub enum MountPointError {
    #[error("mount point must be an absolute path: {}", .0.display())]
    NotAbsolute(PathBuf),
    #[error("mount point contains null bytes: {}", .0.display())]
    NullByte(PathBuf),
    #[error("mount point contains traversal components: {}", .0.display())]
    Traversal(PathBuf),
}

/// Encryption requirements for workspace storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionPolicy {
    /// How strongly encryption is required.
    pub enforcement: EncryptionEnforcement,
    /// What kind of encryption is expected.
    pub scope: EncryptionScope,
}

/// Selection of unlock custody is independent of protection enforcement.
/// A requested method is not evidence that a native credential is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnlockPolicy {
    PlatformManaged,
    ManagedCredential,
    InteractiveCredential,
    AdministratorProvisionedToken,
}

/// Conditions under which existing storage may become managed. This policy
/// contains no destructive alternative; replacement is explicit lifecycle intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdoptionPolicy {
    RejectUnmanaged,
    AdoptAfterValidation,
}

/// How strongly encryption is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionEnforcement {
    /// Planning fails unless the adapter can establish the
    /// requested protection.
    Required,
    /// Enable encryption where safely possible. If unavailable,
    /// proceed with a warning diagnostic.
    Preferred,
    /// Report encryption state but do not attempt to change it.
    Permitted,
    /// Explicitly require unencrypted storage.
    Disabled,
}

/// What kind of encryption is expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionScope {
    /// Protection inherited from the platform's storage manager.
    /// APFS volume inherits `FileVault`. `BitLocker` protects the
    /// volume through the OS. Mobile containers inherit device
    /// encryption.
    PlatformManaged,
    /// Explicitly managed encryption on the workspace storage
    /// itself. LUKS2 on a dedicated partition. A separately
    /// encrypted APFS volume. A BitLocker-protected VHDX.
    DedicatedWorkspaceStorage,
}

/// When the workspace volume should be available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AvailabilityPolicy {
    /// Mounted automatically at system boot before user login.
    AtBoot,
    /// Mounted on demand when a workspace command needs it.
    OnDemand,
    /// Tied to application lifecycle (mobile platforms).
    ApplicationLifecycle,
}

/// How to handle an existing volume that matches by name but
/// cannot be positively identified as the expected workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictResolution {
    /// Refuse to proceed. Report the conflict as a diagnostic
    /// and require explicit user intervention.
    Reject,
    /// Adopt the existing volume if it passes validation checks
    /// (correct filesystem type, acceptable state). Record a
    /// receipt binding the adopted UUID.
    AdoptIfValid,
    /// Purge the conflicting volume and create a fresh one.
    /// Requires fresh destructive authorization and names the
    /// exact UUID being destroyed.
    PurgeAndRecreate,
}

/// What happens to data when the workspace is uninstalled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DestructionPolicy {
    /// Remove managed integration (boot service, synthetic entry,
    /// fstab) but preserve the volume and its data. The volume
    /// remains accessible through platform-native tools.
    PreserveData,
    /// Delete the volume and all contained data permanently.
    /// Requires fresh destructive authorization and names the
    /// exact UUID.
    PurgeAll,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_mount_point() {
        let mp = WorkspaceMountPoint::new("/workspace").unwrap();
        assert_eq!(mp.as_path(), std::path::Path::new("/workspace"));
    }

    #[test]
    fn mount_point_rejects_relative() {
        assert!(WorkspaceMountPoint::new("workspace").is_err());
    }

    #[test]
    fn mount_point_rejects_traversal() {
        assert!(WorkspaceMountPoint::new("/workspace/../etc").is_err());
    }

    #[test]
    fn mount_point_display() {
        let mp = WorkspaceMountPoint::new("/workspace").unwrap();
        assert_eq!(mp.to_string(), "/workspace");
    }

    #[test]
    fn default_spec_matches_bash_prototype() {
        let owner = AccountName::new("alice").unwrap();
        let spec = WorkspaceStorageSpec::default_for_user(owner);
        assert_eq!(spec.mount_point.as_path().to_str(), Some("/workspace"));
        assert_eq!(spec.volume_name, "Workspace");
        assert_eq!(
            spec.encryption.enforcement,
            EncryptionEnforcement::Preferred
        );
        assert_eq!(spec.encryption.scope, EncryptionScope::PlatformManaged);
        assert_eq!(spec.availability, AvailabilityPolicy::AtBoot);
        assert!(!spec.case_sensitive);
        assert_eq!(spec.root_mode, 0o755);
        assert_eq!(spec.conflict_resolution, ConflictResolution::Reject);
        assert_eq!(spec.destruction, DestructionPolicy::PreserveData);
    }

    #[test]
    fn mount_point_rejects_null_bytes() {
        assert!(WorkspaceMountPoint::new("/work\0space").is_err());
    }

    #[test]
    fn deserialization_cannot_bypass_mount_point_validation() {
        for input in [
            r#"{"path":"relative"}"#,
            r#"{"path":"/workspace/../etc"}"#,
            r#"{"path":"/work\u0000space"}"#,
            r#"{"path":"/workspace","unchecked":true}"#,
        ] {
            assert!(serde_json::from_str::<WorkspaceMountPoint>(input).is_err());
        }
        let point = WorkspaceMountPoint::new("/workspace").unwrap();
        let encoded = serde_json::to_string(&point).unwrap();
        assert_eq!(encoded, r#"{"path":"/workspace"}"#);
        assert_eq!(
            serde_json::from_str::<WorkspaceMountPoint>(&encoded).unwrap(),
            point,
        );
    }

    #[test]
    fn deep_mount_point_valid() {
        let mp = WorkspaceMountPoint::new("/mnt/data/workspace").unwrap();
        assert_eq!(mp.as_path(), std::path::Path::new("/mnt/data/workspace"));
    }

    #[test]
    fn conflict_resolution_variants_distinct() {
        assert_ne!(ConflictResolution::Reject, ConflictResolution::AdoptIfValid);
        assert_ne!(
            ConflictResolution::AdoptIfValid,
            ConflictResolution::PurgeAndRecreate,
        );
    }

    #[test]
    fn destruction_policy_variants_distinct() {
        assert_ne!(DestructionPolicy::PreserveData, DestructionPolicy::PurgeAll,);
    }
}
