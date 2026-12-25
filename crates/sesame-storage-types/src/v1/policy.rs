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
use super::specification::{PermissionMode, VolumeName};
use serde::{Deserialize, Serialize};

/// Desired workspace storage specification.
///
/// Constructed by the application from validated configuration.
/// Passed to `WorkspaceStorage::inspect` and `WorkspaceStorage::plan`
/// to drive reconciliation.
/// Wire keys: 0 `mount_point`, 1 `owner`, 2 `encryption`, 3 `availability`,
/// 4 `volume_name`, 5 `case_sensitive`, 6 `root_mode`, 7 `conflict_resolution`,
/// 8 `destruction`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(unix, derive(Serialize, Deserialize), serde(deny_unknown_fields))]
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
    pub volume_name: VolumeName,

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
    pub root_mode: PermissionMode,

    /// How to handle an existing volume that matches by name but
    /// has no recorded receipt or has a different UUID than
    /// expected.
    pub conflict_resolution: ConflictResolution,

    /// What happens to data when the workspace is uninstalled.
    pub destruction: DestructionPolicy,
}

#[cfg(unix)]
impl sesame_types::v1::exact::Payload for WorkspaceStorageSpec {
    type Storage = Vec<u8>;
}

impl TryFrom<&Self> for WorkspaceStorageSpec {
    type Error = std::collections::TryReserveError;

    fn try_from(spec: &Self) -> Result<Self, Self::Error> {
        Ok(Self {
            mount_point: WorkspaceMountPoint::try_from(&spec.mount_point)?,
            owner: AccountName::try_from(&spec.owner)?,
            volume_name: VolumeName::try_from(&spec.volume_name)?,
            ..*spec
        })
    }
}

impl WorkspaceStorageSpec {
    /// Default specification matching the bash prototype behavior:
    /// `/workspace`, preferred platform encryption, boot availability,
    /// case-insensitive, mode 755.
    ///
    /// # Panics
    /// Panics if the default mount point or volume label violates its domain.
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
            volume_name: VolumeName::new("Workspace").expect("valid default volume label"),
            case_sensitive: false,
            root_mode: PermissionMode::SHARED_ROOT,
            conflict_resolution: ConflictResolution::Reject,
            destruction: DestructionPolicy::PreserveData,
        }
    }
}

/// Validated mount point for the workspace volume.
/// Wire key: 0 `path` (native OS string).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    unix,
    derive(Serialize, Deserialize),
    serde(try_from = "MountPointRepresentation")
)]
pub struct WorkspaceMountPoint {
    #[cfg_attr(
        unix,
        serde(serialize_with = "sesame_types::v1::exact::native_path::serialize")
    )]
    path: PathBuf,
}

impl TryFrom<&Self> for WorkspaceMountPoint {
    type Error = std::collections::TryReserveError;

    fn try_from(point: &Self) -> Result<Self, Self::Error> {
        Ok(Self {
            path: sesame_types::v1::own_path(&point.path)?,
        })
    }
}

#[cfg(unix)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MountPointRepresentation {
    #[serde(deserialize_with = "sesame_types::v1::exact::native_path::deserialize")]
    path: PathBuf,
}

#[cfg(unix)]
impl TryFrom<MountPointRepresentation> for WorkspaceMountPoint {
    type Error = MountPointError;

    fn try_from(value: MountPointRepresentation) -> Result<Self, Self::Error> {
        let MountPointRepresentation { path } = value;
        Self::new(path)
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
        if path.as_os_str().as_encoded_bytes().contains(&0) {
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
/// Wire keys: 0 `enforcement`, 1 `scope`.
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
/// Wire variants: 0 `PlatformManaged`, 1 `ManagedCredential`, 2 `InteractiveCredential`,
/// 3 `AdministratorProvisionedToken`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum UnlockPolicy {
    PlatformManaged = 0,
    ManagedCredential = 1,
    InteractiveCredential = 2,
    AdministratorProvisionedToken = 3,
}

/// Conditions under which existing storage may become managed. This policy
/// contains no destructive alternative; replacement is explicit lifecycle intent.
/// Wire variants: 0 `RejectUnmanaged`, 1 `AdoptAfterValidation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AdoptionPolicy {
    RejectUnmanaged = 0,
    AdoptAfterValidation = 1,
}

/// How strongly encryption is required.
/// Wire variants: 0 `Required`, 1 `Preferred`, 2 `Permitted`, 3 `Disabled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EncryptionEnforcement {
    /// Planning fails unless the adapter can establish the
    /// requested protection.
    Required = 0,
    /// Enable encryption where safely possible. If unavailable,
    /// proceed with a warning diagnostic.
    Preferred = 1,
    /// Report encryption state but do not attempt to change it.
    Permitted = 2,
    /// Explicitly require unencrypted storage.
    Disabled = 3,
}

/// What kind of encryption is expected.
/// Wire variants: 0 `PlatformManaged`, 1 `DedicatedWorkspaceStorage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EncryptionScope {
    /// Protection inherited from the platform's storage manager.
    /// APFS volume inherits `FileVault`. `BitLocker` protects the
    /// volume through the OS. Mobile containers inherit device
    /// encryption.
    PlatformManaged = 0,
    /// Explicitly managed encryption on the workspace storage
    /// itself. LUKS2 on a dedicated partition. A separately
    /// encrypted APFS volume. A BitLocker-protected VHDX.
    DedicatedWorkspaceStorage = 1,
}

/// When the workspace volume should be available.
/// Wire variants: 0 `AtBoot`, 1 `OnDemand`, 2 `ApplicationLifecycle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AvailabilityPolicy {
    /// Mounted automatically at system boot before user login.
    AtBoot = 0,
    /// Mounted on demand when a workspace command needs it.
    OnDemand = 1,
    /// Tied to application lifecycle (mobile platforms).
    ApplicationLifecycle = 2,
}

/// How to handle an existing volume that matches by name but
/// cannot be positively identified as the expected workspace.
/// Wire variants: 0 `Reject`, 1 `AdoptIfValid`, 2 `PurgeAndRecreate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ConflictResolution {
    /// Refuse to proceed. Report the conflict as a diagnostic
    /// and require explicit user intervention.
    Reject = 0,
    /// Adopt the existing volume if it passes validation checks
    /// (correct filesystem type, acceptable state). Record a
    /// receipt binding the adopted UUID.
    AdoptIfValid = 1,
    /// Purge the conflicting volume and create a fresh one.
    /// Requires fresh destructive authorization and names the
    /// exact UUID being destroyed.
    PurgeAndRecreate = 2,
}

/// What happens to data when the workspace is uninstalled.
/// Wire variants: 0 `PreserveData`, 1 `PurgeAll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DestructionPolicy {
    /// Remove managed integration (boot service, synthetic entry,
    /// fstab) but preserve the volume and its data. The volume
    /// remains accessible through platform-native tools.
    PreserveData = 0,
    /// Delete the volume and all contained data permanently.
    /// Requires fresh destructive authorization and names the
    /// exact UUID.
    PurgeAll = 1,
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const _: fn(WorkspaceMountPoint) -> PathBuf = |WorkspaceMountPoint { path }| path;
    const _: fn(MountPointRepresentation) -> PathBuf = |MountPointRepresentation { path }| path;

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
    fn volume_label_checks_both_wire_directions_without_normalization() {
        use sesame_types::v1::archive;
        let mut spec = WorkspaceStorageSpec::default_for_user(AccountName::new("alice").unwrap());
        let document = |label: &str| {
            format!(
                r#"{{"mount_point":{{"path":[47,119,111,114,107,115,112,97,99,101]}},"owner":"alice","encryption":{{"enforcement":"Preferred","scope":"PlatformManaged"}},"availability":"AtBoot","volume_name":"{label}","case_sensitive":false,"root_mode":493,"conflict_resolution":"Reject","destruction":"PreserveData"}}"#
            )
        };
        let over = "é".repeat(128);
        let full = format!("{}e", "é".repeat(127));
        for label in ["", "a\\u0000", "\\u007f", &"x".repeat(256), &over] {
            assert!(archive::decode::<WorkspaceStorageSpec>(document(label).as_bytes()).is_err());
            assert!(archive::decode::<VolumeName>(format!("\"{label}\"").as_bytes()).is_err());
        }
        for invalid in [String::new(), "a\n".into(), "x".repeat(256)] {
            assert!(VolumeName::new(invalid).is_err());
        }
        for label in ["e\u{301}", "é", &"x".repeat(255), &full] {
            spec.volume_name = VolumeName::new(label).unwrap();
            let bytes = serde_json::to_vec(&spec.volume_name).unwrap();
            assert_eq!(
                archive::decode::<VolumeName>(&bytes).unwrap(),
                spec.volume_name
            );
            assert_eq!(spec.volume_name.as_str(), label);
            let input = document(label);
            assert_eq!(
                archive::decode::<WorkspaceStorageSpec>(input.as_bytes()).unwrap(),
                spec
            );
            assert_eq!(serde_json::to_string(&spec).unwrap(), input);
        }
    }

    #[test]
    fn binary_policy_checks_each_field_before_publication() {
        use sesame_types::v1::exact;
        struct PolicyVector;
        impl exact::driver::Contract for PolicyVector {
            const BYTES: usize = 29;
        }
        impl exact::driver::Carries<WorkspaceStorageSpec> for PolicyVector {}
        let owner = exact::driver::Governance::start();
        let scope = owner.scope::<PolicyVector>();
        let input = b"\x0a/workspace\x05alice\x01\x00\x00\x03e\xcc\x81\x00\xed\x03\x00\x00";
        let mut spec = WorkspaceStorageSpec::default_for_user(AccountName::new("alice").unwrap());
        spec.volume_name = VolumeName::new("e\u{301}").unwrap();
        assert_eq!(exact::encode_bounded(&scope, &spec).unwrap(), input);
        assert_eq!(exact::decode::<WorkspaceStorageSpec>(input).unwrap(), spec);
        for (index, byte) in [(12, 0), (21, 0x7f), (22, 0xff), (26, 32)] {
            let mut invalid = *input;
            invalid[index] = byte;
            assert_eq!(
                exact::decode::<WorkspaceStorageSpec>(&invalid),
                Err(exact::DecodeError::Malformed)
            );
        }
        assert!(PermissionMode::new(0o10000).is_err());
        assert!(sesame_types::v1::archive::decode::<PermissionMode>(b"4096").is_err());
        spec.root_mode = PermissionMode::new(0o7777).unwrap();
        assert!(exact::encode_bounded(&scope, &spec).is_ok());
    }

    #[test]
    fn default_spec_matches_bash_prototype() {
        let owner = AccountName::new("alice").unwrap();
        let spec = WorkspaceStorageSpec::default_for_user(owner);
        assert_eq!(spec.mount_point.as_path().to_str(), Some("/workspace"));
        assert_eq!(spec.volume_name.as_str(), "Workspace");
        assert_eq!(
            spec.encryption.enforcement,
            EncryptionEnforcement::Preferred
        );
        assert_eq!(spec.encryption.scope, EncryptionScope::PlatformManaged);
        assert_eq!(spec.availability, AvailabilityPolicy::AtBoot);
        assert!(!spec.case_sensitive);
        assert_eq!(spec.root_mode.bits(), 0o755);
        assert_eq!(spec.conflict_resolution, ConflictResolution::Reject);
        assert_eq!(spec.destruction, DestructionPolicy::PreserveData);
    }

    #[test]
    fn mount_point_rejects_null_bytes() {
        assert!(WorkspaceMountPoint::new("/work\0space").is_err());
    }

    #[test]
    fn native_mount_retention_preserves_bytes_and_rejects_embedded_nul() {
        use std::os::unix::ffi::OsStrExt;
        let native = std::ffi::OsStr::from_bytes;
        assert!(matches!(
            WorkspaceMountPoint::new(native(b"/\xff\0name")),
            Err(MountPointError::NullByte(_))
        ));
        let mut source = WorkspaceStorageSpec::default_for_user(AccountName::new("alice").unwrap());
        source.mount_point = WorkspaceMountPoint::new(native(b"/\xff//e\xcc\x81/")).unwrap();
        let json = br#"{"path":[47,255,47,47,101,204,129,47]}"#;
        assert_eq!(serde_json::to_vec(&source.mount_point).unwrap(), json);
        for point in [
            sesame_types::v1::archive::decode::<WorkspaceMountPoint>(json).unwrap(),
            sesame_types::v1::exact::decode::<WorkspaceMountPoint>(b"\x08/\xff//e\xcc\x81/")
                .unwrap(),
        ] {
            assert_eq!(point.as_path().as_os_str().as_bytes(), b"/\xff//e\xcc\x81/");
        }
        for invalid in [
            br#"{"path":"/a"}"#.as_slice(),
            br#"{"path":[47,255,0]}"#,
            br#"{"path":[47,255,47,46,46]}"#,
            br#"{"path":[255]}"#,
            br#"{"path":[47,256]}"#,
        ] {
            assert!(sesame_types::v1::archive::decode::<WorkspaceMountPoint>(invalid).is_err());
        }
        let retained = WorkspaceStorageSpec::try_from(&source).unwrap();
        assert_ne!(
            retained.owner.as_str().as_ptr(),
            source.owner.as_str().as_ptr()
        );
        assert_ne!(
            retained.volume_name.as_str().as_ptr(),
            source.volume_name.as_str().as_ptr()
        );
        let bytes =
            |spec: &WorkspaceStorageSpec| spec.mount_point.path.as_os_str().as_bytes().as_ptr();
        assert_ne!(bytes(&retained), bytes(&source));
        drop(source);
        assert_eq!(
            retained.mount_point.path.as_os_str().as_bytes(),
            b"/\xff//e\xcc\x81/"
        );
    }

    #[test]
    fn deserialization_cannot_bypass_mount_point_validation() {
        for input in [
            r#"{"path":[97]}"#,
            r#"{"path":[47,46,46]}"#,
            r#"{"path":[47,0]}"#,
            r#"{"path":[47,97],"unchecked":true}"#,
            r#"{"path":"/workspace"}"#,
        ] {
            assert!(
                sesame_types::v1::archive::decode::<WorkspaceMountPoint>(input.as_bytes()).is_err()
            );
        }
        let point = WorkspaceMountPoint::new("/workspace").unwrap();
        let encoded = serde_json::to_string(&point).unwrap();
        assert_eq!(
            encoded,
            r#"{"path":[47,119,111,114,107,115,112,97,99,101]}"#
        );
        assert_eq!(
            sesame_types::v1::archive::decode::<WorkspaceMountPoint>(encoded.as_bytes()).unwrap(),
            point,
        );
    }

    #[test]
    fn deep_mount_point_valid() {
        let mp = WorkspaceMountPoint::new("/mnt/data/workspace").unwrap();
        assert_eq!(mp.as_path(), std::path::Path::new("/mnt/data/workspace"));
    }
}
