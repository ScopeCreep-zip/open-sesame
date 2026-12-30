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
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, Rule, State, ValueRule};
use sesame_types::v1::exact::{NativePath, path_symbols, path_symbols_from};

/// Desired workspace storage specification.
///
/// Constructed by the application from validated configuration.
/// Passed to `WorkspaceStorage::inspect` and `WorkspaceStorage::plan`
/// to drive reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct WorkspaceStorageSpec {
    /// The canonical mount point for the workspace volume.
    #[cbor(n = 0)]
    pub mount_point: WorkspaceMountPoint,

    /// The principal who should own the workspace storage.
    #[cbor(n = 1)]
    pub owner: AccountName,

    /// Encryption requirements.
    #[cbor(n = 2)]
    pub encryption: EncryptionPolicy,

    /// When the workspace volume should be available.
    #[cbor(n = 3)]
    pub availability: AvailabilityPolicy,

    /// Display name for the workspace volume.
    ///
    /// Used as the APFS volume label, LUKS label, or VHDX
    /// filename. Not used as stable identity — UUID is the
    /// stable identity after creation.
    #[cbor(n = 4)]
    pub volume_name: VolumeName,

    /// Whether the filesystem should be case-sensitive.
    ///
    /// macOS APFS supports both case-sensitive and
    /// case-insensitive volumes. Linux filesystems are typically
    /// case-sensitive. Windows NTFS is case-insensitive by
    /// default but supports case-sensitive directories.
    #[cbor(n = 5)]
    pub case_sensitive: bool,

    /// Permission mode for the workspace root directory.
    ///
    /// Expressed as a POSIX-style octal mode. On Windows this is
    /// translated to an equivalent ACL.
    #[cbor(n = 6)]
    pub root_mode: PermissionMode,

    /// How to handle an existing volume that matches by name but
    /// has no recorded receipt or has a different UUID than
    /// expected.
    #[cbor(n = 7)]
    pub conflict_resolution: ConflictResolution,

    /// What happens to data when the workspace is uninstalled.
    #[cbor(n = 8)]
    pub destruction: DestructionPolicy,
}

impl sesame_types::v1::exact::Payload for WorkspaceStorageSpec {
    type Storage = Vec<u8>;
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

/// Validated mount point for the workspace volume, in its exact spelling.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct WorkspaceMountPoint(NativePath<MountPointRule>);

/// An absolute path without NUL and without a `..` component. Decoding and
/// construction check this one statement.
pub enum MountPointRule {}

impl ValueRule for MountPointRule {
    const RULE: Rule = {
        // After a separator, after `.` and `..` as whole components so far,
        // and within any other component.
        const COMPONENT: u16 = 1;
        const DOT: u16 = 2;
        const DOTS: u16 = 3;
        const NAME: u16 = 4;
        Rule::new(&[
            State::open(&[path_symbols(b'/', b'/', COMPONENT)]),
            State::ending(&[
                path_symbols(1, b'-', NAME),
                path_symbols(b'.', b'.', DOT),
                path_symbols(b'/', b'/', COMPONENT),
                path_symbols_from(b'0', NAME),
            ]),
            State::ending(&[
                path_symbols(1, b'-', NAME),
                path_symbols(b'.', b'.', DOTS),
                path_symbols(b'/', b'/', COMPONENT),
                path_symbols_from(b'0', NAME),
            ]),
            State::open(&[path_symbols(1, b'.', NAME), path_symbols_from(b'0', NAME)]),
            State::ending(&[
                path_symbols(1, b'.', NAME),
                path_symbols(b'/', b'/', COMPONENT),
                path_symbols_from(b'0', NAME),
            ]),
        ])
    };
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
        match NativePath::new(path.clone()) {
            Ok(point) => Ok(Self(point)),
            Err(dcbor::Error::OutsideRule(0)) => Err(MountPointError::NullByte(path)),
            // `..` is the one component that neither a separator nor the
            // end of the path may follow.
            Err(dcbor::Error::OutsideRule(0x2F) | dcbor::Error::Unfinished) => {
                Err(MountPointError::Traversal(path))
            }
            Err(_) => Err(MountPointError::NotAbsolute(path)),
        }
    }

    /// The validated path.
    #[must_use]
    pub fn as_path(&self) -> &std::path::Path {
        self.0.as_path()
    }
}

impl std::fmt::Display for WorkspaceMountPoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_path().display())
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
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct EncryptionPolicy {
    /// How strongly encryption is required.
    #[cbor(n = 0)]
    pub enforcement: EncryptionEnforcement,
    /// What kind of encryption is expected.
    #[cbor(n = 1)]
    pub scope: EncryptionScope,
}

/// Selection of unlock custody is independent of protection enforcement.
/// A requested method is not evidence that a native credential is available.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum UnlockPolicy {
    #[cbor(n = 0)]
    PlatformManaged,
    #[cbor(n = 1)]
    ManagedCredential,
    #[cbor(n = 2)]
    InteractiveCredential,
    #[cbor(n = 3)]
    AdministratorProvisionedToken,
}

/// Conditions under which existing storage may become managed. This policy
/// contains no destructive alternative; replacement is explicit lifecycle intent.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum AdoptionPolicy {
    #[cbor(n = 0)]
    RejectUnmanaged,
    #[cbor(n = 1)]
    AdoptAfterValidation,
}

/// How strongly encryption is required.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum EncryptionEnforcement {
    /// Planning fails unless the adapter can establish the
    /// requested protection.
    #[cbor(n = 0)]
    Required,
    /// Enable encryption where safely possible. If unavailable,
    /// proceed with a warning diagnostic.
    #[cbor(n = 1)]
    Preferred,
    /// Report encryption state but do not attempt to change it.
    #[cbor(n = 2)]
    Permitted,
    /// Explicitly require unencrypted storage.
    #[cbor(n = 3)]
    Disabled,
}

/// What kind of encryption is expected.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum EncryptionScope {
    /// Protection inherited from the platform's storage manager.
    /// APFS volume inherits `FileVault`. `BitLocker` protects the
    /// volume through the OS. Mobile containers inherit device
    /// encryption.
    #[cbor(n = 0)]
    PlatformManaged,
    /// Explicitly managed encryption on the workspace storage
    /// itself. LUKS2 on a dedicated partition. A separately
    /// encrypted APFS volume. A BitLocker-protected VHDX.
    #[cbor(n = 1)]
    DedicatedWorkspaceStorage,
}

/// When the workspace volume should be available.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum AvailabilityPolicy {
    /// Mounted automatically at system boot before user login.
    #[cbor(n = 0)]
    AtBoot,
    /// Mounted on demand when a workspace command needs it.
    #[cbor(n = 1)]
    OnDemand,
    /// Tied to application lifecycle (mobile platforms).
    #[cbor(n = 2)]
    ApplicationLifecycle,
}

/// How to handle an existing volume that matches by name but
/// cannot be positively identified as the expected workspace.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum ConflictResolution {
    /// Refuse to proceed. Report the conflict as a diagnostic
    /// and require explicit user intervention.
    #[cbor(n = 0)]
    Reject,
    /// Adopt the existing volume if it passes validation checks
    /// (correct filesystem type, acceptable state). Record a
    /// receipt binding the adopted UUID.
    #[cbor(n = 1)]
    AdoptIfValid,
    /// Purge the conflicting volume and create a fresh one.
    /// Requires fresh destructive authorization and names the
    /// exact UUID being destroyed.
    #[cbor(n = 2)]
    PurgeAndRecreate,
}

/// What happens to data when the workspace is uninstalled.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum DestructionPolicy {
    /// Remove managed integration (boot service, synthetic entry,
    /// fstab) but preserve the volume and its data. The volume
    /// remains accessible through platform-native tools.
    #[cbor(n = 0)]
    PreserveData,
    /// Delete the volume and all contained data permanently.
    /// Requires fresh destructive authorization and names the
    /// exact UUID.
    #[cbor(n = 1)]
    PurgeAll,
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use dcbor::bounded::{Ceilings, governance::Governor};

    const _: fn(NativePath<MountPointRule>) -> WorkspaceMountPoint = WorkspaceMountPoint;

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

    /// A specification's fields as they are written: each key, then its value.
    const FIELDS: [&[u8]; 9] = [
        b"\x00\x4a/workspace",
        b"\x01\x45alice",
        b"\x02\xa2\x00\x01\x01\x00",
        b"\x03\x00",
        b"\x04\x43e\xcc\x81",
        b"\x05\xf4",
        b"\x06\x19\x01\xed",
        b"\x07\x00",
        b"\x08\x00",
    ];

    fn document(fields: &[&[u8]]) -> Vec<u8> {
        let count = u8::try_from(fields.len()).unwrap();
        [&[0xa0 | count][..], &fields.concat()].concat()
    }

    #[test]
    fn a_specification_has_one_wire_form_and_checks_each_field() {
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        let mut spec = WorkspaceStorageSpec::default_for_user(AccountName::new("alice").unwrap());
        // Not NFC: a label and an account keep their spelling.
        spec.volume_name = VolumeName::new("e\u{301}").unwrap();
        let wire = document(&FIELDS);
        assert_eq!(scope.encode(&spec).unwrap().as_ref(), wire);
        assert_eq!(
            scope.decode::<WorkspaceStorageSpec>(&wire).unwrap().value(),
            &spec
        );
        for (field, value) in [
            (0, &b"\x00\x40"[..]),
            (0, b"\x00\x41a"),
            (0, b"\x00\x44/a/\0"),
            (0, b"\x00\x43/.."),
            (0, b"\x00\x6a/workspace"),
            (1, b"\x01\x40"),
            (1, b"\x01\x42a\0"),
            (2, b"\x02\xa1\x00\x01"),
            (2, b"\x02\xa2\x00\x04\x01\x00"),
            (3, b"\x03\x03"),
            (4, b"\x04\x40"),
            (4, b"\x04\x41\x7f"),
            (4, b"\x04\x41\xff"),
            (4, b"\x04\x63abc"),
            (5, b"\x05\x00"),
            (6, b"\x06\x19\x10\x00"),
            (6, b"\x06\x20"),
            (7, b"\x07\x03"),
            (8, b"\x08\x02"),
            (8, b"\x08\x00\x09\x00"),
        ] {
            let mut fields = FIELDS;
            fields[field] = value;
            let mut invalid = document(&fields);
            // The last row adds a tenth key, which no field names.
            invalid[0] += u8::from(value.len() == 4 && field == 8);
            assert!(
                scope.decode::<WorkspaceStorageSpec>(&invalid).is_err(),
                "{value:02x?}"
            );
        }
        for missing in 0..FIELDS.len() {
            let mut fields = FIELDS.to_vec();
            fields.remove(missing);
            assert!(
                scope
                    .decode::<WorkspaceStorageSpec>(&document(&fields))
                    .is_err()
            );
        }
        assert!(PermissionMode::new(0o10000).is_err());
        let widest = PermissionMode::new(0o7777).unwrap();
        assert_eq!(scope.encode(&widest).unwrap().as_ref(), b"\x19\x0f\xff");
    }

    #[test]
    fn a_volume_label_counts_bytes_and_keeps_its_spelling() {
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        let full = format!("{}e", "é".repeat(127));
        for (label, valid) in [
            ("e\u{301}", true),
            ("é", true),
            (&*"x".repeat(255), true),
            (&*full, true),
            ("", false),
            ("a\n", false),
            ("a\0", false),
            ("\u{7f}", false),
            (&*"x".repeat(256), false),
            (&*"é".repeat(128), false),
        ] {
            let mut wire = match u8::try_from(label.len()) {
                Ok(length @ 0..24) => vec![0x40 | length],
                Ok(length) => vec![0x58, length],
                Err(_) => vec![0x59, 1, 0],
            };
            wire.extend_from_slice(label.as_bytes());
            assert_eq!(scope.decode::<VolumeName>(&wire).is_ok(), valid);
            let built = VolumeName::new(label);
            assert_eq!(built.is_ok(), valid);
            if let Ok(name) = built {
                assert_eq!(name.as_str(), label);
                assert_eq!(scope.encode(&name).unwrap().as_ref(), wire);
            }
        }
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
        use dcbor::TryClone;
        use std::os::unix::ffi::OsStrExt;
        let native = std::ffi::OsStr::from_bytes;
        assert!(matches!(
            WorkspaceMountPoint::new(native(b"/\xff\0name")),
            Err(MountPointError::NullByte(_))
        ));
        let mut source = WorkspaceStorageSpec::default_for_user(AccountName::new("alice").unwrap());
        source.mount_point = WorkspaceMountPoint::new(native(b"/\xff//e\xcc\x81/")).unwrap();
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        let wire = b"\x48/\xff//e\xcc\x81/";
        assert_eq!(scope.encode(&source.mount_point).unwrap().as_ref(), wire);
        let decoded = scope.decode::<WorkspaceMountPoint>(wire).unwrap();
        assert_eq!(
            decoded.value().as_path().as_os_str().as_bytes(),
            b"/\xff//e\xcc\x81/"
        );
        let retained = source.try_clone().unwrap();
        assert_ne!(
            retained.owner.as_str().as_ptr(),
            source.owner.as_str().as_ptr()
        );
        assert_ne!(
            retained.volume_name.as_str().as_ptr(),
            source.volume_name.as_str().as_ptr()
        );
        let bytes = |spec: &WorkspaceStorageSpec| {
            spec.mount_point.as_path().as_os_str().as_bytes().as_ptr()
        };
        assert_ne!(bytes(&retained), bytes(&source));
        drop(source);
        assert_eq!(
            retained.mount_point.as_path().as_os_str().as_bytes(),
            b"/\xff//e\xcc\x81/"
        );
    }

    /// Construction and decoding agree on every component that is or only
    /// resembles a traversal, and construction names the reason.
    #[test]
    fn decoding_cannot_bypass_mount_point_validation() {
        use MountPointError::{NotAbsolute, NullByte, Traversal};
        type Refusal = fn(&MountPointError) -> bool;
        let traversal: Refusal = |error| matches!(error, Traversal(_));
        let relative: Refusal = |error| matches!(error, NotAbsolute(_));
        let nul: Refusal = |error| matches!(error, NullByte(_));
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        for (path, refusal) in [
            ("/", None),
            ("/a/./b/", None),
            ("/...", None),
            ("/..a/b..", None),
            ("/.a/a.", None),
            ("", Some(relative)),
            ("a", Some(relative)),
            ("../a", Some(relative)),
            ("/..", Some(traversal)),
            ("/../a", Some(traversal)),
            ("/a/../b", Some(traversal)),
            ("/a/..", Some(traversal)),
            ("/a\0", Some(nul)),
        ] {
            let mut wire = vec![0x40 | u8::try_from(path.len()).unwrap()];
            wire.extend_from_slice(path.as_bytes());
            let decoded = scope.decode::<WorkspaceMountPoint>(&wire);
            assert_eq!(decoded.is_ok(), refusal.is_none(), "{path:?}");
            match (WorkspaceMountPoint::new(path), refusal) {
                (Ok(point), None) => {
                    assert_eq!(point.as_path(), std::path::Path::new(path));
                }
                (Err(error), Some(refusal)) => assert!(refusal(&error), "{path:?}: {error:?}"),
                (built, _) => panic!("{path:?}: {built:?}"),
            }
        }
    }

    #[test]
    fn deep_mount_point_valid() {
        let mp = WorkspaceMountPoint::new("/mnt/data/workspace").unwrap();
        assert_eq!(mp.as_path(), std::path::Path::new("/mnt/data/workspace"));
    }
}
