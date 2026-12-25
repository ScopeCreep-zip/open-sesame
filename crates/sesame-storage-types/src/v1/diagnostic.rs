//! Storage observations. Native configuration lines stay in backend evidence.

use serde::{Deserialize, Serialize};

use super::identity::ResourceUuid;
use super::specification::PermissionMode;
use super::state::DirectoryOwner;

/// Wire variants: 0 file, 1 symlink, 2 FIFO, 3 socket, 4 character device,
/// 5 block device, 6 unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum NonDirectory {
    RegularFile = 0,
    Symlink = 1,
    Fifo = 2,
    Socket = 3,
    CharacterDevice = 4,
    BlockDevice = 5,
    Unknown = 6,
}

/// Wire variants: 0 wrong node (0 kind), 1 mode (0 expected, 1 actual),
/// 2 foreign owner (0 expected, 1 actual), 3 missing volume, 4 moved volume,
/// 5 duplicate label, 6 unadoptable label, 7 malformed identity, 8 non-APFS
/// enrollment, 9 adoptable volume (0 UUID), 10 foreign mount (0 UUID),
/// 11 unidentified mount, 12 stale plist, 13 synthetic conflict, 14 fstab
/// conflict, 15 locked volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum StorageDiagnostic {
    NotDirectory {
        kind: NonDirectory,
    } = 0,
    Mode {
        expected: PermissionMode,
        actual: PermissionMode,
    } = 1,
    ForeignOwner {
        expected: DirectoryOwner,
        actual: DirectoryOwner,
    } = 2,
    EnrolledVolumeMissing = 3,
    EnrolledVolumeMoved = 4,
    DuplicateLabel = 5,
    UnenrolledLabel = 6,
    MalformedIdentity = 7,
    EnrollmentNotApfs = 8,
    UnenrolledVolume {
        volume: ResourceUuid,
    } = 9,
    ForeignVolume {
        volume: ResourceUuid,
    } = 10,
    UnidentifiedMount = 11,
    StalePlist = 12,
    SyntheticConflict = 13,
    FstabConflict = 14,
    LockedVolume = 15,
}

impl StorageDiagnostic {
    /// A sender cannot downgrade a conflict by supplying its own severity.
    #[must_use]
    pub const fn severity(&self) -> DiagnosticSeverity {
        match self {
            Self::Mode { .. } | Self::UnenrolledVolume { .. } | Self::StalePlist => {
                DiagnosticSeverity::Warning
            }
            Self::NotDirectory { .. }
            | Self::ForeignOwner { .. }
            | Self::EnrolledVolumeMissing
            | Self::EnrolledVolumeMoved
            | Self::DuplicateLabel
            | Self::UnenrolledLabel
            | Self::MalformedIdentity
            | Self::EnrollmentNotApfs
            | Self::ForeignVolume { .. }
            | Self::UnidentifiedMount
            | Self::SyntheticConflict
            | Self::FstabConflict
            | Self::LockedVolume => DiagnosticSeverity::Error,
        }
    }

    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotDirectory { .. } => "storage.workspace.not-directory",
            Self::Mode { .. } => "storage.workspace.mode",
            Self::ForeignOwner { .. } => "storage.workspace.foreign-owner",
            Self::EnrolledVolumeMissing => "macos.apfs.enrolled_volume_missing",
            Self::EnrolledVolumeMoved => "macos.apfs.enrolled_volume_moved",
            Self::DuplicateLabel => "macos.apfs.duplicate_label",
            Self::UnenrolledLabel => "macos.apfs.unenrolled_label",
            Self::MalformedIdentity => "macos.apfs.malformed_identity",
            Self::EnrollmentNotApfs => "macos.apfs.enrollment_not_apfs",
            Self::UnenrolledVolume { .. } => "macos.apfs.unenrolled_volume",
            Self::ForeignVolume { .. } => "macos.mount.foreign_volume",
            Self::UnidentifiedMount => "macos.mount.unidentified",
            Self::StalePlist => "macos.boot.stale_plist",
            Self::SyntheticConflict => "macos.synthetic.conflicting_entry",
            Self::FstabConflict => "macos.fstab.conflicting_entry",
            Self::LockedVolume => "macos.encryption.locked",
        }
    }

    #[must_use]
    pub fn matches_prefix(&self, prefix: &str) -> bool {
        self.code()
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    }
}

/// Local presentation and health classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl std::fmt::Display for DiagnosticSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::{archive, exact};

    #[test]
    fn codes_are_hierarchical_and_severity_is_local() {
        for fact in [
            StorageDiagnostic::NotDirectory {
                kind: NonDirectory::Socket,
            },
            StorageDiagnostic::Mode {
                expected: PermissionMode::SHARED_ROOT,
                actual: PermissionMode::PRIVATE_SUBTREE,
            },
            StorageDiagnostic::ForeignOwner {
                expected: DirectoryOwner::new(501, 20),
                actual: DirectoryOwner::new(0, 0),
            },
        ] {
            assert!(fact.matches_prefix("storage.workspace"));
            assert!(!fact.matches_prefix("linux"));
        }
        let diagnostic = StorageDiagnostic::DuplicateLabel;
        assert_eq!(diagnostic.severity(), DiagnosticSeverity::Error);
        assert!(diagnostic.matches_prefix("macos"));
        assert!(diagnostic.matches_prefix("macos.apfs"));
        assert!(diagnostic.matches_prefix("macos.apfs.duplicate_label"));
        assert!(!diagnostic.matches_prefix("macos.ap"));
        assert!(!diagnostic.matches_prefix("macos.apfs.duplicate_label.extra"));
        assert!(DiagnosticSeverity::Info < DiagnosticSeverity::Warning);
        assert!(DiagnosticSeverity::Warning < DiagnosticSeverity::Error);
        assert_eq!(DiagnosticSeverity::Info.to_string(), "info");
        assert_eq!(DiagnosticSeverity::Warning.to_string(), "warning");
        assert_eq!(DiagnosticSeverity::Error.to_string(), "error");
    }

    #[test]
    fn diagnostic_fields_are_closed() {
        assert_eq!(
            exact::decode::<StorageDiagnostic>(&[5]).unwrap(),
            StorageDiagnostic::DuplicateLabel
        );
        assert_eq!(
            exact::decode::<StorageDiagnostic>(&[1, 1, 2])
                .unwrap()
                .severity(),
            DiagnosticSeverity::Warning
        );
        for bytes in [
            &[16][..],
            &[0, 7],
            &[1, 128, 32, 0],
            &[1, 0, 128, 32],
            &[2, 0],
            &[2, 0, 0, 0],
            &[9, 0],
            &[10, 0],
            &[12, 0],
        ] {
            assert!(exact::decode::<StorageDiagnostic>(bytes).is_err());
        }
        for bytes in [
            br#"{"code":"x","severity":"Info","summary":"private","attributes":{}}"#.as_slice(),
            br#"{"Mode":{"expected":1,"actual":2,"severity":"Info"}}"#,
            br#"{"NotDirectory":{"kind":"private"}}"#,
            br#"{"ForeignVolume":{"volume":"00000000-0000-0000-0000-000000000000"}}"#,
            br#"{"UnenrolledVolume":{"volume":"00000000-0000-0000-0000-000000000000"}}"#,
            br#"{"FstabConflict":{"line":"private"}}"#,
        ] {
            assert!(archive::decode::<StorageDiagnostic>(bytes).is_err());
        }
    }
}
