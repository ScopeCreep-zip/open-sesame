//! Storage observations. Native configuration lines stay in backend evidence.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

use super::identity::ResourceUuid;
use super::specification::PermissionMode;
use super::state::DirectoryOwner;

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum NonDirectory {
    #[cbor(n = 0)]
    RegularFile,
    #[cbor(n = 1)]
    Symlink,
    #[cbor(n = 2)]
    Fifo,
    #[cbor(n = 3)]
    Socket,
    #[cbor(n = 4)]
    CharacterDevice,
    #[cbor(n = 5)]
    BlockDevice,
    #[cbor(n = 6)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum StorageDiagnostic {
    #[cbor(n = 0)]
    NotDirectory {
        #[cbor(n = 0)]
        kind: NonDirectory,
    },
    #[cbor(n = 1)]
    Mode {
        #[cbor(n = 0)]
        expected: PermissionMode,
        #[cbor(n = 1)]
        actual: PermissionMode,
    },
    #[cbor(n = 2)]
    ForeignOwner {
        #[cbor(n = 0)]
        expected: DirectoryOwner,
        #[cbor(n = 1)]
        actual: DirectoryOwner,
    },
    #[cbor(n = 3)]
    EnrolledVolumeMissing,
    #[cbor(n = 4)]
    EnrolledVolumeMoved,
    #[cbor(n = 5)]
    DuplicateLabel,
    #[cbor(n = 6)]
    UnenrolledLabel,
    #[cbor(n = 7)]
    MalformedIdentity,
    #[cbor(n = 8)]
    EnrollmentNotApfs,
    /// A volume that could be adopted.
    #[cbor(n = 9)]
    UnenrolledVolume {
        #[cbor(n = 0)]
        volume: ResourceUuid,
    },
    #[cbor(n = 10)]
    ForeignVolume {
        #[cbor(n = 0)]
        volume: ResourceUuid,
    },
    #[cbor(n = 11)]
    UnidentifiedMount,
    #[cbor(n = 12)]
    StalePlist,
    #[cbor(n = 13)]
    SyntheticConflict,
    #[cbor(n = 14)]
    FstabConflict,
    #[cbor(n = 15)]
    LockedVolume,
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
    use dcbor::bounded::{Ceilings, governance::Governor};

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
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        let mode = StorageDiagnostic::Mode {
            expected: PermissionMode::new(1).unwrap(),
            actual: PermissionMode::new(2).unwrap(),
        };
        for (wire, diagnostic) in [
            (&b"\x05"[..], StorageDiagnostic::DuplicateLabel),
            (b"\x82\x01\xa2\x00\x01\x01\x02", mode),
        ] {
            let decoded = scope.decode::<StorageDiagnostic>(wire).unwrap();
            assert_eq!(decoded.value(), &diagnostic);
            assert_eq!(scope.encode(&diagnostic).unwrap().as_ref(), wire);
        }
        assert_eq!(mode.severity(), DiagnosticSeverity::Warning);
        let nil = |variant| [&[0x82, variant, 0xa1, 0x00, 0x50][..], &[0; 16]].concat();
        for wire in [
            // An unknown variant and an unknown kind.
            b"\x10".to_vec(),
            b"\x82\x00\xa1\x00\x07".to_vec(),
            // A text in a kind's place, and a line beside a bare conflict.
            b"\x82\x00\xa1\x00\x61x".to_vec(),
            b"\x82\x0e\xa1\x00\x61x".to_vec(),
            // Either mode past its bits, one missing, and a sender's severity.
            b"\x82\x01\xa2\x00\x19\x10\x00\x01\x00".to_vec(),
            b"\x82\x01\xa2\x00\x00\x01\x19\x10\x00".to_vec(),
            b"\x82\x01\xa1\x00\x01".to_vec(),
            b"\x82\x01\xa3\x00\x01\x01\x02\x02\x00".to_vec(),
            // The nil volume in both variants that name one.
            nil(9),
            nil(10),
            b"\x0c\x00".to_vec(),
        ] {
            assert!(
                scope.decode::<StorageDiagnostic>(&wire).is_err(),
                "{wire:02x?}"
            );
        }
    }
}
