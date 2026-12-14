//! Root-owned APFS enrollment — the boot mounter's sole authority.
//!
//! Written by the helper only after verified APFS identity establishment
//! (container and volume UUID pair); read by the boot mounter to decide
//! which volume to mount. The mounter has no other configuration input.
//!
//! Custody is descriptor-relative (`sesame_platform_unix::v1::custody`): the state
//! directory is opened component by component with `O_NOFOLLOW`, every
//! ancestor is root-owned and not group/world writable, and the
//! enrollment file is verified on its opened descriptor (regular file,
//! policy owner, exact mode, one link). The first enrollment is created
//! no-clobber; replacement writes a unique temporary, syncs it, renames
//! it over the target, and syncs the directory.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyPolicy, TrustedDirectory};
use sesame_storage_backend::v1::BackendError;
use sesame_storage_backend::v1::enrollment::{EnrolledVolume, EnrollmentRecord};
use sesame_storage_types::v1::identity::{ResourceUuid, StorageIdentity};
use sesame_types::v1::{CANONICAL_WORKSPACE_MOUNT, ENROLLMENT_FILENAME, MACOS_HELPER_STATE_DIR};

pub const ENROLLMENT_SCHEMA_VERSION: u32 = 1;

/// Upper bound on the enrollment file size.
pub const MAX_ENROLLMENT_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub schema_version: u32,
    pub container_uuid: ResourceUuid,
    pub volume_uuid: ResourceUuid,
    /// Display label only; never used to select a volume.
    pub volume_label: String,
    pub mount_point: PathBuf,
}

impl Enrollment {
    /// Create APFS boot enrollment from validated shared storage identity.
    ///
    /// # Errors
    /// Rejects identities belonging to other storage mechanisms.
    pub fn new(
        identity: &StorageIdentity,
        volume_label: &str,
        mount_point: &Path,
    ) -> Result<Self, EnrollmentError> {
        let StorageIdentity::Apfs {
            container_uuid,
            volume_uuid,
        } = identity
        else {
            return Err(EnrollmentError::NotApfs);
        };
        Ok(Self {
            schema_version: ENROLLMENT_SCHEMA_VERSION,
            container_uuid: *container_uuid,
            volume_uuid: *volume_uuid,
            volume_label: volume_label.to_owned(),
            mount_point: mount_point.to_path_buf(),
        })
    }

    #[must_use]
    pub const fn identity(&self) -> StorageIdentity {
        StorageIdentity::Apfs {
            container_uuid: self.container_uuid,
            volume_uuid: self.volume_uuid,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EnrollmentError {
    #[error("APFS boot enrollment requires an APFS storage identity")]
    NotApfs,
    #[error("enrollment custody: {0}")]
    Custody(#[from] CustodyError),
    #[error("enrollment at {path} is not UTF-8")]
    Encoding { path: PathBuf },
    #[error("unsupported enrollment schema version {version} at {path}")]
    Schema { path: PathBuf, version: u32 },
    #[error("enrollment parse error at {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("enrollment mount point {actual} is not the canonical {expected}")]
    MountPoint { actual: PathBuf, expected: PathBuf },
    #[error("enrollment serialization failed: {0}")]
    Serialize(#[from] toml::ser::Error),
}

/// Enrollment file inside a custody-verified state directory.
pub struct EnrollmentStore {
    directory: PathBuf,
    file_name: String,
    policy: CustodyPolicy,
    canonical_mount: PathBuf,
}

impl EnrollmentStore {
    /// The installed store: the generated macOS helper state directory,
    /// root-private custody, canonical `/workspace`.
    #[must_use]
    pub fn installed() -> Self {
        Self::at(
            PathBuf::from(MACOS_HELPER_STATE_DIR),
            ENROLLMENT_FILENAME.to_owned(),
            CustodyPolicy::ROOT_PRIVATE,
            PathBuf::from(CANONICAL_WORKSPACE_MOUNT),
        )
    }

    /// A store at an explicit location and custody policy.
    #[must_use]
    pub const fn at(
        directory: PathBuf,
        file_name: String,
        policy: CustodyPolicy,
        canonical_mount: PathBuf,
    ) -> Self {
        Self {
            directory,
            file_name,
            policy,
            canonical_mount,
        }
    }

    /// Diagnostic path of the enrollment file.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.directory.join(&self.file_name)
    }

    fn open(&self) -> Result<TrustedDirectory, EnrollmentError> {
        Ok(TrustedDirectory::open(&self.directory, self.policy)?)
    }

    /// Load the enrollment, or `None` if none has been written.
    ///
    /// # Errors
    ///
    /// Custody violations, non-UTF-8 or malformed contents, unsupported
    /// schema, or a non-canonical mount point.
    pub fn load(&self) -> Result<Option<Enrollment>, EnrollmentError> {
        let directory = match self.open() {
            Ok(directory) => directory,
            // The state directory is installed with the helper. A host
            // where it is absent has no enrollment; every other failure
            // to open it is a failure.
            Err(EnrollmentError::Custody(CustodyError::Io { source, .. }))
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let Some(bytes) = directory.read_file(&self.file_name, MAX_ENROLLMENT_BYTES)? else {
            return Ok(None);
        };
        let text = String::from_utf8(bytes)
            .map_err(|_| EnrollmentError::Encoding { path: self.path() })?;
        let enrollment: Enrollment =
            toml::from_str(&text).map_err(|source| EnrollmentError::Parse {
                path: self.path(),
                source,
            })?;
        self.check(&enrollment)?;
        Ok(Some(enrollment))
    }

    /// Durably record `enrollment`: created no-clobber when absent,
    /// otherwise atomically replaced.
    ///
    /// # Errors
    ///
    /// Custody violations, serialization failure, or a non-canonical mount
    /// point (nothing is written).
    pub fn save(&self, enrollment: &Enrollment) -> Result<(), EnrollmentError> {
        self.check(enrollment)?;
        let contents = toml::to_string_pretty(enrollment)?;
        let directory = self.open()?;
        match directory.create_file(&self.file_name, contents.as_bytes()) {
            Ok(()) => Ok(()),
            Err(CustodyError::AlreadyExists { .. }) => {
                Ok(directory.replace_file(&self.file_name, contents.as_bytes())?)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Durably remove the enrollment. Returns whether one existed.
    ///
    /// # Errors
    ///
    /// Custody violations on the state directory or on the file (a link
    /// or a file of another owner in its place is never removed), or the
    /// failed removal.
    pub fn remove(&self) -> Result<bool, EnrollmentError> {
        let directory = match self.open() {
            Ok(directory) => directory,
            // As in `load`: no state directory, no enrollment.
            Err(EnrollmentError::Custody(CustodyError::Io { source, .. }))
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        Ok(directory.remove_file(&self.file_name)?)
    }

    fn check(&self, enrollment: &Enrollment) -> Result<(), EnrollmentError> {
        if enrollment.schema_version != ENROLLMENT_SCHEMA_VERSION {
            return Err(EnrollmentError::Schema {
                path: self.path(),
                version: enrollment.schema_version,
            });
        }
        if enrollment.mount_point != self.canonical_mount {
            return Err(EnrollmentError::MountPoint {
                actual: enrollment.mount_point.clone(),
                expected: self.canonical_mount.clone(),
            });
        }
        Ok(())
    }
}

/// The store is the record a backend keeps its enrolled volume in. A
/// failure names the enrollment file and carries the store's own error.
impl EnrollmentRecord for EnrollmentStore {
    fn load(&self) -> Result<Option<EnrolledVolume>, BackendError> {
        Self::load(self)
            .map(|enrollment| {
                enrollment.map(|enrollment| EnrolledVolume {
                    identity: enrollment.identity(),
                    label: enrollment.volume_label,
                    mount_point: enrollment.mount_point,
                })
            })
            .map_err(|error| self.inaccessible(error))
    }

    fn record(&self, volume: &EnrolledVolume) -> Result<(), BackendError> {
        Enrollment::new(&volume.identity, &volume.label, &volume.mount_point)
            .and_then(|enrollment| self.save(&enrollment))
            .map_err(|error| self.inaccessible(error))
    }

    fn forget(&self) -> Result<(), BackendError> {
        self.remove()
            .map(|_existed| ())
            .map_err(|error| self.inaccessible(error))
    }

    fn location(&self) -> PathBuf {
        self.path()
    }
}

impl EnrollmentStore {
    fn inaccessible(&self, error: EnrollmentError) -> BackendError {
        BackendError::Inaccessible {
            subject: format!("enrollment {}", self.path().display()),
            source: Box::new(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use sesame_platform_unix::v1::test_seams::CustodyRoot;
    use uuid::Uuid;

    use super::*;

    const FILE: &str = "workspace-enrollment.toml";

    fn test_identity() -> StorageIdentity {
        StorageIdentity::Apfs {
            container_uuid: ResourceUuid::new(
                Uuid::parse_str("C621463F-3A0E-4B83-B07C-3E3F1A12B7D9").unwrap(),
            )
            .unwrap(),
            volume_uuid: ResourceUuid::new(
                Uuid::parse_str("A1B2C3D4-E5F6-7890-ABCD-EF1234567890").unwrap(),
            )
            .unwrap(),
        }
    }

    fn enrollment() -> Enrollment {
        Enrollment::new(&test_identity(), "Workspace", Path::new("/workspace")).unwrap()
    }

    /// A state directory custody accepts, and a store over it.
    fn store() -> (CustodyRoot, PathBuf, EnrollmentStore) {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let store = EnrollmentStore::at(
            path.clone(),
            FILE.to_owned(),
            CustodyPolicy::user_private(),
            PathBuf::from("/workspace"),
        );
        (root, path, store)
    }

    #[test]
    fn round_trip() {
        let (_temp, _path, store) = store();
        store.save(&enrollment()).unwrap();
        assert_eq!(store.load().unwrap(), Some(enrollment()));
    }

    #[test]
    fn absent_returns_none() {
        let (_temp, _path, store) = store();
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn a_removed_enrollment_is_no_enrollment_and_removing_none_changes_nothing() {
        let (_temp, path, store) = store();
        assert!(!store.remove().unwrap(), "nothing to remove");
        store.save(&enrollment()).unwrap();
        assert!(store.remove().unwrap());
        assert_eq!(store.load().unwrap(), None);
        assert!(!path.join(FILE).exists());

        // Through the record a backend holds: forgetting twice is the
        // same as forgetting once.
        store.save(&enrollment()).unwrap();
        EnrollmentRecord::forget(&store).unwrap();
        EnrollmentRecord::forget(&store).unwrap();
        assert_eq!(EnrollmentRecord::load(&store).unwrap(), None);
    }

    #[test]
    fn a_link_in_the_enrollments_place_is_not_removed() {
        let (_temp, path, store) = store();
        let target = path.join("another-file");
        std::fs::write(&target, "kept").unwrap();
        std::os::unix::fs::symlink(&target, path.join(FILE)).unwrap();
        assert!(store.remove().is_err());
        assert!(EnrollmentRecord::forget(&store).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"kept");
        assert!(path.join(FILE).is_symlink());
    }

    #[test]
    fn a_host_without_the_state_directory_has_no_enrollment() {
        let (_temp, path, _) = store();
        let store = EnrollmentStore::at(
            path.join("not-installed"),
            FILE.to_owned(),
            CustodyPolicy::user_private(),
            PathBuf::from("/workspace"),
        );
        assert_eq!(store.load().unwrap(), None);
        assert_eq!(EnrollmentRecord::load(&store).unwrap(), None);
    }

    #[test]
    fn the_record_a_backend_keeps_is_the_stores_file() {
        let (_temp, _path, store) = store();
        let volume = EnrolledVolume {
            identity: test_identity(),
            label: "Workspace".into(),
            mount_point: PathBuf::from("/workspace"),
        };
        store.record(&volume).unwrap();
        assert_eq!(EnrollmentRecord::load(&store).unwrap(), Some(volume));
        assert_eq!(store.load().unwrap(), Some(enrollment()));
        assert_eq!(store.location(), store.path());
    }

    #[test]
    fn a_record_the_store_refuses_names_the_enrollment_file() {
        let (_temp, _path, store) = store();
        let elsewhere = EnrolledVolume {
            identity: test_identity(),
            label: "Workspace".into(),
            mount_point: PathBuf::from("/elsewhere"),
        };
        let error = store.record(&elsewhere).unwrap_err();
        assert!(
            matches!(&error, BackendError::Inaccessible { subject, .. } if subject.contains(FILE)),
            "{error}"
        );
        assert_eq!(store.load().unwrap(), None);
    }

    #[test]
    fn replacement_is_atomic_and_leaves_no_temporaries() {
        let (_temp, path, store) = store();
        store.save(&enrollment()).unwrap();
        let mut second = enrollment();
        second.volume_uuid =
            ResourceUuid::new(Uuid::parse_str("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF").unwrap())
                .unwrap();
        store.save(&second).unwrap();
        assert_eq!(store.load().unwrap(), Some(second));
        let names: Vec<_> = std::fs::read_dir(&path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from(FILE)]);
    }

    #[test]
    fn written_file_has_exact_mode_and_one_link() {
        let (_temp, _path, store) = store();
        store.save(&enrollment()).unwrap();
        let metadata = std::fs::symlink_metadata(store.path()).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(metadata.nlink(), 1);
    }

    #[test]
    fn wrong_schema_version_is_rejected_on_load_and_save() {
        let (_temp, path, store) = store();
        let mut stale = enrollment();
        stale.schema_version = 999;
        let contents = toml::to_string_pretty(&stale).unwrap();
        std::fs::write(path.join(FILE), contents).unwrap();
        std::fs::set_permissions(path.join(FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            store.load(),
            Err(EnrollmentError::Schema { version: 999, .. })
        ));
        assert!(matches!(
            store.save(&stale),
            Err(EnrollmentError::Schema { version: 999, .. })
        ));
    }

    #[test]
    fn non_canonical_mount_point_is_never_written() {
        let (_temp, _path, store) = store();
        let foreign =
            Enrollment::new(&test_identity(), "Workspace", Path::new("/elsewhere")).unwrap();
        assert!(matches!(
            store.save(&foreign),
            Err(EnrollmentError::MountPoint { .. })
        ));
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn symlinked_enrollment_is_rejected_and_target_untouched() {
        let (_temp, path, store) = store();
        std::fs::write(path.join("victim"), b"victim").unwrap();
        std::os::unix::fs::symlink(path.join("victim"), path.join(FILE)).unwrap();
        assert!(matches!(
            store.load(),
            Err(EnrollmentError::Custody(CustodyError::SymbolicLink { .. }))
        ));
        assert!(matches!(
            store.save(&enrollment()),
            Err(EnrollmentError::Custody(_))
        ));
        assert_eq!(std::fs::read(path.join("victim")).unwrap(), b"victim");
    }

    #[test]
    fn loose_file_mode_is_rejected() {
        let (_temp, path, store) = store();
        store.save(&enrollment()).unwrap();
        std::fs::set_permissions(path.join(FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            store.load(),
            Err(EnrollmentError::Custody(CustodyError::UnsafeMode { .. }))
        ));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let (_temp, path, store) = store();
        let mut contents = toml::to_string_pretty(&enrollment()).unwrap();
        contents.push_str("extra = true\n");
        std::fs::write(path.join(FILE), contents).unwrap();
        std::fs::set_permissions(path.join(FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(store.load(), Err(EnrollmentError::Parse { .. })));
    }

    /// Write `contents` as the enrollment file, mode `0600`.
    fn written(path: &Path, contents: &[u8]) {
        std::fs::write(path.join(FILE), contents).unwrap();
        std::fs::set_permissions(path.join(FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn non_utf8_contents_are_rejected() {
        let (_temp, path, store) = store();
        written(&path, b"schema_version = 1\n\xff\xfe");
        assert!(matches!(
            store.load(),
            Err(EnrollmentError::Encoding { .. })
        ));
    }

    #[test]
    fn a_nil_or_malformed_resource_identity_is_a_parse_error() {
        let (_temp, path, store) = store();
        let valid = toml::to_string_pretty(&enrollment()).unwrap();
        for (identity, replacement) in [
            (
                "C621463F-3A0E-4B83-B07C-3E3F1A12B7D9",
                "00000000-0000-0000-0000-000000000000",
            ),
            (
                "A1B2C3D4-E5F6-7890-ABCD-EF1234567890",
                "00000000-0000-0000-0000-000000000000",
            ),
            ("C621463F-3A0E-4B83-B07C-3E3F1A12B7D9", "Workspace"),
        ] {
            let serialized = Uuid::parse_str(identity).unwrap().to_string();
            assert!(valid.contains(&serialized), "{valid}");
            written(&path, valid.replace(&serialized, replacement).as_bytes());
            assert!(
                matches!(store.load(), Err(EnrollmentError::Parse { .. })),
                "{replacement}"
            );
        }
    }

    #[test]
    fn identity_extraction() {
        assert_eq!(enrollment().identity(), test_identity());
    }

    #[test]
    fn installed_store_uses_generated_identity() {
        let store = EnrollmentStore::installed();
        assert_eq!(
            store.path(),
            Path::new(MACOS_HELPER_STATE_DIR).join(ENROLLMENT_FILENAME)
        );
        assert_eq!(store.policy, CustodyPolicy::ROOT_PRIVATE);
    }
}
