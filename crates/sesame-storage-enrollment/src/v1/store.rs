//! Root-owned APFS enrollment — the boot mounter's sole authority.
//!
//! Written by the helper only after verified APFS identity establishment
//! (container and volume UUID pair); read by the boot mounter to decide
//! which volume to mount. The mounter has no other configuration input.
//!
//! The file is one closed binary record: its schema, the pair, the display
//! label and the mount point. A record of another schema, with another
//! field, or followed by anything is no enrollment.
//!
//! Custody is descriptor-relative (`sesame_platform_unix::v1::custody`): the state
//! directory is opened component by component with `O_NOFOLLOW`, every
//! ancestor is root-owned and not group/world writable, and the
//! enrollment file is verified on its opened descriptor (regular file,
//! policy owner, exact mode, one link). The first enrollment is created
//! no-clobber; replacement writes a unique temporary, syncs it, renames
//! it over the target, and syncs the directory.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
use sesame_platform_unix::v1::custody::{CustodyError, CustodyPolicy, TrustedDirectory};
use sesame_storage_backend::v1::BackendError;
use sesame_storage_backend::v1::enrollment::{EnrolledVolume, EnrollmentRecord};
use sesame_storage_types::v1::identity::{ResourceUuid, StorageIdentity};
use sesame_types::v1::exact::driver::{Contract, Governance};
use sesame_types::v1::exact::identifier::Text;
use sesame_types::v1::exact::{self, EncodeError, NativePath};
use sesame_types::v1::{CANONICAL_WORKSPACE_MOUNT, ENROLLMENT_FILENAME, MACOS_HELPER_STATE_DIR};

pub const ENROLLMENT_SCHEMA_VERSION: u32 = 2;

/// The enrollment as its file holds it. The label and the mount point keep
/// their exact spelling: each is a byte string.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
struct Document {
    #[cbor(n = 0)]
    schema_version: u32,
    #[cbor(n = 1)]
    container_uuid: ResourceUuid,
    #[cbor(n = 2)]
    volume_uuid: ResourceUuid,
    #[cbor(n = 3)]
    volume_label: Text,
    #[cbor(n = 4)]
    mount_point: NativePath,
}

/// The whole enrollment file: what is written and what is read.
impl Contract for Document {
    const BYTES: usize = 16 * 1024;
}

impl exact::Payload for Document {
    type Storage = Vec<u8>;
}

/// The APFS pair and destination admitted by the store's custody and mount policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrollment {
    container_uuid: ResourceUuid,
    volume_uuid: ResourceUuid,
    volume_label: String,
    mount_point: PathBuf,
}

impl Enrollment {
    #[must_use]
    pub const fn container_uuid(&self) -> ResourceUuid {
        self.container_uuid
    }

    #[must_use]
    pub const fn volume_uuid(&self) -> ResourceUuid {
        self.volume_uuid
    }

    #[must_use]
    pub fn mount_point(&self) -> &Path {
        &self.mount_point
    }
}

impl TryFrom<&EnrolledVolume> for Document {
    type Error = EnrollmentError;

    fn try_from(volume: &EnrolledVolume) -> Result<Self, Self::Error> {
        let StorageIdentity::Apfs {
            container_uuid,
            volume_uuid,
        } = &volume.identity
        else {
            return Err(EnrollmentError::NotApfs);
        };
        Ok(Self {
            schema_version: ENROLLMENT_SCHEMA_VERSION,
            container_uuid: *container_uuid,
            volume_uuid: *volume_uuid,
            volume_label: Text::from(volume.label.as_str()),
            mount_point: NativePath::new(volume.mount_point.as_path())
                .map_err(|_| EnrollmentError::Serialize)?,
        })
    }
}

impl From<Enrollment> for EnrolledVolume {
    fn from(enrollment: Enrollment) -> Self {
        Self {
            identity: StorageIdentity::Apfs {
                container_uuid: enrollment.container_uuid,
                volume_uuid: enrollment.volume_uuid,
            },
            label: enrollment.volume_label,
            mount_point: enrollment.mount_point,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EnrollmentError {
    #[error("APFS boot enrollment requires an APFS storage identity")]
    NotApfs,
    #[error("enrollment custody failed")]
    Custody(#[from] CustodyError),
    #[error("unsupported enrollment schema version {version} at {path}")]
    Schema { path: PathBuf, version: u32 },
    #[error("invalid enrollment at {path}")]
    Parse { path: PathBuf },
    #[error("enrollment mount point differs from the canonical {expected}")]
    MountPoint { expected: PathBuf },
    #[error("enrollment serialization failed")]
    Serialize,
    #[error("enrollment exceeds the file size limit")]
    TooLarge,
}

/// Enrollment file inside a custody-verified state directory.
pub struct EnrollmentStore {
    owner: Arc<Governance>,
    directory: PathBuf,
    file_name: String,
    policy: CustodyPolicy,
    canonical_mount: PathBuf,
}

impl EnrollmentStore {
    /// The installed store: the generated macOS helper state directory,
    /// root-private custody, canonical `/workspace`, its record encoded and
    /// read under the binary's `owner`.
    #[must_use]
    pub fn installed(owner: Arc<Governance>) -> Self {
        Self::at(
            owner,
            PathBuf::from(MACOS_HELPER_STATE_DIR),
            ENROLLMENT_FILENAME.to_owned(),
            CustodyPolicy::ROOT_PRIVATE,
            PathBuf::from(CANONICAL_WORKSPACE_MOUNT),
        )
    }

    /// A store at an explicit location and custody policy.
    #[must_use]
    pub const fn at(
        owner: Arc<Governance>,
        directory: PathBuf,
        file_name: String,
        policy: CustodyPolicy,
        canonical_mount: PathBuf,
    ) -> Self {
        Self {
            owner,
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

    fn existing(&self) -> Result<Option<TrustedDirectory>, EnrollmentError> {
        match self.open() {
            Ok(directory) => Ok(Some(directory)),
            Err(EnrollmentError::Custody(CustodyError::Io { source, .. }))
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Load the enrollment, or `None` if none has been written.
    ///
    /// # Errors
    ///
    /// Custody violations, contents that are not exactly one enrollment
    /// record, another schema, or a non-canonical mount point.
    pub fn load(&self) -> Result<Option<Enrollment>, EnrollmentError> {
        let Some(directory) = self.existing()? else {
            return Ok(None);
        };
        let scope = self.owner.scope::<Document>();
        let Some(bytes) = directory.read_file(&self.file_name, scope.file_bytes())? else {
            return Ok(None);
        };
        // The stored record is lent to its own admission; what is kept is a
        // copy of what it admits.
        scope
            .decode(&bytes, |document: &Document| {
                if document.schema_version != ENROLLMENT_SCHEMA_VERSION {
                    return Err(EnrollmentError::Schema {
                        path: self.path(),
                        version: document.schema_version,
                    });
                }
                self.check_mount(document.mount_point.as_path())?;
                Ok(Enrollment {
                    container_uuid: document.container_uuid,
                    volume_uuid: document.volume_uuid,
                    volume_label: document.volume_label.as_str().to_owned(),
                    mount_point: document.mount_point.as_path().to_path_buf(),
                })
            })
            .map_err(|_| EnrollmentError::Parse { path: self.path() })?
            .map(Some)
    }

    /// Durably record `enrollment`: created no-clobber when absent,
    /// otherwise atomically replaced.
    ///
    /// # Errors
    ///
    /// Custody violations, a record past the file's bound, or a
    /// non-canonical mount point (nothing is written).
    fn save(&self, enrollment: &EnrolledVolume) -> Result<(), EnrollmentError> {
        self.check_mount(&enrollment.mount_point)?;
        let document = Document::try_from(enrollment)?;
        let contents =
            exact::encode_bounded(&self.owner.scope::<Document>(), &document).map_err(|error| {
                match error {
                    EncodeError::TooLarge => EnrollmentError::TooLarge,
                    EncodeError::Codec(_)
                    | EncodeError::Allocation(_)
                    | EncodeError::Unavailable => EnrollmentError::Serialize,
                }
            })?;
        let directory = self.open()?;
        match directory.create_file(&self.file_name, &contents) {
            Ok(()) => Ok(()),
            Err(CustodyError::AlreadyExists { .. }) => {
                Ok(directory.replace_file(&self.file_name, &contents)?)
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
        let Some(directory) = self.existing()? else {
            return Ok(false);
        };
        Ok(directory.remove_file(&self.file_name)?)
    }

    fn check_mount(&self, mount: &Path) -> Result<(), EnrollmentError> {
        if mount.as_os_str() != self.canonical_mount.as_os_str() {
            return Err(EnrollmentError::MountPoint {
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
            .map(|enrollment| enrollment.map(EnrolledVolume::from))
            .map_err(|error| self.inaccessible(error))
    }

    fn record(&self, volume: &EnrolledVolume) -> Result<(), BackendError> {
        self.save(volume).map_err(|error| self.inaccessible(error))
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

    const FILE: &str = "workspace-enrollment.record";

    fn id(text: &str) -> ResourceUuid {
        ResourceUuid::new(Uuid::parse_str(text).unwrap()).unwrap()
    }

    fn test_identity() -> StorageIdentity {
        StorageIdentity::Apfs {
            container_uuid: id("C621463F-3A0E-4B83-B07C-3E3F1A12B7D9"),
            volume_uuid: id("A1B2C3D4-E5F6-7890-ABCD-EF1234567890"),
        }
    }

    fn enrollment() -> EnrolledVolume {
        EnrolledVolume {
            identity: test_identity(),
            label: "Workspace".into(),
            mount_point: PathBuf::from("/workspace"),
        }
    }

    const CONTAINER: &[u8] =
        b"\x50\xc6\x21\x46\x3f\x3a\x0e\x4b\x83\xb0\x7c\x3e\x3f\x1a\x12\xb7\xd9";
    const VOLUME: &[u8] = b"\x50\xa1\xb2\xc3\xd4\xe5\xf6\x78\x90\xab\xcd\xef\x12\x34\x56\x78\x90";

    /// `{0: schema, 1: container, 2: volume, 3: h'Workspace',
    /// 4: h'/workspace'}`, written by hand.
    fn record(schema: u8, container: &[u8], volume: &[u8]) -> Vec<u8> {
        [
            &[0xa5, 0x00, schema, 0x01][..],
            container,
            b"\x02",
            volume,
            b"\x03\x49Workspace\x04\x4a/workspace",
        ]
        .concat()
    }

    fn valid() -> Vec<u8> {
        record(0x02, CONTAINER, VOLUME)
    }

    /// A state directory custody accepts, and a store over it.
    fn store() -> (CustodyRoot, PathBuf, EnrollmentStore) {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let store = EnrollmentStore::at(
            Arc::new(Governance::start()),
            path.clone(),
            FILE.to_owned(),
            CustodyPolicy::user_private(),
            PathBuf::from("/workspace"),
        );
        (root, path, store)
    }

    #[test]
    fn the_boot_reader_admits_the_literal_schema_two_pair() {
        let (_temp, path, store) = store();
        written(&path, &valid());
        let admitted = store.load().unwrap().unwrap();
        assert_eq!(admitted.mount_point(), Path::new("/workspace"));
        let StorageIdentity::Apfs {
            container_uuid,
            volume_uuid,
        } = test_identity()
        else {
            panic!("expected APFS");
        };
        assert_eq!(admitted.container_uuid(), container_uuid);
        assert_eq!(admitted.volume_uuid(), volume_uuid);
        assert_eq!(EnrolledVolume::from(admitted), enrollment());
    }

    /// What the writer stores is the literal record, byte for byte.
    #[test]
    fn the_writer_stores_the_literal_record() {
        let (_temp, _path, store) = store();
        store.save(&enrollment()).unwrap();
        assert_eq!(std::fs::read(store.path()).unwrap(), valid());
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
        assert!(!store.remove().unwrap());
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
            Arc::new(Governance::start()),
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
        let volume = enrollment();
        store.record(&volume).unwrap();
        assert_eq!(EnrollmentRecord::load(&store).unwrap(), Some(volume));
        assert_eq!(
            store.load().unwrap().map(EnrolledVolume::from),
            Some(enrollment())
        );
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
        let StorageIdentity::Apfs { volume_uuid, .. } = &mut second.identity else {
            panic!("expected APFS");
        };
        *volume_uuid = id("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF");
        store.save(&second).unwrap();
        assert_eq!(EnrollmentRecord::load(&store).unwrap(), Some(second));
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

    /// Schema 1 was a TOML file; its number, and any other, in this
    /// record's place is another schema's enrollment and is not read as
    /// this one.
    #[test]
    fn the_writer_owns_the_version_and_the_reader_rejects_another() {
        let (_temp, path, store) = store();
        for (schema, version) in [(0x01, 1), (0x03, 3)] {
            written(&path, &record(schema, CONTAINER, VOLUME));
            assert!(matches!(
                store.load(),
                Err(EnrollmentError::Schema { version: found, .. }) if found == version
            ));
        }
        store.save(&enrollment()).unwrap();
        assert_eq!(EnrollmentRecord::load(&store).unwrap(), Some(enrollment()));
        assert_eq!(
            std::fs::read(store.path()).unwrap()[..3],
            [0xa5, 0x00, 0x02]
        );
    }

    #[test]
    fn non_canonical_mount_point_is_never_written() {
        let (_temp, _path, store) = store();
        for mount in ["/elsewhere", "/workspace/", "/workspace/.", "//workspace"] {
            let foreign = EnrolledVolume {
                mount_point: mount.into(),
                ..enrollment()
            };
            assert!(matches!(
                store.save(&foreign),
                Err(EnrollmentError::MountPoint { .. })
            ));
        }
        assert!(store.load().unwrap().is_none());
    }

    /// A stored record that names another mount point is refused by the
    /// reader too: `h'/elsewhere'` in the path's place.
    #[test]
    fn a_stored_mount_point_that_is_not_canonical_is_refused() {
        let (_temp, path, store) = store();
        let stored = valid();
        let elsewhere = [&stored[..stored.len() - 11], &b"\x4a/elsewhere"[..]].concat();
        written(&path, &elsewhere);
        assert!(matches!(
            store.load(),
            Err(EnrollmentError::MountPoint { .. })
        ));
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

    /// A sixth field, a record cut short, a suffix, and the schema-1 text
    /// under this name are each no enrollment, and the refusal names the
    /// file and nothing of its contents.
    #[test]
    fn anything_but_one_closed_record_is_rejected() {
        let (_temp, path, store) = store();
        let stored = valid();
        let sixth = [&[0xa6][..], &stored[1..], b"\x05\x6eprivate_marker"].concat();
        let suffixed = [&stored[..], &[0x00]].concat();
        for contents in [
            &sixth[..],
            &stored[..stored.len() - 1],
            &suffixed,
            b"schema_version = 1\nprivate_marker = true\n",
            b"",
        ] {
            written(&path, contents);
            let error = store.load().unwrap_err();
            assert!(matches!(error, EnrollmentError::Parse { .. }), "{error:?}");
            assert!(std::error::Error::source(&error).is_none());
            assert!(!format!("{error} {error:?}").contains("private_marker"));
        }
    }

    /// Write `contents` as the enrollment file, mode `0600`.
    fn written(path: &Path, contents: &[u8]) {
        std::fs::write(path.join(FILE), contents).unwrap();
        std::fs::set_permissions(path.join(FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The nil UUID identifies nothing, and an identity is sixteen bytes.
    #[test]
    fn a_nil_or_malformed_resource_identity_is_a_parse_error() {
        let (_temp, path, store) = store();
        let nil = [&[0x50][..], &[0; 16]].concat();
        for contents in [
            record(0x02, &nil, VOLUME),
            record(0x02, CONTAINER, &nil),
            record(0x02, b"\x49Workspace", VOLUME),
            record(0x02, &CONTAINER[..16], VOLUME),
        ] {
            written(&path, &contents);
            assert!(
                matches!(store.load(), Err(EnrollmentError::Parse { .. })),
                "{contents:02x?}"
            );
        }
    }

    /// The file's bound is the record's: a label that brings the record to
    /// exactly 16 KiB is stored, and one byte more is refused with the last
    /// enrollment intact. (A label of 256 bytes or more has a head of three
    /// bytes where `Workspace` has one.)
    #[test]
    fn oversized_replacements_leave_the_last_readable_enrollment_intact() {
        let (_temp, _path, store) = store();
        let mut volume = enrollment();
        store.save(&volume).unwrap();
        let size = std::fs::read(store.path()).unwrap().len();
        let rest = size - (1 + volume.label.len());
        volume.label = "x".repeat(Document::BYTES - rest - 3);
        store.save(&volume).unwrap();
        let admitted = std::fs::read(store.path()).unwrap();
        assert_eq!(admitted.len(), Document::BYTES);
        for label in [
            format!("{}x", volume.label),
            "x".repeat(Document::BYTES + 1),
        ] {
            let rejected = EnrolledVolume {
                label,
                ..enrollment()
            };
            assert!(matches!(
                store.save(&rejected),
                Err(EnrollmentError::TooLarge)
            ));
            assert_eq!(std::fs::read(store.path()).unwrap(), admitted);
        }
        assert_eq!(EnrollmentRecord::load(&store).unwrap(), Some(volume));
    }

    #[test]
    fn installed_store_uses_generated_identity() {
        let store = EnrollmentStore::installed(Arc::new(Governance::start()));
        assert_eq!(
            store.path(),
            Path::new(MACOS_HELPER_STATE_DIR).join(ENROLLMENT_FILENAME)
        );
        assert_eq!(store.policy, CustodyPolicy::ROOT_PRIVATE);
    }
}
