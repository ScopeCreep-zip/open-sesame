//! What every backend reads from a specification the same way, and what
//! it observes at the path it manages.
//!
//! A backend manages one mount point, gives its storage to one account
//! with one mode, and either rejects or adopts storage it did not create.
//! Each of those readings has one statement here, with one refusal that
//! says what the specification holds, what the backend takes, and what
//! resolves it. What is at the mount point is one observation, [`Node`],
//! whichever backend makes it.

use std::path::Path;

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
use sesame_storage_types::v1::diagnostic::NonDirectory;
use sesame_storage_types::v1::policy::{ConflictResolution, WorkspaceStorageSpec};
use sesame_storage_types::v1::specification::PermissionMode;
use sesame_storage_types::v1::state::{DirectoryOwner, OwnershipState};

use super::BackendError;

/// Permission bits a specification may ask for. Set-ID and sticky bits
/// are not among them.
pub const PERMISSION_BITS: u32 = 0o777;

/// What is at a path a backend manages, observed without following a
/// link. Part of a backend's evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum Node {
    #[cbor(n = 0)]
    Absent,
    /// A directory, with its owner and its permission and special-mode
    /// bits.
    #[cbor(n = 1)]
    Directory {
        #[cbor(n = 0)]
        uid: u32,
        #[cbor(n = 1)]
        gid: u32,
        #[cbor(n = 2)]
        mode: PermissionMode,
    },
    /// Anything else, including a symlink; never followed.
    #[cbor(n = 2)]
    Other {
        #[cbor(n = 0)]
        file_type: NonDirectory,
    },
}

/// The permission and special-mode bits `stat` reports: its mode's low
/// twelve, which every mode has. (`st_mode` is 16 bits on macOS and 32 on
/// Linux; it is widened once and masked.)
///
/// # Errors
///
/// Never for a mode a kernel reports; the conversion is checked, not
/// assumed.
#[cfg(unix)]
pub fn permission_mode(stat: &rustix::fs::Stat) -> Result<PermissionMode, BackendError> {
    u32::try_from(u64::from(stat.st_mode) & 0o7777)
        .ok()
        .and_then(|bits| PermissionMode::new(bits).ok())
        .ok_or_else(|| BackendError::MalformedEvidence {
            tool: "stat",
            detail: "invalid directory mode".into(),
        })
}

#[cfg(unix)]
impl Node {
    /// The node `stat` describes. The caller makes the `stat` without
    /// following a link, and reports absence itself.
    ///
    /// # Errors
    ///
    /// As [`permission_mode`].
    pub fn observed(stat: &rustix::fs::Stat) -> Result<Self, BackendError> {
        use rustix::fs::FileType;

        let file_type = match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                return Ok(Self::Directory {
                    uid: stat.st_uid,
                    gid: stat.st_gid,
                    mode: permission_mode(stat)?,
                });
            }
            FileType::RegularFile => NonDirectory::RegularFile,
            FileType::Symlink => NonDirectory::Symlink,
            FileType::Fifo => NonDirectory::Fifo,
            FileType::Socket => NonDirectory::Socket,
            FileType::CharacterDevice => NonDirectory::CharacterDevice,
            FileType::BlockDevice => NonDirectory::BlockDevice,
            FileType::Unknown => NonDirectory::Unknown,
        };
        Ok(Self::Other { file_type })
    }
}

/// The account a specification's owner name resolves to. Part of a
/// backend's evidence, so a change of the account behind a name is a
/// change of evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct OwnerAccount {
    #[cbor(n = 0)]
    pub uid: u32,
    #[cbor(n = 1)]
    pub gid: u32,
}

impl OwnerAccount {
    /// The directory this account owns with `mode`: what a backend's root
    /// is when it is as the specification asks.
    #[must_use]
    pub const fn directory(self, mode: PermissionMode) -> Node {
        Node::Directory {
            uid: self.uid,
            gid: self.gid,
            mode,
        }
    }

    /// Compare a directory's observed owner and mode with this account and
    /// the mode the specification asks.
    #[must_use]
    pub fn ownership(
        self,
        expected_mode: PermissionMode,
        uid: u32,
        gid: u32,
        actual_mode: PermissionMode,
    ) -> OwnershipState {
        let actual_owner = DirectoryOwner::new(uid, gid);
        let expected_owner = DirectoryOwner::new(self.uid, self.gid);
        if actual_owner == expected_owner && actual_mode == expected_mode {
            OwnershipState::Correct
        } else {
            OwnershipState::Incorrect {
                expected_owner,
                actual_owner,
                expected_mode,
                actual_mode,
            }
        }
    }
}

/// Resolves an owner name to its account. The helper gives each backend
/// the system's name service; a test gives it a fixed answer.
pub trait AccountResolver: Send + Sync + 'static {
    /// The account `name` resolves to, or `None` where no account has
    /// that name.
    ///
    /// # Errors
    ///
    /// The name service does not answer. Never absence.
    fn resolve(&self, name: &str) -> Result<Option<OwnerAccount>, BackendError>;
}

/// The account that owns the storage `spec` asks for.
///
/// # Errors
///
/// The name service does not answer, or no account has the owner's name.
pub fn owner(
    accounts: &impl AccountResolver,
    spec: &WorkspaceStorageSpec,
) -> Result<OwnerAccount, BackendError> {
    let name = spec.owner.as_str();
    accounts
        .resolve(name)?
        .ok_or_else(|| BackendError::Inconsistent {
            detail: format!(
                "owner = {name:?} names no account on this host; nothing is planned; name an \
                 existing account"
            ),
        })
}

/// The mode `spec` asks for its storage root.
///
/// # Errors
///
/// The mode holds set-ID or sticky bits.
pub fn permission_bits(spec: &WorkspaceStorageSpec) -> Result<u32, BackendError> {
    let mode = spec.root_mode.bits();
    if mode & !PERMISSION_BITS == 0 {
        Ok(mode)
    } else {
        Err(BackendError::Inconsistent {
            detail: format!(
                "root_mode = {:o} holds set-ID or sticky bits ({:o}); a workspace root takes \
                 permission bits only ({PERMISSION_BITS:o})",
                mode,
                mode & !PERMISSION_BITS
            ),
        })
    }
}

/// Hold `spec` to the one mount point a backend manages.
///
/// # Errors
///
/// The specification names another mount point.
pub fn managed(spec: &WorkspaceStorageSpec, mount_point: &Path) -> Result<(), BackendError> {
    if spec.mount_point.as_path() == mount_point {
        Ok(())
    } else {
        Err(BackendError::Inconsistent {
            detail: format!(
                "mount_point = {} is not the mount point this backend manages, {}; nothing is \
                 inspected or planned",
                spec.mount_point,
                mount_point.display()
            ),
        })
    }
}

/// What `spec` says of storage the backend did not create: rejected, or
/// adopted. `backend` names the backend and `destroys` says what it
/// destroys and when, for the refusal of a specification that asks it to
/// purge.
///
/// # Errors
///
/// The specification asks for `PurgeAndRecreate`, which no backend plans
/// as a resolution of a conflict.
pub fn existing_storage(
    spec: &WorkspaceStorageSpec,
    backend: &str,
    destroys: &str,
) -> Result<ConflictResolution, BackendError> {
    match spec.conflict_resolution {
        policy @ (ConflictResolution::Reject | ConflictResolution::AdoptIfValid) => Ok(policy),
        ConflictResolution::PurgeAndRecreate => Err(BackendError::Inconsistent {
            detail: format!(
                "conflict_resolution = PurgeAndRecreate is not supported by the {backend}: \
                 {destroys}; supported values are Reject and AdoptIfValid"
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use sesame_storage_types::v1::policy::WorkspaceMountPoint;
    use sesame_storage_types::v1::scope::AccountName;

    use super::*;

    struct Fixed(Option<OwnerAccount>);

    impl AccountResolver for Fixed {
        fn resolve(&self, _: &str) -> Result<Option<OwnerAccount>, BackendError> {
            Ok(self.0)
        }
    }

    fn spec() -> WorkspaceStorageSpec {
        WorkspaceStorageSpec::default_for_user(AccountName::new("alice").unwrap())
    }

    fn refusal(result: Result<impl std::fmt::Debug, BackendError>) -> String {
        match result {
            Err(BackendError::Inconsistent { detail }) => detail,
            other => panic!("expected a refusal of the specification, got {other:?}"),
        }
    }

    #[test]
    fn directory_ownership_checks_mode_and_both_native_ids() {
        let owner = OwnerAccount { uid: 7, gid: 8 };
        let bits = |mode| PermissionMode::new(mode).unwrap();
        let observe =
            |uid, gid, mode| owner.ownership(PermissionMode::SHARED_ROOT, uid, gid, bits(mode));
        assert_eq!(observe(7, 8, 0o755), OwnershipState::Correct);
        for (uid, gid, mode) in [(0, 8, 0o755), (7, 0, 0o755), (7, 8, 0o1755)] {
            assert_eq!(
                observe(uid, gid, mode),
                OwnershipState::Incorrect {
                    expected_owner: DirectoryOwner::new(7, 8),
                    actual_owner: DirectoryOwner::new(uid, gid),
                    expected_mode: PermissionMode::SHARED_ROOT,
                    actual_mode: bits(mode),
                }
            );
        }
        // A mode with file-type bits is no mode, so none reaches the
        // comparison.
        assert!(PermissionMode::new(0o40755).is_err());
        assert_eq!(
            owner.directory(PermissionMode::SHARED_ROOT),
            Node::Directory {
                uid: 7,
                gid: 8,
                mode: PermissionMode::SHARED_ROOT,
            }
        );
    }

    /// A node is nothing, a directory `[1, {0: uid, 1: gid, 2: mode}]`, or
    /// another kind of file `[2, {0: kind}]`.
    #[test]
    fn a_node_is_recorded_under_its_number() {
        use sesame_types::v1::exact::test_seams::{refuses, wire_cases};
        wire_cases(&[
            (&[0x00][..], Node::Absent),
            (
                &b"\x82\x01\xa3\x00\x00\x01\x00\x02\x19\x01\xc0"[..],
                Node::Directory {
                    uid: 0,
                    gid: 0,
                    mode: PermissionMode::new(0o700).unwrap(),
                },
            ),
            (
                &b"\x82\x02\xa1\x00\x01"[..],
                Node::Other {
                    file_type: NonDirectory::Symlink,
                },
            ),
        ]);
        // A directory without its mode, and one whose mode holds a
        // file-type bit (`0o10000`).
        refuses::<Node>(b"\x82\x01\xa2\x00\x00\x01\x00");
        refuses::<Node>(b"\x82\x01\xa3\x00\x00\x01\x00\x02\x19\x10\x00");
    }

    /// A directory is observed with its owner, its group and its mode, the
    /// sticky bit included; a link to it is a link, and a device node is no
    /// directory.
    #[cfg(unix)]
    #[test]
    fn a_stat_is_observed_as_a_directory_or_as_its_kind() {
        use rustix::fs::{AtFlags, CWD, statat};
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        let observe = |path: &Path| {
            Node::observed(&statat(CWD, path, AtFlags::SYMLINK_NOFOLLOW).unwrap()).unwrap()
        };
        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("directory");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o1750)).unwrap();
        let made = std::fs::symlink_metadata(&directory).unwrap();
        assert_eq!(
            observe(&directory),
            Node::Directory {
                uid: made.uid(),
                gid: made.gid(),
                mode: PermissionMode::new(0o1750).unwrap(),
            }
        );
        let link = parent.path().join("link");
        symlink(&directory, &link).unwrap();
        for (path, file_type) in [
            (link.as_path(), NonDirectory::Symlink),
            (Path::new("/dev/null"), NonDirectory::CharacterDevice),
        ] {
            assert_eq!(observe(path), Node::Other { file_type });
        }
    }

    /// `{0: 501, 1: 20}`: evidence states the account as its two numbers.
    #[test]
    fn an_account_is_recorded_as_its_two_identifiers() {
        use sesame_types::v1::exact::test_seams::{refuses, vector};
        vector(
            &OwnerAccount { uid: 501, gid: 20 },
            b"\xa2\x00\x19\x01\xf5\x01\x14",
        );
        // No group, a name beside them, and a group past 32 bits.
        refuses::<OwnerAccount>(b"\xa1\x00\x19\x01\xf5");
        refuses::<OwnerAccount>(b"\xa3\x00\x19\x01\xf5\x01\x14\x02\x61a");
        refuses::<OwnerAccount>(b"\xa2\x00\x00\x01\x1b\x00\x00\x00\x01\x00\x00\x00\x00");
    }

    #[test]
    fn an_owner_name_with_no_account_is_refused_by_name() {
        let account = OwnerAccount { uid: 501, gid: 20 };
        assert_eq!(owner(&Fixed(Some(account)), &spec()).unwrap(), account);
        assert!(refusal(owner(&Fixed(None), &spec())).contains("\"alice\""));
    }

    #[test]
    fn a_mode_with_set_id_or_sticky_bits_is_refused_with_the_bits() {
        let mut spec = spec();
        spec.root_mode = 0o750_u32.try_into().unwrap();
        assert_eq!(permission_bits(&spec).unwrap(), 0o750);
        spec.root_mode = 0o4755_u32.try_into().unwrap();
        let detail = refusal(permission_bits(&spec));
        assert!(
            detail.contains("4755") && detail.contains("4000"),
            "{detail}"
        );
    }

    #[test]
    fn another_mount_point_is_refused_with_both_paths() {
        let spec = spec();
        managed(&spec, Path::new("/workspace")).unwrap();
        let detail = refusal(managed(&spec, Path::new("/srv/workspace")));
        assert!(
            detail.contains("/workspace") && detail.contains("/srv/workspace"),
            "{detail}"
        );
        let mut elsewhere = spec;
        elsewhere.mount_point = WorkspaceMountPoint::new("/somewhere/else").unwrap();
        refusal(managed(&elsewhere, Path::new("/workspace")));
    }

    #[test]
    fn a_purge_is_refused_with_what_the_backend_destroys() {
        let mut spec = spec();
        assert_eq!(
            existing_storage(&spec, "model backend", "it removes nothing").unwrap(),
            ConflictResolution::Reject
        );
        spec.conflict_resolution = ConflictResolution::AdoptIfValid;
        assert_eq!(
            existing_storage(&spec, "model backend", "it removes nothing").unwrap(),
            ConflictResolution::AdoptIfValid
        );
        spec.conflict_resolution = ConflictResolution::PurgeAndRecreate;
        let detail = refusal(existing_storage(
            &spec,
            "model backend",
            "it removes nothing",
        ));
        assert!(
            detail.contains("model backend") && detail.contains("it removes nothing"),
            "{detail}"
        );
    }
}
