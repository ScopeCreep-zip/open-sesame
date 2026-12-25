//! What every backend reads from a specification the same way.
//!
//! A backend manages one mount point, gives its storage to one account
//! with one mode, and either rejects or adopts storage it did not create.
//! Each of those readings has one statement here, with one refusal that
//! says what the specification holds, what the backend takes, and what
//! resolves it.

use std::path::Path;

use serde::{Deserialize, Serialize};
use sesame_storage_types::v1::policy::{ConflictResolution, WorkspaceStorageSpec};
use sesame_storage_types::v1::specification::PermissionMode;
use sesame_storage_types::v1::state::{DirectoryOwner, OwnershipState};

use super::BackendError;

/// Permission bits a specification may ask for. Set-ID and sticky bits
/// are not among them.
pub const PERMISSION_BITS: u32 = 0o777;

/// The account a specification's owner name resolves to. Serialized into
/// a backend's evidence, so a change of the account behind a name is a
/// change of evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerAccount {
    pub uid: u32,
    pub gid: u32,
}

impl OwnerAccount {
    /// Compare the no-follow directory observation with the resolved owner and mode.
    /// # Errors
    /// File-type bits in the reported mode indicate malformed native evidence.
    pub fn ownership(
        self,
        expected_mode: PermissionMode,
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> Result<OwnershipState, BackendError> {
        let actual_mode =
            PermissionMode::new(mode).map_err(|_| BackendError::MalformedEvidence {
                tool: "stat",
                detail: "invalid directory mode".into(),
            })?;
        let actual_owner = DirectoryOwner::new(uid, gid);
        let expected_owner = DirectoryOwner::new(self.uid, self.gid);
        Ok(
            if actual_owner == expected_owner && actual_mode == expected_mode {
                OwnershipState::Correct
            } else {
                OwnershipState::Incorrect {
                    expected_owner,
                    actual_owner,
                    expected_mode,
                    actual_mode,
                }
            },
        )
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
        let observe = |uid, gid, mode| owner.ownership(PermissionMode::SHARED_ROOT, uid, gid, mode);
        assert_eq!(observe(7, 8, 0o755).unwrap(), OwnershipState::Correct);
        for (uid, gid, mode) in [(0, 8, 0o755), (7, 0, 0o755), (7, 8, 0o1755)] {
            assert_eq!(
                observe(uid, gid, mode).unwrap(),
                OwnershipState::Incorrect {
                    expected_owner: DirectoryOwner::new(7, 8),
                    actual_owner: DirectoryOwner::new(uid, gid),
                    expected_mode: PermissionMode::SHARED_ROOT,
                    actual_mode: PermissionMode::new(mode).unwrap(),
                }
            );
        }
        assert!(matches!(
            observe(7, 8, 0o40755),
            Err(BackendError::MalformedEvidence { .. })
        ));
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
