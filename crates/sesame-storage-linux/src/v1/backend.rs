//! Linux workspace backend: a root-provisioned directory at the
//! canonical mount point, owned by the workspace user.
//!
//! The target is fixed: `CANONICAL_WORKSPACE_MOUNT` split into a trusted
//! parent directory and one entry name. Journaled native intent carries
//! no path, so persisted actions cannot be redirected. Every inspection
//! and mutation is descriptor-relative from a handle on the parent
//! resolved with no symlink in any component (`openat2`
//! `RESOLVE_NO_SYMLINKS`): the entry is examined with
//! `fstatat(AT_SYMLINK_NOFOLLOW)` and repaired through a descriptor opened
//! with `O_DIRECTORY | O_NOFOLLOW` (`fchown`, `fchmod`), so a symlink or
//! swapped node at the entry is never followed.
//!
//! The directory appears at its name complete or not at all. It is made
//! under a staging name that is the operation's own, entered through a
//! handle that refuses a symlink and another mount, given its owner and
//! mode on that handle, and published by a rename that replaces nothing.
//! Until the rename the workspace entry does not exist; a failure removes
//! the staging directory, and one left by a stopped attempt is the same
//! operation's and is replaced.
//!
//! A directory this backend did not create and that another account owns
//! is a conflict. It becomes the workspace owner's only when the
//! specification says to adopt it (`ConflictResolution::AdoptIfValid`).
//! The backend destroys nothing.
//!
//! This backend provides no dedicated volume, boot mount, or encryption,
//! and its capabilities say so.

use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, TryClone, Verbatim};
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags, ResolveFlags};
use sesame_storage_backend::v1::specification::{self, AccountResolver, Node, OwnerAccount};
use sesame_storage_backend::v1::{
    ActionOutcome, BackendError, ConditionResult, DerivedPlan, NativeAction, NativeIntent,
    ReplayError, StorageBackend, Verification,
};
use sesame_storage_types::v1::diagnostic::StorageDiagnostic;
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_storage_types::v1::operation::ActionId;
use sesame_storage_types::v1::plan::{InterruptionRequirement, OperationId, StorageEffect};
use sesame_storage_types::v1::policy::{ConflictResolution, WorkspaceStorageSpec};
use sesame_storage_types::v1::recovery::{ConvergencePolicy, RecoveryPolicy};
use sesame_storage_types::v1::specification::PermissionMode;
use sesame_storage_types::v1::state::{
    BootIntegrationState, EncryptionState, MountState, OwnershipState, StorageAvailability,
    StorageHealth, StorageIdentityState, WorkspaceStorageCapabilities, WorkspaceStorageState,
};
use sesame_types::v1::CANONICAL_WORKSPACE_MOUNT;
use sesame_types::v1::exact::identifier::{Build, Component, LINUX_NAME_MAX as NAME_MAX};

const BACKEND_VERSION: &str = "linux-directory-v3";

/// One file name beside the workspace entry: no separator, neither `.` nor
/// `..`, at most a name's length. A recorded action can direct a creation
/// nowhere else, since no other value is one.
pub type Staging = Verbatim<String, Component>;

/// Mode of the staging directory until its owner and the requested mode
/// are set on its handle: the creating account's alone.
const STAGING_MODE: u32 = 0o700;

#[cfg(test)]
std::thread_local! {
    static RECLAIMED: std::cell::Cell<[usize; 3]> = const { std::cell::Cell::new([0; 3]) };
}

// ============================================================================
// Native types
// ============================================================================

/// Canonical native evidence. A closed record: every fact a plan is derived
/// from is one of its fields, so every one is compared and committed to.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct LinuxEvidence {
    /// What is at the workspace entry.
    #[cbor(n = 0)]
    node: Node,
    #[cbor(n = 1)]
    owner: OwnerAccount,
    #[cbor(n = 2)]
    requested_mode: PermissionMode,
    /// What the specification says of a directory already at the entry.
    #[cbor(n = 3)]
    existing: ConflictResolution,
}

impl sesame_types::v1::exact::Payload for LinuxEvidence {
    type Storage = Vec<u8>;
}

/// Exact native action, recorded as itself. Carries no path: the target is
/// fixed, and a staging name is one file name beside it. Every value of the
/// type is in the native domain, a mode by its range and a staging name by
/// its rule, so a recorded action is replayed by copying it.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum LinuxAction {
    /// Make the directory under `staging`, give it its owner and mode,
    /// and publish it at the workspace entry without replacing anything.
    #[cbor(n = 0)]
    CreateDirectory {
        #[cbor(n = 0)]
        staging: Staging,
        #[cbor(n = 1)]
        uid: u32,
        #[cbor(n = 2)]
        gid: u32,
        #[cbor(n = 3)]
        mode: PermissionMode,
    },
    /// Give the directory the owner `uid:gid`. `found_uid:found_gid` is
    /// the owner the plan observes: the directory's owner is read on the
    /// handle the change is made through, and a third owner is refused.
    #[cbor(n = 1)]
    SetOwner {
        #[cbor(n = 0)]
        uid: u32,
        #[cbor(n = 1)]
        gid: u32,
        #[cbor(n = 2)]
        found_uid: u32,
        #[cbor(n = 3)]
        found_gid: u32,
    },
    /// Give the directory the mode `mode`, where the plan observes
    /// `found_mode`, held the same way.
    #[cbor(n = 2)]
    SetMode {
        #[cbor(n = 0)]
        mode: PermissionMode,
        #[cbor(n = 1)]
        found_mode: PermissionMode,
    },
}

/// Typed condition on the workspace entry, recorded as itself.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum LinuxCondition {
    #[cbor(n = 0)]
    Absent,
    #[cbor(n = 1)]
    Directory,
    #[cbor(n = 2)]
    Owner {
        #[cbor(n = 0)]
        uid: u32,
        #[cbor(n = 1)]
        gid: u32,
    },
    #[cbor(n = 3)]
    Mode {
        #[cbor(n = 0)]
        mode: PermissionMode,
    },
    /// A directory with this owner and this mode.
    #[cbor(n = 4)]
    Provisioned {
        #[cbor(n = 0)]
        uid: u32,
        #[cbor(n = 1)]
        gid: u32,
        #[cbor(n = 2)]
        mode: PermissionMode,
    },
}

impl sesame_types::v1::exact::Payload for LinuxAction {
    type Storage = Vec<u8>;
}

impl sesame_types::v1::exact::Payload for LinuxCondition {
    type Storage = Vec<u8>;
}

impl NativeIntent for LinuxAction {
    type Durable = Self;

    fn durable(&self) -> &Self {
        self
    }

    fn replay(stored: &Self) -> Result<Self, ReplayError> {
        Ok(stored.try_clone()?)
    }

    fn reclaim(self) {
        if let Self::CreateDirectory { staging, .. } = self {
            drop(staging);
            #[cfg(test)]
            RECLAIMED.with(|counts| {
                let mut values = counts.get();
                values[0] += 1;
                counts.set(values);
            });
        }
    }
}

impl NativeIntent for LinuxCondition {
    type Durable = Self;

    fn durable(&self) -> &Self {
        self
    }

    fn replay(stored: &Self) -> Result<Self, ReplayError> {
        Ok(stored.try_clone()?)
    }

    fn reclaim(self) {
        const { assert!(!std::mem::needs_drop::<LinuxCondition>()) }
        #[cfg(test)]
        RECLAIMED.with(|counts| {
            let mut values = counts.get();
            match self {
                Self::Absent => values[1] += 1,
                Self::Directory => values[2] += 1,
                Self::Owner { .. } | Self::Mode { .. } | Self::Provisioned { .. } => {}
            }
            counts.set(values);
        });
    }
}

/// One step of a plan, before an operation names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Create {
        owner: OwnerAccount,
        mode: PermissionMode,
    },
    SetOwner {
        owner: OwnerAccount,
        found: OwnerAccount,
    },
    SetMode {
        mode: PermissionMode,
        found: PermissionMode,
    },
}

impl Step {
    const fn effect(self) -> StorageEffect {
        match self {
            Self::Create { .. } => StorageEffect::CreateStorage,
            Self::SetOwner { .. } => StorageEffect::RepairOwnership,
            Self::SetMode { .. } => StorageEffect::RepairPermissions,
        }
    }
}

/// Helper-private plan.
#[derive(Debug, Clone)]
pub struct LinuxPlan {
    steps: Vec<Step>,
}

// ============================================================================
// Backend
// ============================================================================

/// Directory backend rooted at a trusted parent directory. `R` resolves
/// the owner's name; the helper gives it the system's name service.
pub struct LinuxBackend<R: AccountResolver> {
    parent: PathBuf,
    entry: String,
    accounts: R,
}

impl<R: AccountResolver> LinuxBackend<R> {
    /// The production backend for `CANONICAL_WORKSPACE_MOUNT`, resolving
    /// owners through `accounts`.
    ///
    /// # Errors
    ///
    /// The canonical mount is not an absolute path with one final
    /// component (a build-time constant; checked for completeness).
    pub fn canonical(accounts: R) -> Result<Self, BackendError> {
        Self::at(Path::new(CANONICAL_WORKSPACE_MOUNT), accounts)
    }

    /// A backend managing `mount_point`.
    ///
    /// # Errors
    ///
    /// `mount_point` is not absolute or has no final normal component.
    pub fn at(mount_point: &Path, accounts: R) -> Result<Self, BackendError> {
        let inconsistent = || BackendError::Inconsistent {
            detail: format!(
                "workspace mount point {} is not an absolute path ending in one UTF-8 file \
                 name; the directory backend manages one entry of one parent directory",
                mount_point.display()
            ),
        };
        if !mount_point.is_absolute() {
            return Err(inconsistent());
        }
        let parent = mount_point.parent().ok_or_else(inconsistent)?.to_path_buf();
        let entry = match mount_point.components().next_back() {
            Some(std::path::Component::Normal(name)) => {
                name.to_str().ok_or_else(inconsistent)?.to_owned()
            }
            _ => return Err(inconsistent()),
        };
        Ok(Self {
            parent,
            entry,
            accounts,
        })
    }

    fn mount_point(&self) -> PathBuf {
        self.parent.join(&self.entry)
    }

    fn managed(&self, spec: &WorkspaceStorageSpec) -> Result<(), BackendError> {
        specification::managed(spec, &self.mount_point())
    }

    /// Why an existing directory of another owner is not planned for, with
    /// what resolves it.
    fn foreign_owner(&self, uid: u32, gid: u32, owner: OwnerAccount) -> String {
        format!(
            "{} exists with owner {uid}:{gid}; the specification names owner {}:{} and \
             conflict_resolution = Reject; set conflict_resolution = AdoptIfValid to \
             transfer the directory to {}:{}, or remove the directory",
            self.mount_point().display(),
            owner.uid,
            owner.gid,
            owner.uid,
            owner.gid
        )
    }

    /// The staging name of `operation`'s creation: one file name beside
    /// the entry that no other operation derives.
    fn staging_name(&self, operation: &OperationId) -> Result<Staging, BackendError> {
        let name = format!(".{}.{operation}.creating", self.entry);
        if name.len() > NAME_MAX {
            return Err(BackendError::Inconsistent {
                detail: format!(
                    "staging name {name:?} for the workspace entry {:?} is {} bytes; a file \
                     name holds at most {NAME_MAX}",
                    self.entry,
                    name.len()
                ),
            });
        }
        // The entry is one file name already; what is left to refuse is a
        // control character in it, which no staging name carries.
        Staging::new(name).map_err(|_| BackendError::Inconsistent {
            detail: format!(
                "the workspace entry {:?} holds a control character; no staging name is \
                 derived from it and nothing is created",
                self.entry
            ),
        })
    }

    /// Make the staging directory, give it its owner and mode on its
    /// handle, and publish it at the entry. Nothing is at the entry until
    /// the rename, and the rename replaces nothing.
    fn create(
        &self,
        parent: &OwnedFd,
        staging: &str,
        owner: OwnerAccount,
        mode: PermissionMode,
    ) -> Result<(), BackendError> {
        let mode = workspace_mode("mode workspace staging directory", mode.bits())?;
        let staging_mode = workspace_mode("mode workspace staging directory", STAGING_MODE)?;
        match rustix::fs::mkdirat(parent, staging, staging_mode) {
            Ok(()) => {}
            // The name is this operation's: a directory already under it is
            // what an attempt of the same operation left when it stopped.
            // `unlinkat(AT_REMOVEDIR)` removes an empty directory and
            // nothing else, so anything other than that leftover is refused.
            Err(rustix::io::Errno::EXIST) => {
                rustix::fs::unlinkat(parent, staging, AtFlags::REMOVEDIR).map_err(|errno| {
                    BackendError::Inconsistent {
                        detail: format!(
                            "{} exists and is not the empty directory a stopped attempt of \
                             this operation leaves (unlinkat: {errno}); nothing is created; \
                             remove it and run the operation again",
                            self.parent.join(staging).display()
                        ),
                    }
                })?;
                rustix::fs::mkdirat(parent, staging, staging_mode)
                    .map_err(|errno| io_error("mkdirat workspace staging directory", errno))?;
            }
            Err(errno) => return Err(io_error("mkdirat workspace staging directory", errno)),
        }
        let Err(failure) = self.publish(parent, staging, owner, mode) else {
            return Ok(());
        };
        // Nothing is at the workspace entry. The staging directory is
        // removed; when it cannot be, the failure says so beside the one
        // that stopped the creation.
        match rustix::fs::unlinkat(parent, staging, AtFlags::REMOVEDIR) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Err(failure),
            Err(errno) => Err(BackendError::Inconsistent {
                detail: format!(
                    "{failure}; the staging directory {} is not removed (unlinkat: {errno}); \
                     the next attempt of this operation replaces it",
                    self.parent.join(staging).display()
                ),
            }),
        }
    }

    fn publish(
        &self,
        parent: &OwnedFd,
        staging: &str,
        owner: OwnerAccount,
        mode: Mode,
    ) -> Result<(), BackendError> {
        // The handle is to the directory just made: not a symlink put in
        // its place, and not another filesystem mounted over it.
        let directory = rustix::fs::openat2(
            parent,
            staging,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .map_err(|errno| io_error("openat2 workspace staging directory", errno))?;
        rustix::fs::fchown(
            directory.as_fd(),
            Some(rustix::process::Uid::from_raw(owner.uid)),
            Some(rustix::process::Gid::from_raw(owner.gid)),
        )
        .map_err(|errno| io_error("fchown workspace staging directory", errno))?;
        // After the owner: a change of owner clears set-ID bits, and the
        // mode set here is the one the directory is published with.
        rustix::fs::fchmod(directory.as_fd(), mode)
            .map_err(|errno| io_error("fchmod workspace staging directory", errno))?;
        rustix::fs::renameat_with(
            parent,
            staging,
            parent,
            self.entry.as_str(),
            RenameFlags::NOREPLACE,
        )
        .map_err(|errno| match errno {
            rustix::io::Errno::EXIST => BackendError::Inconsistent {
                detail: format!(
                    "{} appears while the workspace directory is being created; nothing is \
                     replaced; inspect it and run the operation again",
                    self.mount_point().display()
                ),
            },
            errno => io_error(
                "renameat2 workspace staging directory to workspace entry",
                errno,
            ),
        })?;
        rustix::fs::fsync(parent)
            .map_err(|errno| io_error("fsync workspace parent directory", errno))
    }

    /// Directory handle on the trusted parent. `openat2` with
    /// `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` refuses a symlink or
    /// magic link in *every* component (`fs/open.c` `build_open_flags`),
    /// not only the last one as `O_NOFOLLOW` would.
    fn open_parent(&self) -> Result<OwnedFd, BackendError> {
        rustix::fs::openat2(
            rustix::fs::CWD,
            &self.parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(|errno| io_error("open workspace parent", errno))
    }

    fn observe(&self) -> Result<Node, BackendError> {
        let parent = self.open_parent()?;
        match rustix::fs::statat(&parent, self.entry.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Node::observed(&stat),
            Err(rustix::io::Errno::NOENT) => Ok(Node::Absent),
            Err(rustix::io::Errno::ACCESS) => Err(BackendError::Inaccessible {
                subject: self.mount_point().display().to_string(),
                source: Box::new(std::io::Error::from(rustix::io::Errno::ACCESS)),
            }),
            Err(errno) => Err(io_error("stat workspace entry", errno)),
        }
    }

    /// No-follow directory handle on the workspace entry itself.
    fn open_entry(&self, parent: &OwnedFd) -> Result<OwnedFd, BackendError> {
        rustix::fs::openat(
            parent,
            self.entry.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| io_error("open workspace entry", errno))
    }

    fn evaluate(node: &Node, condition: &LinuxCondition) -> bool {
        match (condition, node) {
            (LinuxCondition::Absent, Node::Absent)
            | (LinuxCondition::Directory, Node::Directory { .. }) => true,
            (
                LinuxCondition::Owner { uid, gid },
                Node::Directory {
                    uid: actual_uid,
                    gid: observed_group,
                    ..
                },
            ) => uid == actual_uid && gid == observed_group,
            (LinuxCondition::Mode { mode }, Node::Directory { mode: actual, .. }) => mode == actual,
            (
                LinuxCondition::Provisioned { uid, gid, mode },
                Node::Directory {
                    uid: actual_uid,
                    gid: observed_group,
                    mode: actual,
                },
            ) => uid == actual_uid && gid == observed_group && mode == actual,
            (
                LinuxCondition::Absent
                | LinuxCondition::Directory
                | LinuxCondition::Owner { .. }
                | LinuxCondition::Mode { .. }
                | LinuxCondition::Provisioned { .. },
                Node::Absent | Node::Directory { .. } | Node::Other { .. },
            ) => false,
        }
    }

    fn state(evidence: &LinuxEvidence, expected_mode: PermissionMode) -> WorkspaceStorageState {
        let owner = evidence.owner;
        match &evidence.node {
            Node::Absent => state(
                StorageAvailability::Absent,
                OwnershipState::Unknown,
                StorageHealth::Unknown,
                Vec::new(),
            ),
            Node::Other { file_type } => state(
                StorageAvailability::Conflicting,
                OwnershipState::NotApplicable,
                StorageHealth::Error,
                vec![StorageDiagnostic::NotDirectory { kind: *file_type }],
            ),
            Node::Directory { uid, gid, mode } => {
                let ownership = owner.ownership(expected_mode, *uid, *gid, *mode);
                let OwnershipState::Incorrect {
                    expected_owner,
                    actual_owner,
                    actual_mode,
                    ..
                } = ownership
                else {
                    return state(
                        if ownership == OwnershipState::Correct {
                            StorageAvailability::Available
                        } else {
                            StorageAvailability::Degraded
                        },
                        ownership,
                        if ownership == OwnershipState::Correct {
                            StorageHealth::Healthy
                        } else {
                            StorageHealth::Unknown
                        },
                        Vec::new(),
                    );
                };
                let mut diagnostics = Vec::new();
                if expected_mode != actual_mode {
                    diagnostics.push(StorageDiagnostic::Mode {
                        expected: expected_mode,
                        actual: actual_mode,
                    });
                }
                if expected_owner != actual_owner && evidence.existing == ConflictResolution::Reject
                {
                    diagnostics.push(StorageDiagnostic::ForeignOwner {
                        expected: expected_owner,
                        actual: actual_owner,
                    });
                    state(
                        StorageAvailability::Conflicting,
                        ownership,
                        StorageHealth::Error,
                        diagnostics,
                    )
                } else {
                    state(
                        StorageAvailability::Degraded,
                        ownership,
                        StorageHealth::Warning,
                        diagnostics,
                    )
                }
            }
        }
    }
}

impl<R: AccountResolver + 'static> StorageBackend for LinuxBackend<R> {
    type Evidence = LinuxEvidence;
    type NativePlan = LinuxPlan;
    type Action = LinuxAction;
    type Condition = LinuxCondition;

    fn inspect(
        &self,
        spec: &WorkspaceStorageSpec,
    ) -> Result<(WorkspaceStorageState, Self::Evidence), BackendError> {
        // What the specification asks is held before anything is observed.
        self.managed(spec)?;
        let existing = specification::existing_storage(
            spec,
            "Linux directory backend",
            "it removes no directory",
        )?;
        // Held to the permission bits a workspace root takes; the mode
        // itself is the specification's.
        specification::permission_bits(spec)?;
        let owner = specification::owner(&self.accounts, spec)?;
        let evidence = LinuxEvidence {
            node: self.observe()?,
            owner,
            requested_mode: spec.root_mode,
            existing,
        };
        let mut observed = Self::state(&evidence, spec.root_mode);
        if observed.availability != StorageAvailability::Absent {
            observed.mount = MountState::DirectoryTarget {
                path: spec
                    .mount_point
                    .try_clone()
                    .map_err(BackendError::Reservation)?,
            };
        }
        Ok((observed, evidence))
    }

    fn derive_plan(
        &self,
        spec: &WorkspaceStorageSpec,
        evidence: &Self::Evidence,
    ) -> Result<DerivedPlan<Self::NativePlan>, BackendError> {
        self.managed(spec)?;
        let owner = evidence.owner;
        let mode = evidence.requested_mode;
        let mut steps = Vec::new();
        match &evidence.node {
            Node::Other { file_type } => {
                return Err(BackendError::Inconsistent {
                    detail: format!(
                        "{} is a {file_type:?}, not a directory; nothing is planned; remove \
                         it or name another mount point",
                        self.mount_point().display()
                    ),
                });
            }
            // Created with its owner and mode: one step, nothing to repair.
            Node::Absent => steps.push(Step::Create { owner, mode }),
            Node::Directory {
                uid,
                gid,
                mode: actual,
            } => {
                if *uid != owner.uid || *gid != owner.gid {
                    if evidence.existing == ConflictResolution::Reject {
                        return Err(BackendError::Inconsistent {
                            detail: self.foreign_owner(*uid, *gid, owner),
                        });
                    }
                    steps.push(Step::SetOwner {
                        owner,
                        found: OwnerAccount {
                            uid: *uid,
                            gid: *gid,
                        },
                    });
                }
                if *actual != mode {
                    steps.push(Step::SetMode {
                        mode,
                        found: *actual,
                    });
                }
            }
        }
        Ok(DerivedPlan {
            effects: steps.iter().map(|step| step.effect()).collect(),
            risks: Vec::new(),
            interruption: InterruptionRequirement::None,
            native_plan: LinuxPlan { steps },
            storage_identity: None,
            backend_version: Build::new(BACKEND_VERSION).map_err(|_| {
                BackendError::Inconsistent {
                    detail: format!("backend version {BACKEND_VERSION:?} is no build label"),
                }
            })?,
        })
    }

    fn plan_actions(
        &self,
        plan: &Self::NativePlan,
        operation: &OperationId,
    ) -> Result<Vec<NativeAction<Self::Action, Self::Condition>>, BackendError> {
        plan.steps
            .iter()
            .map(|step| match *step {
                // The staging name is derived from the operation, so a
                // stopped attempt leaves a directory only the same
                // operation's recovery names.
                Step::Create { owner, mode } => native_action(
                    "create-directory",
                    step.effect(),
                    LinuxAction::CreateDirectory {
                        staging: self.staging_name(operation)?,
                        uid: owner.uid,
                        gid: owner.gid,
                        mode,
                    },
                    LinuxCondition::Absent,
                    LinuxCondition::Provisioned {
                        uid: owner.uid,
                        gid: owner.gid,
                        mode,
                    },
                ),
                Step::SetOwner { owner, found } => native_action(
                    "set-owner",
                    step.effect(),
                    LinuxAction::SetOwner {
                        uid: owner.uid,
                        gid: owner.gid,
                        found_uid: found.uid,
                        found_gid: found.gid,
                    },
                    LinuxCondition::Owner {
                        uid: found.uid,
                        gid: found.gid,
                    },
                    LinuxCondition::Owner {
                        uid: owner.uid,
                        gid: owner.gid,
                    },
                ),
                Step::SetMode { mode, found } => native_action(
                    "set-mode",
                    step.effect(),
                    LinuxAction::SetMode {
                        mode,
                        found_mode: found,
                    },
                    LinuxCondition::Mode { mode: found },
                    LinuxCondition::Mode { mode },
                ),
            })
            .collect()
    }

    // Every action names the one workspace entry; none takes its
    // subject from the operation's established identity.
    fn apply_action(
        &self,
        action: &Self::Action,
        _established: Option<&StorageIdentity>,
    ) -> Result<ActionOutcome, BackendError> {
        let parent = self.open_parent()?;
        match action {
            LinuxAction::CreateDirectory {
                staging,
                uid,
                gid,
                mode,
            } => {
                // A staging name is one file name by its type, so a
                // journaled action directs the creation nowhere but beside
                // the entry.
                self.create(
                    &parent,
                    staging.as_str(),
                    OwnerAccount {
                        uid: *uid,
                        gid: *gid,
                    },
                    *mode,
                )?;
            }
            // The directory is examined on the handle the change is made
            // through: what `fstat` reports is what `fchown` or `fchmod`
            // changes, whatever the entry's name holds afterwards.
            LinuxAction::SetOwner {
                uid,
                gid,
                found_uid,
                found_gid,
            } => {
                let entry = self.open_entry(&parent)?;
                let stat = rustix::fs::fstat(&entry)
                    .map_err(|errno| io_error("fstat workspace entry", errno))?;
                if (stat.st_uid, stat.st_gid) == (*uid, *gid) {
                    // Already the owner asked for: a repeated action.
                } else if (stat.st_uid, stat.st_gid) == (*found_uid, *found_gid) {
                    rustix::fs::fchown(
                        entry.as_fd(),
                        Some(rustix::process::Uid::from_raw(*uid)),
                        Some(rustix::process::Gid::from_raw(*gid)),
                    )
                    .map_err(|errno| io_error("fchown workspace entry", errno))?;
                } else {
                    return Err(BackendError::Inconsistent {
                        detail: format!(
                            "{} has owner {}:{}; the plan observes {found_uid}:{found_gid} \
                             and sets {uid}:{gid}; the owner changes between the plan and \
                             its execution, so nothing is changed; inspect and plan again",
                            self.mount_point().display(),
                            stat.st_uid,
                            stat.st_gid
                        ),
                    });
                }
            }
            LinuxAction::SetMode { mode, found_mode } => {
                let entry = self.open_entry(&parent)?;
                let stat = rustix::fs::fstat(&entry)
                    .map_err(|errno| io_error("fstat workspace entry", errno))?;
                let actual = specification::permission_mode(&stat)?;
                if actual == *mode {
                    // Already the mode asked for: a repeated action.
                } else if actual == *found_mode {
                    let mode = workspace_mode("mode workspace entry", mode.bits())?;
                    rustix::fs::fchmod(entry.as_fd(), mode)
                        .map_err(|errno| io_error("fchmod workspace entry", errno))?;
                } else {
                    return Err(BackendError::Inconsistent {
                        detail: format!(
                            "{} has mode {:o}; the plan observes {:o} and sets {:o}; the mode \
                             changes between the plan and its execution, so nothing is \
                             changed; inspect and plan again",
                            self.mount_point().display(),
                            actual.bits(),
                            found_mode.bits(),
                            mode.bits()
                        ),
                    });
                }
            }
        }
        Ok(ActionOutcome::Executed)
    }

    fn inspect_condition(
        &self,
        spec: &WorkspaceStorageSpec,
        condition: &Self::Condition,
        _established: Option<&StorageIdentity>,
    ) -> Result<ConditionResult, BackendError> {
        self.managed(spec)?;
        let node = self.observe()?;
        let satisfied = Self::evaluate(&node, condition);
        Ok(ConditionResult {
            satisfied,
            observed_identity: None,
        })
    }

    fn verify_final(
        &self,
        spec: &WorkspaceStorageSpec,
        _identity: Option<&StorageIdentity>,
    ) -> Result<Verification, BackendError> {
        let (state, evidence) = self.inspect(spec)?;
        let all_satisfied = Self::evaluate(
            &evidence.node,
            &LinuxCondition::Provisioned {
                uid: evidence.owner.uid,
                gid: evidence.owner.gid,
                mode: evidence.requested_mode,
            },
        );
        Ok(Verification {
            state,
            all_satisfied,
        })
    }
}

fn native_action(
    id: &str,
    effect: StorageEffect,
    action: LinuxAction,
    precondition: LinuxCondition,
    postcondition: LinuxCondition,
) -> Result<NativeAction<LinuxAction, LinuxCondition>, BackendError> {
    let action = action.into();
    let precondition = precondition.into();
    let postcondition = postcondition.into();
    Ok(NativeAction {
        action_id: ActionId::new(id).map_err(|error| BackendError::Inconsistent {
            detail: format!("action id {id:?}: {error}"),
        })?,
        effect,
        action,
        precondition,
        postcondition,
        recovery: RecoveryPolicy::RetryIfPreconditionsUnchanged,
        convergence: ConvergencePolicy::IMMEDIATE,
    })
}

/// `bits` as the native mode, refused as the local I/O step `operation`
/// before anything is created or changed.
fn workspace_mode(operation: &'static str, bits: u32) -> Result<Mode, BackendError> {
    sesame_platform_unix::v1::publication::permissions(bits)
        .map_err(|source| BackendError::Io { operation, source })
}

fn io_error(operation: &'static str, errno: rustix::io::Errno) -> BackendError {
    BackendError::Io {
        operation,
        source: errno.into(),
    }
}

const fn capabilities() -> WorkspaceStorageCapabilities {
    WorkspaceStorageCapabilities {
        global_mount: true,
        boot_mount: false,
        dedicated_encryption: false,
        platform_encryption: false,
        privilege_escalation: true,
    }
}

fn state(
    availability: StorageAvailability,
    ownership: OwnershipState,
    health: StorageHealth,
    diagnostics: Vec<StorageDiagnostic>,
) -> WorkspaceStorageState {
    WorkspaceStorageState {
        availability,
        identity: StorageIdentityState::None,
        mount: if availability == StorageAvailability::Absent {
            MountState::MountPointAbsent
        } else {
            MountState::NotApplicable
        },
        encryption: EncryptionState::NotApplicable,
        ownership,
        boot: BootIntegrationState::NotApplicable,
        health,
        capabilities: capabilities(),
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use sesame_storage_backend::v1::conformance;
    use sesame_storage_types::v1::diagnostic::NonDirectory;
    use sesame_storage_types::v1::policy::WorkspaceMountPoint;
    use sesame_storage_types::v1::state::DirectoryOwner;

    use super::*;

    struct Fixed(Option<OwnerAccount>);

    #[test]
    fn rejected_identifier_retires_the_unpublished_creation() {
        let make = |id| {
            native_action(
                id,
                StorageEffect::CreateStorage,
                creation("unpublished", 0o700),
                LinuxCondition::Absent,
                LinuxCondition::Directory,
            )
        };
        RECLAIMED.set([0; 3]);
        assert!(matches!(make(""), Err(BackendError::Inconsistent { .. })));
        assert_eq!(RECLAIMED.get(), [1; 3]);
        let accepted = make("create").unwrap();
        assert_eq!(RECLAIMED.get(), [1; 3]);
        drop(accepted);
        assert_eq!(RECLAIMED.get(), [2; 3]);
    }

    impl AccountResolver for Fixed {
        fn resolve(&self, _name: &str) -> Result<Option<OwnerAccount>, BackendError> {
            Ok(self.0)
        }
    }

    /// The owner of what this process creates: its effective ids.
    fn me() -> OwnerAccount {
        OwnerAccount {
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        }
    }

    struct Fixture {
        _temp: tempfile::TempDir,
        mount: PathBuf,
        backend: LinuxBackend<Fixed>,
        spec: WorkspaceStorageSpec,
    }

    fn fixture(mode: u32) -> Fixture {
        fixture_for(me(), mode)
    }

    /// A fixture whose specification's owner resolves to `owner`.
    fn fixture_for(owner: OwnerAccount, mode: u32) -> Fixture {
        let temp = tempfile::tempdir().unwrap();
        let mount = temp.path().canonicalize().unwrap().join("workspace");
        let backend = LinuxBackend::at(&mount, Fixed(Some(owner))).unwrap();
        let mut spec = WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        );
        spec.mount_point = WorkspaceMountPoint::new(&mount).unwrap();
        spec.root_mode = mode.try_into().unwrap();
        Fixture {
            _temp: temp,
            mount,
            backend,
            spec,
        }
    }

    /// Bring the fixture's backend to its specification by the contract's
    /// own procedure, which holds every clause of the contract on the way.
    fn converge(f: &Fixture) -> conformance::Converged {
        conformance::converge(&f.backend, &f.spec, &OperationId::generate())
            .unwrap_or_else(|violation| panic!("the backend breaks its contract: {violation}"))
    }

    #[test]
    fn the_backend_holds_its_contract_from_absent_from_a_wrong_mode_and_when_converged() {
        let f = fixture(0o750);
        assert_eq!(converge(&f).applied, ["create-directory"]);
        assert!(
            converge(&f).applied.is_empty(),
            "converged: nothing to apply"
        );

        std::fs::set_permissions(&f.mount, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(converge(&f).applied, ["set-mode"]);
        assert_eq!(
            std::fs::metadata(&f.mount).unwrap().permissions().mode() & 0o7777,
            0o750
        );
    }

    #[test]
    fn a_repair_acts_only_on_the_state_its_plan_observes() {
        let f = fixture(0o755);
        converge(&f);
        let mode = || std::fs::metadata(&f.mount).unwrap().permissions().mode() & 0o7777;

        // The mode is neither the one observed nor the one asked for.
        let drifted = f.backend.apply_action(&set_mode(0o700, 0o711), None);
        assert!(
            matches!(&drifted, Err(BackendError::Inconsistent { detail }) if detail.contains("plan again")),
            "{drifted:?}"
        );
        assert_eq!(mode(), 0o755, "nothing is changed");

        // Observed as planned: changed. Applied again: already as asked.
        let planned = set_mode(0o700, 0o755);
        f.backend.apply_action(&planned, None).unwrap();
        assert_eq!(mode(), 0o700);
        f.backend.apply_action(&planned, None).unwrap();
        assert_eq!(mode(), 0o700);

        // An owner that is neither the one observed nor the one asked for.
        let (me, other) = (me(), another());
        let drifted = f.backend.apply_action(
            &LinuxAction::SetOwner {
                uid: other.uid,
                gid: other.gid,
                found_uid: other.uid + 1,
                found_gid: other.gid + 1,
            },
            None,
        );
        assert!(
            matches!(&drifted, Err(BackendError::Inconsistent { detail }) if detail.contains("plan again")),
            "{drifted:?}"
        );
        let metadata = std::fs::metadata(&f.mount).unwrap();
        assert_eq!(
            (
                std::os::unix::fs::MetadataExt::uid(&metadata),
                std::os::unix::fs::MetadataExt::gid(&metadata)
            ),
            (me.uid, me.gid)
        );
    }

    /// Another account than the one the tests run as.
    fn another() -> OwnerAccount {
        let me = me();
        OwnerAccount {
            uid: me.uid + 1,
            gid: me.gid + 1,
        }
    }

    fn bits(mode: u32) -> PermissionMode {
        PermissionMode::new(mode).unwrap()
    }

    fn set_mode(mode: u32, found: u32) -> LinuxAction {
        LinuxAction::SetMode {
            mode: bits(mode),
            found_mode: bits(found),
        }
    }

    fn creation(staging: &str, mode: u32) -> LinuxAction {
        let me = me();
        LinuxAction::CreateDirectory {
            staging: Staging::new(staging).unwrap(),
            uid: me.uid,
            gid: me.gid,
            mode: bits(mode),
        }
    }

    /// The names in the directory the workspace entry is in.
    fn beside(f: &Fixture) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(f.mount.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn an_absent_directory_is_created_with_its_owner_and_mode_in_one_action() {
        let f = fixture(0o750);
        let (state, evidence) = f.backend.inspect(&f.spec).unwrap();
        assert_eq!(state.availability, StorageAvailability::Absent);
        let plan = f.backend.derive_plan(&f.spec, &evidence).unwrap();
        assert_eq!(plan.effects, [StorageEffect::CreateStorage]);
        converge(&f);
        assert_eq!(
            std::fs::metadata(&f.mount).unwrap().permissions().mode() & 0o7777,
            0o750
        );
        assert!(f.backend.verify_final(&f.spec, None).unwrap().all_satisfied);
        assert_eq!(beside(&f), ["workspace"], "no staging directory is left");
    }

    #[test]
    fn each_operation_stages_under_a_name_of_its_own() {
        let f = fixture(0o755);
        let (_, evidence) = f.backend.inspect(&f.spec).unwrap();
        let plan = f.backend.derive_plan(&f.spec, &evidence).unwrap();
        let staging = |operation: &OperationId| {
            let actions = f
                .backend
                .plan_actions(&plan.native_plan, operation)
                .unwrap();
            let [entry] = actions.as_slice() else {
                panic!("one creation is planned, got {actions:?}");
            };
            let LinuxAction::CreateDirectory { staging, .. } = entry.action.as_ref() else {
                panic!("expected a directory creation, got {entry:?}");
            };
            staging.as_str().to_owned()
        };
        let (first, second) = (OperationId::generate(), OperationId::generate());
        assert_eq!(staging(&first), staging(&first));
        assert_ne!(staging(&first), staging(&second));
        assert!(!staging(&first).contains('/'));
    }

    #[test]
    fn a_staging_directory_a_stopped_attempt_left_is_replaced() {
        let f = fixture(0o755);
        std::fs::create_dir(f.mount.with_file_name(".staging")).unwrap();
        f.backend
            .apply_action(&creation(".staging", 0o755), None)
            .unwrap();
        assert_eq!(beside(&f), ["workspace"]);
    }

    #[test]
    fn a_staging_name_that_holds_something_else_is_refused_and_left_as_it_is() {
        let f = fixture(0o755);
        let occupied = f.mount.with_file_name(".staging");
        std::fs::create_dir(&occupied).unwrap();
        std::fs::write(occupied.join("kept"), b"kept").unwrap();
        let error = f
            .backend
            .apply_action(&creation(".staging", 0o755), None)
            .unwrap_err();
        assert!(
            matches!(&error, BackendError::Inconsistent { detail } if detail.contains(".staging")),
            "{error}"
        );
        assert_eq!(std::fs::read(occupied.join("kept")).unwrap(), b"kept");
        assert!(!f.mount.exists(), "nothing is at the workspace entry");
    }

    #[test]
    fn an_entry_that_appears_during_creation_is_not_replaced() {
        let f = fixture(0o755);
        std::fs::create_dir(&f.mount).unwrap();
        std::fs::write(f.mount.join("kept"), b"kept").unwrap();
        let error = f
            .backend
            .apply_action(&creation(".staging", 0o700), None)
            .unwrap_err();
        assert!(
            matches!(&error, BackendError::Inconsistent { detail } if detail.contains("nothing is replaced")),
            "{error}"
        );
        assert_eq!(std::fs::read(f.mount.join("kept")).unwrap(), b"kept");
        assert_eq!(
            beside(&f),
            ["workspace"],
            "the staging directory is removed"
        );
    }

    /// A staging name that is not one file name is no staging name: it is
    /// not made, and a record stating one is no action, so nothing replays
    /// to a creation anywhere but beside the entry.
    #[test]
    fn a_staging_name_that_is_not_one_file_name_is_no_action() {
        use sesame_types::v1::exact::test_seams::{BYTES, complete, refuses, string};

        // `[0, {0: h'<name>', 1: 1, 2: 1, 3: 0o755}]`
        let recorded = |name: &str| {
            [
                &[0x82, 0x00, 0xa4, 0x00][..],
                &string(BYTES, name.as_bytes()),
                &[0x01, 0x01, 0x02, 0x01, 0x03, 0x19, 0x01, 0xed],
            ]
            .concat()
        };
        for staging in [
            "",
            ".",
            "..",
            "a/b",
            "/etc",
            "a\0b",
            &"x".repeat(NAME_MAX + 1),
        ] {
            assert!(Staging::new(staging).is_err(), "{staging:?}");
            refuses::<LinuxAction>(&recorded(staging));
        }
        let longest = "x".repeat(NAME_MAX);
        for staging in [".staging", "...", longest.as_str()] {
            complete(&recorded(staging), |stored: &LinuxAction| {
                let replayed = LinuxAction::replay(stored).unwrap();
                assert_eq!(&replayed, stored);
                let (
                    LinuxAction::CreateDirectory { staging: copy, .. },
                    LinuxAction::CreateDirectory { staging: lent, .. },
                ) = (&replayed, stored)
                else {
                    panic!("expected a creation, got {stored:?}");
                };
                assert_eq!(lent.as_str(), staging);
                assert_ne!(copy.as_str().as_ptr(), lent.as_str().as_ptr());
            });
        }
    }

    /// A mode outside the permission bits is no mode: it is not made, and
    /// a record stating one is neither an action nor a condition, so none
    /// reaches the step that creates or changes anything.
    #[test]
    fn a_mode_outside_the_permission_bits_is_no_action_or_condition() {
        use sesame_types::v1::exact::test_seams::refuses;

        /// `0o10000`, one past the last mode.
        const PAST: [u8; 3] = [0x19, 0x10, 0x00];

        for mode in [0o10_000, 0o10_755, u32::MAX] {
            assert!(PermissionMode::new(mode).is_err(), "{mode:o}");
        }
        for recorded in [
            // A creation, and a mode set or found.
            [&b"\x82\x00\xa4\x00\x41s\x01\x01\x02\x01\x03"[..], &PAST].concat(),
            [&b"\x82\x02\xa2\x00"[..], &PAST, &b"\x01\x00"[..]].concat(),
            [&b"\x82\x02\xa2\x00\x00\x01"[..], &PAST].concat(),
        ] {
            refuses::<LinuxAction>(&recorded);
        }
        for recorded in [
            [&b"\x82\x03\xa1\x00"[..], &PAST].concat(),
            [&b"\x82\x04\xa3\x00\x01\x01\x01\x02"[..], &PAST].concat(),
        ] {
            refuses::<LinuxCondition>(&recorded);
        }
    }

    #[test]
    fn a_directory_of_another_owner_is_a_conflict_unless_the_specification_adopts_it() {
        let mut f = fixture_for(another(), 0o755);
        std::fs::create_dir(&f.mount).unwrap();
        std::fs::set_permissions(&f.mount, std::fs::Permissions::from_mode(0o755)).unwrap();

        let (state, evidence) = f.backend.inspect(&f.spec).unwrap();
        assert_eq!(state.availability, StorageAvailability::Conflicting);
        assert_eq!(
            state.diagnostics,
            [StorageDiagnostic::ForeignOwner {
                expected: DirectoryOwner::new(another().uid, another().gid),
                actual: DirectoryOwner::new(me().uid, me().gid),
            }]
        );
        let refused = f.backend.derive_plan(&f.spec, &evidence).unwrap_err();
        assert!(
            matches!(&refused, BackendError::Inconsistent { detail } if detail.contains("conflict_resolution = Reject")),
            "{refused}"
        );

        f.spec.conflict_resolution = ConflictResolution::AdoptIfValid;
        let (state, evidence) = f.backend.inspect(&f.spec).unwrap();
        assert_eq!(state.availability, StorageAvailability::Degraded);
        let plan = f.backend.derive_plan(&f.spec, &evidence).unwrap();
        assert_eq!(plan.effects, [StorageEffect::RepairOwnership]);
    }

    #[test]
    fn a_specification_that_purges_is_refused_before_anything_is_inspected() {
        let mut f = fixture(0o755);
        f.spec.conflict_resolution = ConflictResolution::PurgeAndRecreate;
        let error = f.backend.inspect(&f.spec).unwrap_err();
        assert!(
            matches!(&error, BackendError::Inconsistent { detail } if detail.contains("PurgeAndRecreate")),
            "{error}"
        );
    }

    #[test]
    fn healthy_directory_needs_no_actions() {
        let f = fixture(0o755);
        converge(&f);
        let (state, evidence) = f.backend.inspect(&f.spec).unwrap();
        assert_eq!(state.health, StorageHealth::Healthy);
        let plan = f.backend.derive_plan(&f.spec, &evidence).unwrap();
        assert_eq!(plan.effects, []);
    }

    #[test]
    fn wrong_mode_plans_only_mode_repair() {
        let f = fixture(0o755);
        converge(&f);
        std::fs::set_permissions(&f.mount, std::fs::Permissions::from_mode(0o777)).unwrap();
        let (state, evidence) = f.backend.inspect(&f.spec).unwrap();
        assert_eq!(state.availability, StorageAvailability::Degraded);
        assert_eq!(
            state.diagnostics,
            [StorageDiagnostic::Mode {
                expected: f.spec.root_mode,
                actual: PermissionMode::new(0o777).unwrap(),
            }]
        );
        let plan = f.backend.derive_plan(&f.spec, &evidence).unwrap();
        assert_eq!(plan.effects, [StorageEffect::RepairPermissions]);
    }

    #[test]
    fn symlink_at_entry_is_a_conflict_and_never_followed() {
        let f = fixture(0o755);
        let target = f.mount.with_file_name("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&target, &f.mount).unwrap();
        let (state, evidence) = f.backend.inspect(&f.spec).unwrap();
        assert_eq!(state.mount.inspected_path(), Some(f.mount.as_path()));
        let verified = f.backend.verify_final(&f.spec, None).unwrap();
        assert_eq!(verified.state.mount, state.mount);
        assert_eq!(state.availability, StorageAvailability::Conflicting);
        assert_eq!(
            state.diagnostics,
            [StorageDiagnostic::NotDirectory {
                kind: NonDirectory::Symlink
            }]
        );
        assert!(f.backend.derive_plan(&f.spec, &evidence).is_err());
        assert!(matches!(
            f.backend.apply_action(&set_mode(0o777, 0o700), None),
            Err(BackendError::Io {
                operation: "open workspace entry",
                ..
            })
        ));
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }

    #[test]
    fn symlink_in_an_intermediate_parent_component_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let real = root.join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, root.join("link")).unwrap();
        let mount = root.join("link").join("workspace");
        let backend = LinuxBackend::at(&mount, Fixed(Some(me()))).unwrap();
        let mut spec = WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        );
        spec.mount_point = WorkspaceMountPoint::new(&mount).unwrap();
        assert!(matches!(
            backend.inspect(&spec),
            Err(BackendError::Io {
                operation: "open workspace parent",
                ..
            })
        ));
        assert!(matches!(
            backend.apply_action(&creation(".staging", 0o755), None),
            Err(BackendError::Io {
                operation: "open workspace parent",
                ..
            })
        ));
        assert!(!real.join("workspace").exists());
    }

    #[test]
    fn unmanaged_mount_point_is_rejected() {
        let f = fixture(0o755);
        let mut other = f.spec.clone();
        other.mount_point = WorkspaceMountPoint::new("/somewhere/else").unwrap();
        assert!(matches!(
            f.backend.inspect(&other),
            Err(BackendError::Inconsistent { .. })
        ));
    }

    #[test]
    fn special_mode_bits_are_rejected() {
        let f = fixture(0o4755);
        assert!(matches!(
            f.backend.inspect(&f.spec),
            Err(BackendError::Inconsistent { .. })
        ));
    }

    #[test]
    fn unresolved_owner_is_inconsistent_not_absent() {
        let temp = tempfile::tempdir().unwrap();
        let mount = temp.path().canonicalize().unwrap().join("workspace");
        let backend = LinuxBackend::at(&mount, Fixed(None)).unwrap();
        let mut spec = WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        );
        spec.mount_point = WorkspaceMountPoint::new(&mount).unwrap();
        assert!(matches!(
            backend.inspect(&spec),
            Err(BackendError::Inconsistent { .. })
        ));
    }

    #[test]
    fn evidence_changes_with_the_node() {
        let f = fixture(0o755);
        let (_, before) = f.backend.inspect(&f.spec).unwrap();
        converge(&f);
        let (_, after) = f.backend.inspect(&f.spec).unwrap();
        assert_eq!(before.node, Node::Absent);
        assert!(matches!(after.node, Node::Directory { mode, .. } if mode == bits(0o755)));
    }

    /// `{0: 0, 1: {0: 1000, 1: 1000}, 2: 0o755, 3: 0}`: nothing at the
    /// entry, for the account 1000:1000, asked with mode 755, rejecting a
    /// directory already there. A change of any of them is other evidence.
    #[test]
    fn evidence_is_committed_to_as_every_fact_a_plan_is_derived_from() {
        use sesame_types::v1::exact::test_seams::{refuses, vector};

        const ABSENT: &[u8] =
            b"\xa4\x00\x00\x01\xa2\x00\x19\x03\xe8\x01\x19\x03\xe8\x02\x19\x01\xed\x03\x00";
        let evidence = LinuxEvidence {
            node: Node::Absent,
            owner: OwnerAccount {
                uid: 1000,
                gid: 1000,
            },
            requested_mode: bits(0o755),
            existing: ConflictResolution::Reject,
        };
        vector(&evidence, ABSENT);
        // A directory `[1, {0: 0, 1: 0, 2: 0o700}]` at the entry, under
        // adoption.
        vector(
            &LinuxEvidence {
                node: Node::Directory {
                    uid: 0,
                    gid: 0,
                    mode: bits(0o700),
                },
                existing: ConflictResolution::AdoptIfValid,
                ..evidence.clone()
            },
            b"\xa4\x00\x82\x01\xa3\x00\x00\x01\x00\x02\x19\x01\xc0\
              \x01\xa2\x00\x19\x03\xe8\x01\x19\x03\xe8\x02\x19\x01\xed\x03\x01",
        );
        // A fifth fact, and evidence without the policy.
        refuses::<LinuxEvidence>(&[&[0xa5][..], &ABSENT[1..], &[0x04, 0x00]].concat());
        refuses::<LinuxEvidence>(&[&[0xa3][..], &ABSENT[1..ABSENT.len() - 2]].concat());
    }

    #[test]
    fn canonical_backend_manages_the_canonical_mount() {
        let backend = LinuxBackend::canonical(Fixed(Some(me()))).unwrap();
        assert_eq!(backend.mount_point(), Path::new(CANONICAL_WORKSPACE_MOUNT));
    }

    /// Every action and condition as the journal records it, one literal
    /// per variant in the order of their numbers: a variant added without
    /// its literal is the number after the last, which the table requires
    /// refused. No field of either is a path.
    #[test]
    fn every_action_and_condition_is_recorded_under_its_number() {
        use sesame_types::v1::exact::test_seams::wire_cases;

        wire_cases(&[
            (
                // `[0, {0: h'.workspace.0190.creating', 1: 1000, 2: 1000,
                //   3: 0o755}]`
                &b"\x82\x00\xa4\x00\x58\x18.workspace.0190.creating\
                   \x01\x19\x03\xe8\x02\x19\x03\xe8\x03\x19\x01\xed"[..],
                LinuxAction::CreateDirectory {
                    staging: Staging::new(".workspace.0190.creating").unwrap(),
                    uid: 1000,
                    gid: 1000,
                    mode: bits(0o755),
                },
            ),
            (
                // `[1, {0: 1000, 1: 1000, 2: 0, 3: 0}]`
                b"\x82\x01\xa4\x00\x19\x03\xe8\x01\x19\x03\xe8\x02\x00\x03\x00",
                LinuxAction::SetOwner {
                    uid: 1000,
                    gid: 1000,
                    found_uid: 0,
                    found_gid: 0,
                },
            ),
            (
                // `[2, {0: 0o755, 1: 0o700}]`
                b"\x82\x02\xa2\x00\x19\x01\xed\x01\x19\x01\xc0",
                set_mode(0o755, 0o700),
            ),
        ]);
        wire_cases(&[
            (&b"\x00"[..], LinuxCondition::Absent),
            (b"\x01", LinuxCondition::Directory),
            (
                // `[2, {0: 1000, 1: 1000}]`
                b"\x82\x02\xa2\x00\x19\x03\xe8\x01\x19\x03\xe8",
                LinuxCondition::Owner {
                    uid: 1000,
                    gid: 1000,
                },
            ),
            (
                // `[3, {0: 0o755}]`
                b"\x82\x03\xa1\x00\x19\x01\xed",
                LinuxCondition::Mode { mode: bits(0o755) },
            ),
            (
                // `[4, {0: 1000, 1: 1000, 2: 0o755}]`
                b"\x82\x04\xa3\x00\x19\x03\xe8\x01\x19\x03\xe8\x02\x19\x01\xed",
                LinuxCondition::Provisioned {
                    uid: 1000,
                    gid: 1000,
                    mode: bits(0o755),
                },
            ),
        ]);
    }
}
