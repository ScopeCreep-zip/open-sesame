//! macOS APFS storage backend.
//!
//! Identity is the APFS container and volume UUID pair, observed from
//! fresh `diskutil` evidence. Labels are discovery hints. A duplicate
//! label, a wrong container, a foreign mount, a locked encrypted volume,
//! or a malformed listing is a typed conflict that is never planned
//! against.
//!
//! Every native observation and mutation goes through [`Native`], one
//! bounded call each; convergence is the executor polling a typed
//! [`MacOsCondition`] under the action's persisted policy. System
//! configuration is reconciled under locked descriptor-relative custody
//! of `/private/etc` and `/Library/LaunchDaemons`; the enrollment that
//! authorizes the boot mounter is itself a journaled action with its own
//! postcondition.
//!
//! A volume is created under a name reserved for the operation. The
//! creation's postcondition observes its identity by that name, the
//! driver keeps the identity in its durable record, and every later
//! action of the operation is given it (`established`).

use std::path::{Path, PathBuf};

use sesame_platform_unix::v1::custody::{CustodyPolicy, TrustedDirectory};
use sesame_product_identity::v1::{MACOS_LAUNCH_DAEMONS_DIR, MACOS_SYSTEM_CONFIGURATION_DIR};
use sesame_storage_backend::v1::enrollment::EnrollmentRecord;
use sesame_storage_backend::v1::specification::{self, AccountResolver};
use sesame_storage_backend::v1::{
    ActionOutcome, BackendError, ConditionResult, DerivedPlan, NativeAction, StorageBackend,
    Verification,
};
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_storage_types::v1::plan::OperationId;
use sesame_storage_types::v1::policy::{
    AvailabilityPolicy, DestructionPolicy, WorkspaceStorageSpec,
};
use sesame_storage_types::v1::state::WorkspaceStorageState;
use sesame_types::v1::{CANONICAL_WORKSPACE_MOUNT, MOUNTER_LAUNCHD_LABEL};
use uuid::Uuid;

use super::action::{self, MacOsAction};
use super::apfs::{self, LocatedVolume};
use super::condition::MacOsCondition;
use super::diskutil::DiskUtilApfsList;
use super::evidence::{
    self, FstabEvidence, MacOsEvidence, MountEvidence, RootNode, SyntheticEvidence,
    TargetResolution,
};
use super::mount::MountedAt;
use super::native::{Native, System};
use super::plan::{self, MacOsNativePlan};

const BACKEND_VERSION: &str = "macos-apfs-v3";

/// The directories the backend keeps system configuration in, and the
/// custody they are held under.
#[derive(Debug, Clone)]
pub struct MacOsRoots {
    /// `/private/etc` (never `/etc`, which is a symlink).
    system_configuration: PathBuf,
    /// `/Library/LaunchDaemons`.
    launch_daemons: PathBuf,
    policy: CustodyPolicy,
}

impl MacOsRoots {
    /// The installed system's directories, under root's custody.
    #[must_use]
    pub fn installed() -> Self {
        Self {
            system_configuration: PathBuf::from(MACOS_SYSTEM_CONFIGURATION_DIR),
            launch_daemons: PathBuf::from(MACOS_LAUNCH_DAEMONS_DIR),
            policy: CustodyPolicy::ROOT_CONFIGURATION,
        }
    }

    /// Directories a test owns, under the custody of configuration this
    /// user publishes ([`CustodyPolicy::user_configuration`]).
    #[cfg(test)]
    fn held_by_this_user(system_configuration: PathBuf, launch_daemons: PathBuf) -> Self {
        Self {
            system_configuration,
            launch_daemons,
            policy: CustodyPolicy::user_configuration(),
        }
    }

    fn open(&self, directory: &Path) -> Result<TrustedDirectory, BackendError> {
        TrustedDirectory::open(directory, self.policy).map_err(|error| BackendError::Inaccessible {
            subject: directory.display().to_string(),
            source: Box::new(error),
        })
    }

    /// The system configuration directory, held in custody.
    ///
    /// # Errors
    ///
    /// The directory or an ancestor does not satisfy custody.
    pub(super) fn configuration(&self) -> Result<TrustedDirectory, BackendError> {
        self.open(&self.system_configuration)
    }

    /// The `LaunchDaemons` directory, held in custody.
    ///
    /// # Errors
    ///
    /// The directory or an ancestor does not satisfy custody.
    pub(super) fn launch_daemons(&self) -> Result<TrustedDirectory, BackendError> {
        self.open(&self.launch_daemons)
    }
}

/// APFS backend managing the canonical mount. The enrollment it records
/// and reads is kept by `E`, its owner's name is resolved by `R`, and
/// the host it acts on is `N`: the store and the name service the helper
/// gives it, and the system.
pub struct MacOsBackend<E: EnrollmentRecord, R: AccountResolver, N: Native> {
    mount_point: PathBuf,
    mount_name: String,
    roots: MacOsRoots,
    enrollment: E,
    accounts: R,
    native: N,
}

impl<E: EnrollmentRecord, R: AccountResolver> MacOsBackend<E, R, System> {
    /// The production backend for `CANONICAL_WORKSPACE_MOUNT`, keeping its
    /// enrollment in `enrollment` and resolving owners through `accounts`.
    ///
    /// # Errors
    ///
    /// The canonical mount is not a single root-level component (a
    /// build-time constant; checked for completeness).
    pub fn canonical(enrollment: E, accounts: R) -> Result<Self, BackendError> {
        Self::at(
            Path::new(CANONICAL_WORKSPACE_MOUNT),
            MacOsRoots::installed(),
            enrollment,
            accounts,
            System,
        )
    }
}

fn inaccessible(
    subject: impl Into<String>,
) -> impl FnOnce(super::diskutil::DiskUtilError) -> BackendError {
    move |error| BackendError::Inaccessible {
        subject: subject.into(),
        source: Box::new(error),
    }
}

fn apfs_identity(container: Uuid, volume: Uuid) -> Result<StorageIdentity, BackendError> {
    StorageIdentity::apfs(container, volume).map_err(|source| BackendError::Inaccessible {
        subject: format!("APFS identity {container}:{volume}"),
        source: Box::new(source),
    })
}

impl<E: EnrollmentRecord, R: AccountResolver, N: Native> MacOsBackend<E, R, N> {
    /// A backend managing `mount_point` on `native`, with explicit roots
    /// and stores.
    ///
    /// # Errors
    ///
    /// `mount_point` is not `/<name>` with one normal component: a
    /// synthetic entity can only exist directly under the root.
    pub fn at(
        mount_point: &Path,
        roots: MacOsRoots,
        enrollment: E,
        accounts: R,
        native: N,
    ) -> Result<Self, BackendError> {
        let inconsistent = || BackendError::Inconsistent {
            detail: format!(
                "workspace mount point {} is not /<name> with one component; a synthetic \
                 directory exists only directly under the root",
                mount_point.display()
            ),
        };
        let mut components = mount_point.components();
        let (Some(std::path::Component::RootDir), Some(std::path::Component::Normal(name)), None) =
            (components.next(), components.next(), components.next())
        else {
            return Err(inconsistent());
        };
        let mount_name = name.to_str().ok_or_else(inconsistent)?.to_owned();
        Ok(Self {
            mount_point: mount_point.to_path_buf(),
            mount_name,
            roots,
            enrollment,
            accounts,
            native,
        })
    }

    fn managed(&self, spec: &WorkspaceStorageSpec) -> Result<(), BackendError> {
        specification::managed(spec, &self.mount_point)
    }

    /// A fresh `diskutil apfs list`.
    fn listing(&self) -> Result<DiskUtilApfsList, BackendError> {
        self.native
            .apfs_list()
            .map_err(inaccessible("diskutil apfs list"))
    }

    fn mounted_at(&self, path: &Path) -> Result<MountedAt, BackendError> {
        self.native
            .mounted_at(path)
            .map_err(inaccessible(format!("mount at {}", path.display())))
    }

    /// Whether ownership is enabled on the listed volume `located`.
    fn ownership_enabled(&self, located: &LocatedVolume) -> Result<bool, BackendError> {
        self.info(located)
            .map(|info| info.global_permissions_enabled)
    }

    fn info(&self, located: &LocatedVolume) -> Result<super::diskutil::DiskUtilInfo, BackendError> {
        let device = &located.volume.device_identifier;
        self.native
            .volume_info(device)
            .map_err(inaccessible(format!("diskutil info {device}")))
    }

    fn collect(&self, spec: &WorkspaceStorageSpec) -> Result<MacOsEvidence, BackendError> {
        // What the specification asks is held before anything is
        // observed. An unenrolled volume that carries the label is
        // rejected or adopted (`evidence::resolve_target`); it is never
        // deleted to make room.
        specification::existing_storage(
            spec,
            "APFS backend",
            "it deletes only the enrolled volume, under destruction = PurgeAll",
        )?;
        let requested_mode = specification::permission_bits(spec)?;
        let owner = specification::owner(&self.accounts, spec)?;
        let listing = self.listing()?;
        let enrollment = self.enrollment.load()?;
        if let Some(enrolled) = &enrollment
            && enrolled.mount_point != self.mount_point
        {
            return Err(BackendError::Inconsistent {
                detail: format!(
                    "the enrollment at {} mounts its volume at {}, and this backend manages \
                     {}; an enrollment for another mount point is not changed",
                    self.enrollment.location().display(),
                    enrolled.mount_point.display(),
                    self.mount_point.display()
                ),
            });
        }
        let target = evidence::resolve_target(&listing, enrollment.as_ref(), spec);
        let startup = apfs::startup_container(&listing);
        let target_volume = match &target {
            TargetResolution::Enrolled(volume) | TargetResolution::Adoptable(volume) => {
                Some(volume)
            }
            TargetResolution::Absent | TargetResolution::Conflict(_) => None,
        };
        let ownership_enabled = target_volume
            .and_then(|volume| apfs::volume_by_uuid(&listing, volume.volume))
            .map(|located| self.ownership_enabled(&located))
            .transpose()?;
        let automounted_at = target_volume
            .map(|volume| evidence::inspect_automount(&self.native, volume))
            .transpose()?
            .flatten();
        Ok(MacOsEvidence {
            enrollment: enrollment
                .as_ref()
                .map(|enrolled| enrolled.identity.clone()),
            startup_container: startup
                .and_then(|container| container.container_uuid)
                .map(|uuid| uuid.0),
            startup_container_reference: startup
                .map(|container| container.container_reference.clone()),
            synthetic: evidence::inspect_synthetic(&self.roots, &self.mount_name)?,
            fstab: evidence::inspect_fstab(
                &self.roots,
                &self.mount_point,
                target_volume.map(|volume| volume.volume),
            )?,
            mount: evidence::inspect_mount(&self.native, &self.mount_point, &self.mount_name)?,
            automounted_at,
            root: self.native.root_node(&self.mount_point)?,
            ownership_enabled,
            boot_service: evidence::inspect_boot_service(
                &self.native,
                &self.roots,
                MOUNTER_LAUNCHD_LABEL,
            )?,
            owner,
            requested_mode,
            mount_name: self.mount_name.clone(),
            target,
        })
    }

    fn volume_mounted_at(&self, path: &Path, volume: Uuid) -> Result<bool, BackendError> {
        Ok(
            matches!(self.mounted_at(path)?, MountedAt::Volume { volume_uuid, .. } if volume_uuid == volume),
        )
    }

    fn listed_identity(
        located: Option<LocatedVolume>,
        container: Uuid,
    ) -> Result<Option<StorageIdentity>, BackendError> {
        let Some(located) = located else {
            return Ok(None);
        };
        match (located.container.container_uuid, located.volume.volume_uuid) {
            (Some(actual), Some(volume)) if actual.0 == container => {
                apfs_identity(container, volume.0).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// Observe one condition against fresh evidence.
    #[expect(
        clippy::too_many_lines,
        reason = "one exhaustive match, an arm per condition: each is its own observation"
    )]
    fn observe(
        &self,
        condition: &MacOsCondition,
        established: Option<&StorageIdentity>,
    ) -> Result<ConditionResult, BackendError> {
        let mut identity = None;
        let satisfied = match condition {
            MacOsCondition::NoVolumeNamed { name } => {
                apfs::volumes_named(&self.listing()?, name).is_empty()
            }
            MacOsCondition::UniqueVolumeNamed { container, name } => {
                let located = apfs::unique_volume_named(&self.listing()?, name).ok();
                identity = Self::listed_identity(located, *container)?;
                identity.is_some()
            }
            MacOsCondition::VolumeIdentity { volume } => {
                let (container, volume) = volume.resolve(established)?;
                identity = Self::listed_identity(
                    apfs::volume_by_uuid(&self.listing()?, volume),
                    container,
                )?;
                identity.is_some()
            }
            MacOsCondition::VolumeNamed { volume, name } => {
                let (_, volume) = volume.resolve(established)?;
                apfs::volume_by_uuid(&self.listing()?, volume)
                    .is_some_and(|located| located.volume.name.as_deref() == Some(name.as_str()))
            }
            MacOsCondition::OwnershipEnabled { volume } => {
                let (_, volume) = volume.resolve(established)?;
                match apfs::volume_by_uuid(&self.listing()?, volume) {
                    Some(located) => self.ownership_enabled(&located)?,
                    None => false,
                }
            }
            MacOsCondition::SyntheticEntry { name, present } => {
                let observed = evidence::inspect_synthetic(&self.roots, name)?;
                let is_present = observed == SyntheticEvidence::Present;
                is_present == *present
            }
            MacOsCondition::MountPointExists { name } => self.native.mount_point_exists(name),
            MacOsCondition::FstabEntry {
                mount_point,
                volume,
                present,
            } => {
                let (_, volume) = volume.resolve(established)?;
                let observed = evidence::inspect_fstab(&self.roots, mount_point, Some(volume))?;
                let is_present = observed == FstabEvidence::Present { volume };
                is_present == *present
            }
            MacOsCondition::FstabNames {
                mount_point,
                volume,
            } => {
                let observed = evidence::inspect_fstab(&self.roots, mount_point, Some(*volume))?;
                matches!(
                    &observed,
                    FstabEvidence::Present { volume: named }
                    | FstabEvidence::OtherOptions { volume: named } if named == volume
                )
            }
            MacOsCondition::NoFstabEntry { mount_point } => {
                evidence::inspect_fstab(&self.roots, mount_point, None)? == FstabEvidence::Missing
            }
            MacOsCondition::NothingMountedAt { path } => {
                self.mounted_at(path)? == MountedAt::Nothing
            }
            MacOsCondition::MountedAt {
                mount_point,
                volume,
            } => {
                let (container, volume) = volume.resolve(established)?;
                let mounted = self.volume_mounted_at(mount_point, volume)?;
                if mounted {
                    identity = Some(apfs_identity(container, volume)?);
                }
                mounted
            }
            MacOsCondition::RootOwnership {
                mount_point,
                volume,
                uid,
                gid,
                mode,
            } => {
                let (_, volume) = volume.resolve(established)?;
                let mounted = self.volume_mounted_at(mount_point, volume)?;
                let root = self.native.root_node(mount_point)?;
                let as_asked = root
                    == RootNode::Directory {
                        uid: *uid,
                        gid: *gid,
                        mode: *mode,
                    };
                mounted && as_asked
            }
            MacOsCondition::Enrolled {
                volume,
                mount_point,
            } => {
                let (container, volume) = volume.resolve(established)?;
                let expected = apfs_identity(container, volume)?;
                let enrolled = self.enrollment.load()?;
                let ok = enrolled.as_ref().is_some_and(|enrolled| {
                    enrolled.identity == expected && enrolled.mount_point == *mount_point
                });
                if ok {
                    identity = Some(expected);
                }
                ok
            }
            MacOsCondition::EnrollmentRecorded { mount_point } => {
                let enrolled = self.enrollment.load()?;
                enrolled.as_ref().is_some_and(|enrolled| {
                    matches!(enrolled.identity, StorageIdentity::Apfs { .. })
                        && enrolled.mount_point == *mount_point
                })
            }
            MacOsCondition::NotEnrolled => self.enrollment.load()?.is_none(),
            MacOsCondition::VolumeNotMounted { volume } => {
                match apfs::volume_by_uuid(&self.listing()?, *volume) {
                    Some(located) => self
                        .info(&located)?
                        .mount_point
                        .is_none_or(|path| path.as_os_str().is_empty()),
                    None => false,
                }
            }
            MacOsCondition::BootServiceCurrent { label } => {
                let observed = evidence::inspect_boot_service(&self.native, &self.roots, label)?;
                observed.is_current()
            }
            MacOsCondition::BootServiceInstalled { label } => {
                let observed = evidence::inspect_boot_service(&self.native, &self.roots, label)?;
                !observed.is_absent()
            }
            MacOsCondition::BootServiceAbsent { label } => {
                let observed = evidence::inspect_boot_service(&self.native, &self.roots, label)?;
                observed.is_absent()
            }
            MacOsCondition::VolumeAbsent { volume } => {
                apfs::volume_by_uuid(&self.listing()?, *volume).is_none()
            }
        };
        Ok(ConditionResult {
            satisfied,
            observed_identity: identity,
        })
    }

    fn purge_complete(
        &self,
        evidence: &MacOsEvidence,
        identity: Option<&StorageIdentity>,
    ) -> Result<bool, BackendError> {
        if let Some(StorageIdentity::Apfs { volume_uuid, .. }) = identity {
            let volume = *volume_uuid.as_uuid();
            if apfs::volume_by_uuid(&self.listing()?, volume).is_some()
                || matches!(
                    &evidence.fstab,
                    FstabEvidence::Present { volume: named }
                    | FstabEvidence::OtherOptions { volume: named } if *named == volume
                )
            {
                return Ok(false);
            }
        }
        Ok(evidence.enrollment.is_none()
            && evidence.boot_service.is_absent()
            && evidence.synthetic != SyntheticEvidence::Present)
    }

    fn established_as_requested(
        evidence: &MacOsEvidence,
        spec: &WorkspaceStorageSpec,
        identity: Option<&StorageIdentity>,
    ) -> Result<bool, BackendError> {
        let (Some(actual), Some(target)) = (evidence.identity()?, evidence.target_volume()) else {
            return Ok(false);
        };
        let root = RootNode::Directory {
            uid: evidence.owner.uid,
            gid: evidence.owner.gid,
            mode: evidence.requested_mode,
        };
        Ok(identity.is_none_or(|expected| *expected == actual)
            && evidence.enrollment.as_ref() == Some(&actual)
            && target.name.as_deref() == Some(spec.volume_name.as_str())
            && matches!(&evidence.mount, MountEvidence::Volume { volume, .. } if *volume == target.volume)
            && evidence.fstab
                == FstabEvidence::Present {
                    volume: target.volume,
                }
            && evidence.ownership_enabled == Some(true)
            && evidence.root == root
            && (spec.availability != AvailabilityPolicy::AtBoot
                || evidence.boot_service.is_current()))
    }
}

impl<E: EnrollmentRecord, R: AccountResolver, N: Native> StorageBackend for MacOsBackend<E, R, N> {
    type Evidence = MacOsEvidence;
    type NativePlan = MacOsNativePlan;
    type Action = MacOsAction;
    type Condition = MacOsCondition;

    fn inspect(
        &self,
        spec: &WorkspaceStorageSpec,
    ) -> Result<(WorkspaceStorageState, Self::Evidence), BackendError> {
        self.managed(spec)?;
        let evidence = self.collect(spec)?;
        Ok((evidence::project(&evidence, spec)?, evidence))
    }

    fn derive_plan(
        &self,
        spec: &WorkspaceStorageSpec,
        evidence: &Self::Evidence,
    ) -> Result<DerivedPlan<Self::NativePlan>, BackendError> {
        self.managed(spec)?;
        plan::derive(spec, evidence, BACKEND_VERSION)
    }

    fn plan_actions(
        &self,
        plan: &Self::NativePlan,
        operation: &OperationId,
    ) -> Result<Vec<NativeAction<Self::Action, Self::Condition>>, BackendError> {
        plan::actions(plan, operation)
    }

    fn apply_action(
        &self,
        action: &Self::Action,
        established: Option<&StorageIdentity>,
    ) -> Result<ActionOutcome, BackendError> {
        action::execute(
            &self.native,
            &self.roots,
            &self.enrollment,
            action,
            established,
        )
    }

    fn inspect_condition(
        &self,
        spec: &WorkspaceStorageSpec,
        condition: &Self::Condition,
        established: Option<&StorageIdentity>,
    ) -> Result<ConditionResult, BackendError> {
        self.managed(spec)?;
        self.observe(condition, established)
    }

    fn verify_final(
        &self,
        spec: &WorkspaceStorageSpec,
        identity: Option<&StorageIdentity>,
    ) -> Result<Verification, BackendError> {
        self.managed(spec)?;
        let evidence = self.collect(spec)?;
        let state = evidence::project(&evidence, spec)?;
        let all_satisfied = if spec.destruction == DestructionPolicy::PurgeAll {
            self.purge_complete(&evidence, identity)?
        } else {
            Self::established_as_requested(&evidence, spec, identity)?
        };
        Ok(Verification {
            state,
            all_satisfied,
        })
    }
}

#[cfg(test)]
#[path = "backend_tests.rs"]
mod tests;
