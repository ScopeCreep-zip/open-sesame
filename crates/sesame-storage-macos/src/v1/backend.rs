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
use sesame_storage_types::v1::plan::{Digest, OperationId};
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

    /// Directories a test owns, under that test's own custody.
    #[cfg(test)]
    fn held_by(uid: u32, system_configuration: PathBuf, launch_daemons: PathBuf) -> Self {
        Self {
            system_configuration,
            launch_daemons,
            policy: CustodyPolicy {
                owner_uid: uid,
                ..CustodyPolicy::ROOT_CONFIGURATION
            },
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

    /// Whether `volume` is what the host shows mounted at `path`, and
    /// the container the host reports for it.
    fn volume_mounted_at(
        &self,
        path: &Path,
        volume: Uuid,
    ) -> Result<(bool, MountedAt), BackendError> {
        let observed = self.mounted_at(path)?;
        let mounted =
            matches!(&observed, MountedAt::Volume { volume_uuid, .. } if *volume_uuid == volume);
        Ok((mounted, observed))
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
        let (satisfied, detail) = match condition {
            MacOsCondition::NoVolumeNamed { name } => {
                let count = apfs::volumes_named(&self.listing()?, name).len();
                (count == 0, format!("{count} volume(s) named {name:?}"))
            }
            MacOsCondition::UniqueVolumeNamed { container, name } => {
                match apfs::unique_volume_named(&self.listing()?, name) {
                    Ok(located) => {
                        match (located.container.container_uuid, located.volume.volume_uuid) {
                            (Some(actual), Some(volume)) if actual.0 == *container => {
                                identity = Some(apfs_identity(*container, volume.0)?);
                                (true, format!("{name:?} is {}", volume.0))
                            }
                            (Some(actual), _) => {
                                (false, format!("{name:?} is in container {}", actual.0))
                            }
                            (None, _) => (false, format!("{name:?} has no container identity")),
                        }
                    }
                    Err(error) => (false, error.to_string()),
                }
            }
            MacOsCondition::VolumeIdentity { volume } => {
                let (container, volume) = volume.resolve(established)?;
                match apfs::volume_by_uuid(&self.listing()?, volume) {
                    Some(located)
                        if located
                            .container
                            .container_uuid
                            .is_some_and(|uuid| uuid.0 == container) =>
                    {
                        identity = Some(apfs_identity(container, volume)?);
                        (true, format!("{volume} in {container}"))
                    }
                    Some(located) => (
                        false,
                        format!("{volume} is in {:?}", located.container.container_uuid),
                    ),
                    None => (false, format!("{volume} is not listed")),
                }
            }
            MacOsCondition::VolumeNamed { volume, name } => {
                let (_, volume) = volume.resolve(established)?;
                match apfs::volume_by_uuid(&self.listing()?, volume) {
                    Some(located) => {
                        let actual = located.volume.name.as_deref();
                        (
                            actual == Some(name.as_str()),
                            format!("{volume} is named {actual:?}"),
                        )
                    }
                    None => (false, format!("{volume} is not listed")),
                }
            }
            MacOsCondition::OwnershipEnabled { volume } => {
                let (_, volume) = volume.resolve(established)?;
                match apfs::volume_by_uuid(&self.listing()?, volume) {
                    Some(located) => {
                        let enabled = self.ownership_enabled(&located)?;
                        (enabled, format!("ownership enabled on {volume}: {enabled}"))
                    }
                    None => (false, format!("{volume} is not listed")),
                }
            }
            MacOsCondition::SyntheticEntry { name, present } => {
                let observed = evidence::inspect_synthetic(&self.roots, name)?;
                let is_present = observed == SyntheticEvidence::Present;
                (
                    is_present == *present,
                    format!("synthetic entry {name:?}: {observed:?}"),
                )
            }
            MacOsCondition::MountPointExists { name } => {
                let exists = self.native.mount_point_exists(name);
                (exists, format!("/{name} exists: {exists}"))
            }
            MacOsCondition::FstabEntry {
                mount_point,
                volume,
                present,
            } => {
                let (_, volume) = volume.resolve(established)?;
                let observed = evidence::inspect_fstab(&self.roots, mount_point, Some(volume))?;
                let is_present = observed == FstabEvidence::Present { volume };
                (is_present == *present, format!("fstab: {observed:?}"))
            }
            MacOsCondition::FstabNames {
                mount_point,
                volume,
            } => {
                let observed = evidence::inspect_fstab(&self.roots, mount_point, Some(*volume))?;
                let names = matches!(
                    &observed,
                    FstabEvidence::Present { volume: named }
                    | FstabEvidence::OtherOptions { volume: named } if named == volume
                );
                (names, format!("fstab: {observed:?}"))
            }
            MacOsCondition::NoFstabEntry { mount_point } => {
                let observed = evidence::inspect_fstab(&self.roots, mount_point, None)?;
                (
                    observed == FstabEvidence::Missing,
                    format!("fstab: {observed:?}"),
                )
            }
            MacOsCondition::NothingMountedAt { path } => {
                let observed = self.mounted_at(path)?;
                (
                    observed == MountedAt::Nothing,
                    format!("{}: {observed:?}", path.display()),
                )
            }
            MacOsCondition::MountedAt {
                mount_point,
                volume,
            } => {
                let (container, volume) = volume.resolve(established)?;
                let (mounted, observed) = self.volume_mounted_at(mount_point, volume)?;
                if mounted {
                    identity = Some(apfs_identity(container, volume)?);
                }
                (mounted, format!("{}: {observed:?}", mount_point.display()))
            }
            MacOsCondition::RootOwnership {
                mount_point,
                volume,
                uid,
                gid,
                mode,
            } => {
                let (_, volume) = volume.resolve(established)?;
                let (mounted, _) = self.volume_mounted_at(mount_point, volume)?;
                let root = self.native.root_node(mount_point)?;
                let as_asked = root
                    == RootNode::Directory {
                        uid: *uid,
                        gid: *gid,
                        mode: *mode,
                    };
                (
                    mounted && as_asked,
                    format!("{volume} mounted: {mounted}; root: {root:?}"),
                )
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
                (ok, format!("enrollment: {enrolled:?}"))
            }
            MacOsCondition::EnrollmentRecorded { mount_point } => {
                let enrolled = self.enrollment.load()?;
                let ok = enrolled.as_ref().is_some_and(|enrolled| {
                    matches!(enrolled.identity, StorageIdentity::Apfs { .. })
                        && enrolled.mount_point == *mount_point
                });
                (ok, format!("enrollment: {enrolled:?}"))
            }
            MacOsCondition::NotEnrolled => {
                let enrolled = self.enrollment.load()?;
                (enrolled.is_none(), format!("enrollment: {enrolled:?}"))
            }
            MacOsCondition::VolumeNotMounted { volume } => {
                match apfs::volume_by_uuid(&self.listing()?, *volume) {
                    Some(located) => {
                        let mounted = self
                            .info(&located)?
                            .mount_point
                            .filter(|path| !path.as_os_str().is_empty());
                        (
                            mounted.is_none(),
                            format!("{volume} mounted at {mounted:?}"),
                        )
                    }
                    None => (false, format!("{volume} is not listed")),
                }
            }
            MacOsCondition::BootServiceCurrent { label } => {
                let observed = evidence::inspect_boot_service(&self.native, &self.roots, label)?;
                (observed.is_current(), format!("{label}: {observed:?}"))
            }
            MacOsCondition::BootServiceInstalled { label } => {
                let observed = evidence::inspect_boot_service(&self.native, &self.roots, label)?;
                (!observed.is_absent(), format!("{label}: {observed:?}"))
            }
            MacOsCondition::BootServiceAbsent { label } => {
                let observed = evidence::inspect_boot_service(&self.native, &self.roots, label)?;
                (observed.is_absent(), format!("{label}: {observed:?}"))
            }
            MacOsCondition::VolumeAbsent { volume } => {
                let absent = apfs::volume_by_uuid(&self.listing()?, *volume).is_none();
                (absent, format!("{volume} absent: {absent}"))
            }
        };
        Ok(ConditionResult {
            satisfied,
            detail,
            observed_identity: identity,
        })
    }

    /// What is not yet removed of a purged host.
    fn left_after_purge(
        &self,
        evidence: &MacOsEvidence,
        identity: Option<&StorageIdentity>,
    ) -> Result<Vec<String>, BackendError> {
        let mut left = Vec::new();
        let purged = match identity {
            Some(StorageIdentity::Apfs { volume_uuid, .. }) => Some(*volume_uuid.as_uuid()),
            Some(StorageIdentity::LinuxDedicated { .. } | StorageIdentity::Directory { .. })
            | None => None,
        };
        if let Some(volume) = purged {
            if apfs::volume_by_uuid(&self.listing()?, volume).is_some() {
                left.push(format!("volume {volume} is still listed"));
            }
            if matches!(
                &evidence.fstab,
                FstabEvidence::Present { volume: named }
                | FstabEvidence::OtherOptions { volume: named } if *named == volume
            ) {
                left.push(format!("fstab still names {volume}"));
            }
        }
        if let Some(enrolled) = &evidence.enrollment {
            left.push(format!("the host is still enrolled to {enrolled:?}"));
        }
        if !evidence.boot_service.is_absent() {
            left.push(format!("boot mounter: {:?}", evidence.boot_service));
        }
        if evidence.synthetic == SyntheticEvidence::Present {
            left.push(format!(
                "synthetic.conf still holds {:?}",
                evidence.mount_name
            ));
        }
        Ok(left)
    }

    /// What is not as the specification asks of an established host.
    fn unmet(
        evidence: &MacOsEvidence,
        spec: &WorkspaceStorageSpec,
        identity: Option<&StorageIdentity>,
    ) -> Result<Vec<String>, BackendError> {
        let mut unmet = Vec::new();
        let actual = evidence.identity()?;
        match (identity, actual.as_ref()) {
            (Some(expected), Some(actual)) if expected == actual => {}
            (Some(expected), actual) => {
                unmet.push(format!("identity is {actual:?}, expected {expected:?}"));
            }
            (None, Some(_)) => {}
            (None, None) => unmet.push("no workspace volume identity".into()),
        }
        let target = evidence.target_volume();
        if let Some(volume) = target
            && volume.name.as_deref() != Some(spec.volume_name.as_str())
        {
            unmet.push(format!(
                "the volume is named {:?}, not {:?}",
                volume.name, spec.volume_name
            ));
        }
        if !matches!(
            (&evidence.mount, target),
            (MountEvidence::Volume { volume, .. }, Some(target)) if *volume == target.volume
        ) {
            unmet.push(format!("mount: {:?}", evidence.mount));
        }
        if !matches!(
            (&evidence.fstab, target),
            (FstabEvidence::Present { volume }, Some(target)) if *volume == target.volume
        ) {
            unmet.push(format!("fstab: {:?}", evidence.fstab));
        }
        if evidence.ownership_enabled != Some(true) {
            unmet.push(format!(
                "ownership enabled on the volume: {:?}",
                evidence.ownership_enabled
            ));
        }
        if evidence.root
            != (RootNode::Directory {
                uid: evidence.owner.uid,
                gid: evidence.owner.gid,
                mode: evidence.requested_mode,
            })
        {
            unmet.push(format!("root ownership: {:?}", evidence.root));
        }
        if evidence.enrollment != actual {
            unmet.push(format!(
                "enrollment {:?} does not match identity {actual:?}",
                evidence.enrollment
            ));
        }
        if spec.availability == AvailabilityPolicy::AtBoot && !evidence.boot_service.is_current() {
            unmet.push(format!("boot mounter: {:?}", evidence.boot_service));
        }
        Ok(unmet)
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
        Ok((evidence::project(&evidence, spec), evidence))
    }

    fn evidence_digest(&self, evidence: &Self::Evidence) -> Result<Digest, BackendError> {
        let bytes = serde_json::to_vec(evidence).map_err(|error| BackendError::Encoding {
            detail: error.to_string(),
        })?;
        Ok(Digest::from_bytes(*blake3::hash(&bytes).as_bytes()))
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
        let state = evidence::project(&evidence, spec);
        let purged = spec.destruction == DestructionPolicy::PurgeAll;
        let unmet = if purged {
            self.left_after_purge(&evidence, identity)?
        } else {
            Self::unmet(&evidence, spec, identity)?
        };
        let all_satisfied = unmet.is_empty();
        Ok(Verification {
            state,
            all_satisfied,
            detail: match (all_satisfied, purged) {
                (true, true) => "the workspace volume, its enrollment, its fstab entry, its \
                                 synthetic entry and the boot mounter are removed"
                    .into(),
                (true, false) => "workspace volume identity, label, fstab entry, mount, \
                                  ownership, enrollment, and boot mounter verified"
                    .into(),
                (false, _) => unmet.join("; "),
            },
        })
    }
}

#[cfg(test)]
#[path = "backend_tests.rs"]
mod tests;
