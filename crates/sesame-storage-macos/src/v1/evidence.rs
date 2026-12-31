//! Native macOS evidence and its portable projection.
//!
//! One inspection reads every fact the plan depends on:
//!
//! - `diskutil apfs list`: containers and volumes with typed UUIDs;
//! - the enrollment (root custody): the identity this host manages;
//! - `synthetic.conf` and `fstab` (root-configuration custody at
//!   `/private/etc`, because `/etc` is a symlink);
//! - what is mounted at the canonical mount point;
//! - the mount root's owner and mode, observed `AT_SYMLINK_NOFOLLOW`;
//! - whether the boot mounter is registered with launchd.
//!
//! Target resolution: the enrolled UUID pair is authoritative when an
//! enrollment exists; otherwise exactly one volume carrying the display
//! label may be adopted only under `ConflictResolution::AdoptIfValid`.
//! Duplicate labels, a label in a different container than enrolled,
//! a foreign volume mounted at the mount point, and a locked encrypted
//! volume are typed conflicts, never adopted.
//!
//! An observation enters the evidence in its domain or not at all. An
//! identity is never the nil UUID: a listed volume that reports one has no
//! identity (a conflict), and a mount or an `fstab` line that reports one
//! names no volume. A mode holds permission bits alone. So nothing derived
//! from the evidence checks either again.

use std::path::Path;

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, TryClone};
use sesame_platform_unix::v1::custody::TrustedDirectory;
use sesame_storage_backend::v1::BackendError;
use sesame_storage_backend::v1::enrollment::EnrolledVolume;
use sesame_storage_backend::v1::specification::{Node, OwnerAccount};
use sesame_storage_types::v1::diagnostic::{DiagnosticSeverity, StorageDiagnostic};
use sesame_storage_types::v1::identity::{ResourceUuid, StorageIdentity};
use sesame_storage_types::v1::policy::{ConflictResolution, WorkspaceStorageSpec};
use sesame_storage_types::v1::specification::PermissionMode;
use sesame_storage_types::v1::state::{
    BootIntegrationState, EncryptionState, MountState, OwnershipState, StorageAvailability,
    StorageHealth, StorageIdentityState, WorkspaceStorageCapabilities, WorkspaceStorageState,
};
use sesame_types::v1::exact::identifier::Text;
use sesame_types::v1::{
    MACOS_MOUNTER_INSTALL_PATH, MACOS_MOUNTER_LAUNCHD_PLIST, MOUNTER_LAUNCHD_LABEL,
};
use uuid::Uuid;

use super::apfs::{self, LocatedVolume};
use super::backend::MacOsRoots;
use super::boot::{self, ServiceRegistration};
use super::condition::{self, Name, Target};
use super::diskutil::DiskUtilApfsList;
use super::encryption::{self, VolumeEncryption};
use super::mount::MountedAt;
use super::native::Native;
use super::{fstab, synthetic};

/// Largest system configuration file read.
pub const MAX_CONFIGURATION_BYTES: u64 = 1024 * 1024;

/// One listed APFS volume with its identity. The references and the name
/// are `diskutil`'s spelling, kept as read.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct VolumeEvidence {
    #[cbor(n = 0)]
    pub container: ResourceUuid,
    #[cbor(n = 1)]
    pub volume: ResourceUuid,
    #[cbor(n = 2)]
    pub container_reference: Text,
    #[cbor(n = 3)]
    pub device_identifier: Text,
    #[cbor(n = 4)]
    pub name: Option<Text>,
    #[cbor(n = 5)]
    pub encryption: VolumeEncryption,
}

impl VolumeEvidence {
    /// The volume's identity.
    #[must_use]
    pub const fn identity(&self) -> StorageIdentity {
        StorageIdentity::Apfs {
            container_uuid: self.container,
            volume_uuid: self.volume,
        }
    }

    /// The name `diskutil` lists the volume under, when it lists one.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_ref().map(Text::as_str)
    }
}

/// How the workspace volume was resolved.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum TargetResolution {
    /// No enrollment and no volume carries the display label.
    #[cbor(n = 0)]
    Absent,
    /// The enrolled UUID pair is present.
    #[cbor(n = 1)]
    Enrolled(VolumeEvidence),
    /// No enrollment; exactly one volume carries the display label and
    /// the specification permits adoption.
    #[cbor(n = 2)]
    Adoptable(VolumeEvidence),
    /// Storage exists but cannot be positively identified as the
    /// workspace. Never planned against.
    #[cbor(n = 3)]
    Conflict(TargetConflict),
}

impl TargetResolution {
    /// The volume resolved, if one is positively identified.
    #[must_use]
    pub const fn volume(&self) -> Option<&VolumeEvidence> {
        match self {
            Self::Enrolled(volume) | Self::Adoptable(volume) => Some(volume),
            Self::Absent | Self::Conflict(_) => None,
        }
    }
}

/// Why the target could not be resolved. The display label a conflict is
/// about is the specification's, which the plan is committed to beside
/// this evidence.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum TargetConflict {
    /// The enrolled volume UUID is not listed.
    #[cbor(n = 0)]
    EnrolledVolumeMissing {
        #[cbor(n = 0)]
        container: ResourceUuid,
        #[cbor(n = 1)]
        volume: ResourceUuid,
    },
    /// The enrolled volume is listed in a different container.
    #[cbor(n = 1)]
    EnrolledVolumeMoved {
        #[cbor(n = 0)]
        expected_container: ResourceUuid,
        #[cbor(n = 1)]
        actual_container: ResourceUuid,
        #[cbor(n = 2)]
        volume: ResourceUuid,
    },
    /// More than one volume carries the display label: those of them that
    /// have an identity.
    #[cbor(n = 2)]
    DuplicateLabel {
        #[cbor(n = 0)]
        volumes: Vec<ResourceUuid>,
    },
    /// A volume carries the display label but the specification refuses
    /// adoption.
    #[cbor(n = 3)]
    UnenrolledLabel {
        #[cbor(n = 0)]
        volume: ResourceUuid,
    },
    /// A listed volume has no UUID or no container UUID, or reports the
    /// nil UUID for either.
    #[cbor(n = 4)]
    MalformedIdentity {
        #[cbor(n = 0)]
        device_identifier: Text,
    },
    /// The enrollment names storage that is not an APFS volume.
    #[cbor(n = 5)]
    EnrollmentNotApfs,
}

/// The container a workspace volume is created in when none exists: the
/// one that holds the volume with the `System` role.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct StartupContainer {
    #[cbor(n = 0)]
    pub container: ResourceUuid,
    /// The reference `diskutil apfs addVolume` takes.
    #[cbor(n = 1)]
    pub reference: Name,
}

/// `synthetic.conf` evidence.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum SyntheticEvidence {
    #[cbor(n = 0)]
    Present,
    #[cbor(n = 1)]
    Missing,
    #[cbor(n = 2)]
    Conflicting {
        #[cbor(n = 0)]
        line: Text,
    },
}

/// `fstab` evidence for the mount point.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum FstabEvidence {
    /// Names `volume`.
    #[cbor(n = 0)]
    Present {
        #[cbor(n = 0)]
        volume: ResourceUuid,
    },
    /// Names `volume` with a type or options that are not the managed
    /// entry's.
    #[cbor(n = 1)]
    OtherOptions {
        #[cbor(n = 0)]
        volume: ResourceUuid,
    },
    #[cbor(n = 2)]
    Missing,
    /// Names no volume by UUID.
    #[cbor(n = 3)]
    Conflicting {
        #[cbor(n = 0)]
        line: Text,
    },
}

impl FstabEvidence {
    /// The volume the entry names, under the managed options or any other.
    #[must_use]
    pub const fn names(&self) -> Option<ResourceUuid> {
        match self {
            Self::Present { volume } | Self::OtherOptions { volume } => Some(*volume),
            Self::Missing | Self::Conflicting { .. } => None,
        }
    }
}

/// What is mounted at the canonical mount point.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum MountEvidence {
    /// The synthetic directory does not exist yet.
    #[cbor(n = 0)]
    MountPointAbsent,
    #[cbor(n = 1)]
    Nothing,
    #[cbor(n = 2)]
    Volume {
        #[cbor(n = 0)]
        volume: ResourceUuid,
        #[cbor(n = 1)]
        container: Option<ResourceUuid>,
    },
    /// A filesystem that reports no volume identity.
    #[cbor(n = 3)]
    Unidentified,
}

impl MountEvidence {
    /// What `mounted` is as evidence. A filesystem that reports the nil
    /// UUID reports no identity.
    #[must_use]
    pub fn of(mounted: &MountedAt) -> Self {
        match *mounted {
            MountedAt::Nothing => Self::Nothing,
            MountedAt::Unidentified => Self::Unidentified,
            MountedAt::Volume {
                volume_uuid,
                container_uuid,
            } => ResourceUuid::new(volume_uuid).map_or(Self::Unidentified, |volume| Self::Volume {
                volume,
                container: container_uuid.and_then(|uuid| ResourceUuid::new(uuid).ok()),
            }),
        }
    }

    /// Whether `volume` is what is mounted.
    #[must_use]
    pub fn is(&self, volume: ResourceUuid) -> bool {
        matches!(self, Self::Volume { volume: mounted, .. } if *mounted == volume)
    }
}

/// The mounter's `LaunchDaemon` plist as installed, against the one this
/// build renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum PlistEvidence {
    /// The installed plist is the rendered one.
    #[cbor(n = 0)]
    Current,
    #[cbor(n = 1)]
    Absent,
    /// A plist is installed and is not the rendered one.
    #[cbor(n = 2)]
    Differs,
}

/// The boot mounter: its registration with launchd and its plist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct BootServiceEvidence {
    #[cbor(n = 0)]
    pub loaded: bool,
    #[cbor(n = 1)]
    pub plist: PlistEvidence,
}

impl BootServiceEvidence {
    /// Registered, from the plist this build renders.
    #[must_use]
    pub fn is_current(self) -> bool {
        self.loaded && self.plist == PlistEvidence::Current
    }

    /// Neither registered nor installed.
    #[must_use]
    pub fn is_absent(self) -> bool {
        !self.loaded && self.plist == PlistEvidence::Absent
    }
}

/// Canonical native evidence. A closed record: every fact a plan is derived
/// from is one of its fields, so every one is compared and committed to.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct MacOsEvidence {
    #[cbor(n = 0)]
    pub target: TargetResolution,
    #[cbor(n = 1)]
    pub enrollment: Option<StorageIdentity>,
    /// Where the volume will be created when absent.
    #[cbor(n = 2)]
    pub startup: Option<StartupContainer>,
    #[cbor(n = 3)]
    pub synthetic: SyntheticEvidence,
    #[cbor(n = 4)]
    pub fstab: FstabEvidence,
    #[cbor(n = 5)]
    pub mount: MountEvidence,
    /// Where the target volume is mounted under `/Volumes` by its label,
    /// when it is: the automount it is unmounted from before it is
    /// mounted at the mount point.
    #[cbor(n = 6)]
    pub automounted_at: Option<Target>,
    /// The mount root, observed without following a link.
    #[cbor(n = 7)]
    pub root: Node,
    #[cbor(n = 8)]
    pub ownership_enabled: Option<bool>,
    #[cbor(n = 9)]
    pub boot_service: BootServiceEvidence,
    #[cbor(n = 10)]
    pub owner: OwnerAccount,
    #[cbor(n = 11)]
    pub requested_mode: PermissionMode,
    #[cbor(n = 12)]
    pub mount_name: Name,
}

impl sesame_types::v1::exact::Payload for MacOsEvidence {
    type Storage = Vec<u8>;
}

impl MacOsEvidence {
    /// The volume this plan targets, if positively identified.
    #[must_use]
    pub const fn target_volume(&self) -> Option<&VolumeEvidence> {
        self.target.volume()
    }

    /// The identity of the targeted volume.
    #[must_use]
    pub fn identity(&self) -> Option<StorageIdentity> {
        self.target_volume().map(VolumeEvidence::identity)
    }

    /// The root the mount point has when it is as the specification asks.
    #[must_use]
    pub const fn requested_root(&self) -> Node {
        self.owner.directory(self.requested_mode)
    }
}

// ============================================================================
// Collection
// ============================================================================

/// A located volume's evidence; a volume without a UUID pair, or with the
/// nil UUID in it, has none (the caller reports it as malformed identity).
fn located(volume: &LocatedVolume) -> Option<VolumeEvidence> {
    Some(VolumeEvidence {
        container: ResourceUuid::new(volume.container.container_uuid?.0).ok()?,
        volume: ResourceUuid::new(volume.volume.volume_uuid?.0).ok()?,
        container_reference: Text::from(volume.container.container_reference.as_str()),
        device_identifier: Text::from(volume.volume.device_identifier.as_str()),
        name: volume.volume.name.as_deref().map(Text::from),
        encryption: encryption::classify(&volume.volume),
    })
}

fn malformed(volume: &LocatedVolume) -> TargetResolution {
    TargetResolution::Conflict(TargetConflict::MalformedIdentity {
        device_identifier: Text::from(volume.volume.device_identifier.as_str()),
    })
}

/// Resolve the target from the listing, the enrollment, and the
/// specification's conflict policy.
pub(super) fn resolve_target(
    listing: &DiskUtilApfsList,
    enrollment: Option<&EnrolledVolume>,
    spec: &WorkspaceStorageSpec,
) -> TargetResolution {
    if let Some(enrollment) = enrollment {
        // An enrollment of another kind of storage is never read as "no
        // enrollment": the host is enrolled, to something this backend
        // does not manage.
        let StorageIdentity::Apfs {
            container_uuid: enrolled_container,
            volume_uuid: enrolled_volume,
        } = enrollment.identity
        else {
            return TargetResolution::Conflict(TargetConflict::EnrollmentNotApfs);
        };
        return match apfs::volume_by_uuid(listing, *enrolled_volume.as_uuid()) {
            None => TargetResolution::Conflict(TargetConflict::EnrolledVolumeMissing {
                container: enrolled_container,
                volume: enrolled_volume,
            }),
            Some(found) => match located(&found) {
                None => malformed(&found),
                Some(volume) if volume.container != enrolled_container => {
                    TargetResolution::Conflict(TargetConflict::EnrolledVolumeMoved {
                        expected_container: enrolled_container,
                        actual_container: volume.container,
                        volume: volume.volume,
                    })
                }
                Some(volume) => TargetResolution::Enrolled(volume),
            },
        };
    }
    let named = apfs::volumes_named(listing, spec.volume_name.as_str());
    match named.as_slice() {
        [] => TargetResolution::Absent,
        [one] => match located(one) {
            None => malformed(one),
            // The backend refuses `PurgeAndRecreate` before it inspects
            // (`specification::existing_storage`); a caller of this
            // function alone gets the closed reading of it.
            Some(volume) => match spec.conflict_resolution {
                ConflictResolution::AdoptIfValid => TargetResolution::Adoptable(volume),
                ConflictResolution::Reject | ConflictResolution::PurgeAndRecreate => {
                    TargetResolution::Conflict(TargetConflict::UnenrolledLabel {
                        volume: volume.volume,
                    })
                }
            },
        },
        many => TargetResolution::Conflict(TargetConflict::DuplicateLabel {
            volumes: many
                .iter()
                .filter_map(|located| located.volume.volume_uuid)
                .filter_map(|uuid| ResourceUuid::new(uuid.0).ok())
                .collect(),
        }),
    }
}

/// The startup container of `listing`, when one is listed with an
/// identity.
///
/// # Errors
///
/// It is listed under the nil UUID, or under a reference that is no single
/// name: nothing can be created in a container that cannot be named.
pub(super) fn startup_container(
    listing: &DiskUtilApfsList,
) -> Result<Option<StartupContainer>, BackendError> {
    let Some(container) = apfs::startup_container(listing) else {
        return Ok(None);
    };
    let Some(uuid) = container.container_uuid else {
        return Ok(None);
    };
    Ok(Some(StartupContainer {
        container: condition::resource(uuid.0)?,
        reference: Name::new(container.container_reference.as_str()).map_err(|_| {
            BackendError::MalformedEvidence {
                tool: "diskutil",
                detail: "the startup container's reference is not one name".into(),
            }
        })?,
    }))
}

fn read_configuration(directory: &TrustedDirectory, name: &str) -> Result<String, BackendError> {
    let bytes = directory
        .read_file(name, MAX_CONFIGURATION_BYTES)
        .map_err(|error| BackendError::Inaccessible {
            subject: format!("{}/{name}", directory.path().display()),
            source: Box::new(error),
        })?
        .unwrap_or_default();
    String::from_utf8(bytes).map_err(|_| BackendError::MalformedEvidence {
        tool: "configuration",
        detail: format!("{name} is not UTF-8"),
    })
}

pub(super) fn inspect_synthetic(
    roots: &MacOsRoots,
    mount_name: &str,
) -> Result<SyntheticEvidence, BackendError> {
    let directory = roots.configuration()?;
    let contents = read_configuration(&directory, synthetic::SYNTHETIC_CONF)?;
    Ok(match synthetic::inspect(&contents, mount_name) {
        synthetic::SyntheticEntryState::Present => SyntheticEvidence::Present,
        synthetic::SyntheticEntryState::Missing => SyntheticEvidence::Missing,
        synthetic::SyntheticEntryState::Conflicting { line } => SyntheticEvidence::Conflicting {
            line: Text::from(line),
        },
    })
}

/// The `fstab` entry for `mount_point`, read against the volume `expected`
/// there. An entry naming another volume is `Present` with that volume; one
/// naming the nil UUID, or none, names no volume.
pub(super) fn inspect_fstab(
    roots: &MacOsRoots,
    mount_point: &str,
    expected: Option<ResourceUuid>,
) -> Result<FstabEvidence, BackendError> {
    let directory = roots.configuration()?;
    let contents = read_configuration(&directory, fstab::FSTAB)?;
    let expected_text = expected
        .map(|volume| volume.as_uuid().as_hyphenated().to_string())
        .unwrap_or_default();
    let conflicting = |line: String| FstabEvidence::Conflicting {
        line: Text::from(line),
    };
    Ok(
        match fstab::inspect(&contents, mount_point, &expected_text) {
            fstab::FstabEntryState::Correct { .. } => match expected {
                Some(volume) => FstabEvidence::Present { volume },
                None => FstabEvidence::Missing,
            },
            fstab::FstabEntryState::OtherOptions { line } => match expected {
                Some(volume) => FstabEvidence::OtherOptions { volume },
                None => conflicting(line),
            },
            fstab::FstabEntryState::WrongUuid { actual, line } => {
                match Uuid::parse_str(&actual).map(ResourceUuid::new) {
                    Ok(Ok(volume)) => FstabEvidence::Present { volume },
                    Ok(Err(_)) | Err(_) => conflicting(line),
                }
            }
            fstab::FstabEntryState::Conflicting { line } => conflicting(line),
            fstab::FstabEntryState::Missing => FstabEvidence::Missing,
        },
    )
}

pub(super) fn inspect_mount(
    native: &impl Native,
    mount_point: &Path,
    mount_name: &str,
) -> Result<MountEvidence, BackendError> {
    if !native.mount_point_exists(mount_name) {
        return Ok(MountEvidence::MountPointAbsent);
    }
    native
        .mounted_at(mount_point)
        .map(|mounted| MountEvidence::of(&mounted))
        .map_err(|error| BackendError::Inaccessible {
            subject: format!("mount at {}", mount_point.display()),
            source: Box::new(error),
        })
}

/// Where macOS automounts `volume` by its label, when it is mounted
/// there.
pub(super) fn inspect_automount(
    native: &impl Native,
    volume: &VolumeEvidence,
) -> Result<Option<Target>, BackendError> {
    super::mount::automount(volume.name(), *volume.volume.as_uuid(), |path| {
        native.mounted_at(path)
    })
    .map_err(|error| BackendError::Inaccessible {
        subject: "APFS automount".into(),
        source: Box::new(error),
    })?
    .as_deref()
    .map(condition::target)
    .transpose()
}

/// The file name of the mounter's plist inside the `LaunchDaemons`
/// directory.
pub(super) fn mounter_plist_name() -> Result<&'static str, BackendError> {
    Path::new(MACOS_MOUNTER_LAUNCHD_PLIST)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| BackendError::Inconsistent {
            detail: format!(
                "the mounter plist path {MACOS_MOUNTER_LAUNCHD_PLIST:?} has no file name"
            ),
        })
}

/// The plist this build installs for the mounter.
pub(super) fn rendered_mounter_plist() -> String {
    boot::mounter_plist(MOUNTER_LAUNCHD_LABEL, MACOS_MOUNTER_INSTALL_PATH)
}

pub(super) fn inspect_boot_service(
    native: &impl Native,
    roots: &MacOsRoots,
    label: &str,
) -> Result<BootServiceEvidence, BackendError> {
    let loaded = match native.service_registration(label) {
        Ok(ServiceRegistration::Loaded) => true,
        Ok(ServiceRegistration::Absent) => false,
        Err(error) => {
            return Err(BackendError::Inaccessible {
                subject: format!("launchd service {label}"),
                source: Box::new(error),
            });
        }
    };
    let name = mounter_plist_name()?;
    let directory = roots.launch_daemons()?;
    let installed = directory
        .read_file(name, MAX_CONFIGURATION_BYTES)
        .map_err(|error| BackendError::Inaccessible {
            subject: format!("{}/{name}", directory.path().display()),
            source: Box::new(error),
        })?;
    let plist = match installed {
        None => PlistEvidence::Absent,
        Some(bytes) if bytes == rendered_mounter_plist().as_bytes() => PlistEvidence::Current,
        Some(_) => PlistEvidence::Differs,
    };
    Ok(BootServiceEvidence { loaded, plist })
}

// ============================================================================
// Projection
// ============================================================================

const fn capabilities() -> WorkspaceStorageCapabilities {
    WorkspaceStorageCapabilities {
        global_mount: true,
        boot_mount: true,
        dedicated_encryption: false,
        platform_encryption: true,
        privilege_escalation: true,
    }
}

const fn conflict_diagnostic(conflict: &TargetConflict) -> StorageDiagnostic {
    match conflict {
        TargetConflict::EnrolledVolumeMissing { .. } => StorageDiagnostic::EnrolledVolumeMissing,
        TargetConflict::EnrolledVolumeMoved { .. } => StorageDiagnostic::EnrolledVolumeMoved,
        TargetConflict::DuplicateLabel { .. } => StorageDiagnostic::DuplicateLabel,
        TargetConflict::UnenrolledLabel { .. } => StorageDiagnostic::UnenrolledLabel,
        TargetConflict::MalformedIdentity { .. } => StorageDiagnostic::MalformedIdentity,
        TargetConflict::EnrollmentNotApfs => StorageDiagnostic::EnrollmentNotApfs,
    }
}

/// The target's availability and identity, its diagnostics appended to
/// `diagnostics`.
fn project_target(
    evidence: &MacOsEvidence,
    diagnostics: &mut Vec<StorageDiagnostic>,
) -> (StorageAvailability, StorageIdentityState) {
    match &evidence.target {
        TargetResolution::Absent => (StorageAvailability::Absent, StorageIdentityState::None),
        TargetResolution::Enrolled(volume) => (
            StorageAvailability::Available,
            StorageIdentityState::Known {
                identity: volume.identity(),
            },
        ),
        TargetResolution::Adoptable(volume) => {
            diagnostics.push(StorageDiagnostic::UnenrolledVolume {
                volume: volume.volume,
            });
            (StorageAvailability::Degraded, StorageIdentityState::Unknown)
        }
        TargetResolution::Conflict(conflict) => {
            diagnostics.push(conflict_diagnostic(conflict));
            let identity = match (conflict, &evidence.enrollment) {
                (
                    TargetConflict::EnrolledVolumeMoved {
                        actual_container,
                        volume,
                        ..
                    },
                    Some(StorageIdentity::Apfs {
                        container_uuid,
                        volume_uuid,
                    }),
                ) => StorageIdentityState::Mismatched {
                    expected: StorageIdentity::Apfs {
                        container_uuid: *container_uuid,
                        volume_uuid: *volume_uuid,
                    },
                    observed: StorageIdentity::Apfs {
                        container_uuid: *actual_container,
                        volume_uuid: *volume,
                    },
                },
                _ => StorageIdentityState::Unknown,
            };
            (StorageAvailability::Conflicting, identity)
        }
    }
}

/// What is mounted at `mount_point`, its diagnostics appended to
/// `diagnostics`.
fn project_mount(
    evidence: &MacOsEvidence,
    mount_point: &sesame_storage_types::v1::policy::WorkspaceMountPoint,
    diagnostics: &mut Vec<StorageDiagnostic>,
) -> Result<MountState, BackendError> {
    Ok(match (&evidence.mount, evidence.target_volume()) {
        (MountEvidence::MountPointAbsent, _) => MountState::MountPointAbsent,
        (MountEvidence::Nothing, _) => MountState::Unmounted,
        (MountEvidence::Volume { volume, .. }, Some(target)) if *volume == target.volume => {
            MountState::Mounted {
                path: mount_point.try_clone().map_err(BackendError::Reservation)?,
            }
        }
        (MountEvidence::Volume { volume, .. }, _) => {
            diagnostics.push(StorageDiagnostic::ForeignVolume { volume: *volume });
            MountState::OccupiedByOther
        }
        (MountEvidence::Unidentified, _) => {
            diagnostics.push(StorageDiagnostic::UnidentifiedMount);
            MountState::OccupiedByOther
        }
    })
}

/// The boot integration, its diagnostics appended to `diagnostics`.
fn project_boot(
    evidence: &MacOsEvidence,
    diagnostics: &mut Vec<StorageDiagnostic>,
) -> BootIntegrationState {
    let boot = match (&evidence.synthetic, &evidence.mount) {
        (SyntheticEvidence::Present, MountEvidence::MountPointAbsent) => {
            BootIntegrationState::RebootRequired
        }
        (SyntheticEvidence::Present, _)
            if evidence.boot_service.is_current()
                && matches!(evidence.fstab, FstabEvidence::Present { .. }) =>
        {
            BootIntegrationState::Installed
        }
        (SyntheticEvidence::Missing, _) if evidence.boot_service.is_absent() => {
            BootIntegrationState::Absent
        }
        _ => BootIntegrationState::Degraded,
    };
    if evidence.boot_service.plist == PlistEvidence::Differs {
        diagnostics.push(StorageDiagnostic::StalePlist);
    }
    boot
}

/// Project native evidence to portable state.
/// # Errors
/// The mounted path is not retained.
pub fn project(
    evidence: &MacOsEvidence,
    spec: &WorkspaceStorageSpec,
) -> Result<WorkspaceStorageState, BackendError> {
    let mut diagnostics = Vec::new();
    let (availability, identity) = project_target(evidence, &mut diagnostics);
    let mount = project_mount(evidence, &spec.mount_point, &mut diagnostics)?;

    let encryption = match evidence.target_volume().map(|volume| volume.encryption) {
        Some(VolumeEncryption::Encrypted) => EncryptionState::Encrypted,
        Some(VolumeEncryption::EncryptedLocked) => EncryptionState::EncryptedCredentialUnavailable,
        Some(VolumeEncryption::Unencrypted) => EncryptionState::Unencrypted,
        Some(VolumeEncryption::Unknown) | None => EncryptionState::Unknown,
    };

    let ownership = match (&evidence.root, &mount) {
        (Node::Directory { uid, gid, mode }, MountState::Mounted { .. }) => {
            evidence.owner.ownership(spec.root_mode, *uid, *gid, *mode)
        }
        _ => OwnershipState::Unknown,
    };

    let boot = project_boot(evidence, &mut diagnostics);

    if matches!(evidence.synthetic, SyntheticEvidence::Conflicting { .. }) {
        diagnostics.push(StorageDiagnostic::SyntheticConflict);
    }
    if matches!(evidence.fstab, FstabEvidence::Conflicting { .. }) {
        diagnostics.push(StorageDiagnostic::FstabConflict);
    }
    if encryption == EncryptionState::EncryptedCredentialUnavailable {
        diagnostics.push(StorageDiagnostic::LockedVolume);
    }

    let has_error = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity() == DiagnosticSeverity::Error);
    let health = match (availability, &mount, &ownership) {
        (StorageAvailability::Conflicting, _, _) => StorageHealth::Error,
        _ if has_error => StorageHealth::Error,
        (StorageAvailability::Available, MountState::Mounted { .. }, OwnershipState::Correct)
            if boot == BootIntegrationState::Installed =>
        {
            StorageHealth::Healthy
        }
        (StorageAvailability::Absent, _, _) => StorageHealth::Unknown,
        _ => StorageHealth::Warning,
    };
    let availability = match (availability, health) {
        (StorageAvailability::Available, StorageHealth::Warning) => StorageAvailability::Degraded,
        (availability, _) => availability,
    };

    Ok(WorkspaceStorageState {
        availability,
        identity,
        mount,
        encryption,
        ownership,
        boot,
        health,
        capabilities: capabilities(),
        diagnostics,
    })
}

/// Evidence the tests of this crate build on: a host on which nothing of
/// the workspace exists but what a test states.
#[cfg(test)]
pub(super) mod samples {
    use super::super::condition::literals::{CONTAINER, VOLUME, id, named};
    use super::{
        BootServiceEvidence, FstabEvidence, MacOsEvidence, MountEvidence, Node, OwnerAccount,
        PermissionMode, PlistEvidence, StartupContainer, SyntheticEvidence, TargetResolution, Text,
        VolumeEncryption, VolumeEvidence,
    };

    pub(crate) const NOT_INSTALLED: BootServiceEvidence = BootServiceEvidence {
        loaded: false,
        plist: PlistEvidence::Absent,
    };
    pub(crate) const CURRENT: BootServiceEvidence = BootServiceEvidence {
        loaded: true,
        plist: PlistEvidence::Current,
    };

    pub(crate) fn bits(mode: u32) -> PermissionMode {
        PermissionMode::new(mode).unwrap()
    }

    /// The workspace volume `disk3s7` of the startup container, unencrypted
    /// and named `Workspace`.
    pub(crate) fn volume() -> VolumeEvidence {
        VolumeEvidence {
            container: id(CONTAINER),
            volume: id(VOLUME),
            container_reference: Text::from("disk3"),
            device_identifier: Text::from("disk3s7"),
            name: Some(Text::from("Workspace")),
            encryption: VolumeEncryption::Unencrypted,
        }
    }

    /// A host with nothing of the workspace on it but `target`.
    pub(crate) fn host(target: TargetResolution) -> MacOsEvidence {
        MacOsEvidence {
            target,
            enrollment: None,
            startup: Some(StartupContainer {
                container: id(CONTAINER),
                reference: named("disk3"),
            }),
            synthetic: SyntheticEvidence::Missing,
            fstab: FstabEvidence::Missing,
            mount: MountEvidence::MountPointAbsent,
            automounted_at: None,
            root: Node::Absent,
            ownership_enabled: None,
            boot_service: NOT_INSTALLED,
            owner: OwnerAccount { uid: 501, gid: 20 },
            requested_mode: bits(0o755),
            mount_name: named("workspace"),
        }
    }

    /// A host on which the enrolled volume is fully established.
    pub(crate) fn established() -> MacOsEvidence {
        let volume = volume();
        let mut healthy = host(TargetResolution::Enrolled(volume.clone()));
        healthy.enrollment = Some(volume.identity());
        healthy.synthetic = SyntheticEvidence::Present;
        healthy.fstab = FstabEvidence::Present {
            volume: volume.volume,
        };
        healthy.mount = MountEvidence::Volume {
            volume: volume.volume,
            container: Some(volume.container),
        };
        healthy.root = healthy.requested_root();
        healthy.ownership_enabled = Some(true);
        healthy.boot_service = CURRENT;
        healthy
    }
}

#[cfg(test)]
mod tests {
    use super::super::condition::literals::{
        CONTAINER, CONTAINER_BYTES, VOLUME, VOLUME_BYTES, id, uuid,
    };
    use super::super::diskutil::DiskUuid;
    use super::samples::{established, host, volume};
    use super::*;
    use sesame_types::v1::exact::test_seams::{refuses, vector, wire_cases};

    const SINGLE: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-single-volume.plist");
    const DUPLICATE: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-duplicate-labels.plist");
    const WRONG_CONTAINER: &[u8] =
        include_bytes!("../../tests/v1/fixtures/apfs-wrong-container.plist");
    const EMPTY: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-empty.plist");
    const MISSING_VOLUME_UUID: &[u8] =
        include_bytes!("../../tests/v1/fixtures/apfs-missing-volume-uuid.plist");

    fn spec(conflict_resolution: ConflictResolution) -> WorkspaceStorageSpec {
        let mut spec = WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        );
        spec.conflict_resolution = conflict_resolution;
        spec
    }

    fn enrollment(container: &str, volume: &str) -> EnrolledVolume {
        EnrolledVolume {
            identity: StorageIdentity::apfs(uuid(container), uuid(volume)).unwrap(),
            label: "Workspace".into(),
            mount_point: Path::new("/workspace").to_path_buf(),
        }
    }

    #[test]
    fn an_enrollment_of_storage_that_is_not_apfs_is_a_conflict_not_an_absence() {
        let listing = DiskUtilApfsList::parse(SINGLE).unwrap();
        let mut enrolled = enrollment(CONTAINER, VOLUME);
        enrolled.identity = StorageIdentity::LinuxDedicated {
            backing: sesame_storage_types::v1::identity::BackingIdentity::Device {
                persistent_id: sesame_storage_types::v1::identity::DeviceIdentifier::new(
                    "wwn-0x5000c500a1b2c3d4",
                )
                .unwrap(),
                size_bytes: sesame_types::v1::exact::Positive::new(1 << 30).unwrap(),
            },
            luks_uuid: None,
            filesystem_uuid: id(VOLUME),
        };
        let target = resolve_target(
            &listing,
            Some(&enrolled),
            &spec(ConflictResolution::AdoptIfValid),
        );
        assert_eq!(
            target,
            TargetResolution::Conflict(TargetConflict::EnrollmentNotApfs)
        );
    }

    #[test]
    fn absent_when_nothing_is_listed() {
        let listing = DiskUtilApfsList::parse(EMPTY).unwrap();
        assert_eq!(
            resolve_target(&listing, None, &spec(ConflictResolution::Reject)),
            TargetResolution::Absent
        );
        assert_eq!(startup_container(&listing).unwrap(), None);
    }

    #[test]
    fn enrolled_pair_is_authoritative() {
        let listing = DiskUtilApfsList::parse(SINGLE).unwrap();
        let enrolled = enrollment(CONTAINER, VOLUME);
        assert!(matches!(
            resolve_target(&listing, Some(&enrolled), &spec(ConflictResolution::Reject)),
            TargetResolution::Enrolled(volume) if volume.volume == id(VOLUME)
        ));
    }

    #[test]
    fn enrolled_volume_missing_or_moved_is_a_conflict() {
        let listing = DiskUtilApfsList::parse(SINGLE).unwrap();
        let missing = enrollment(CONTAINER, "00000000-0000-4000-8000-000000000000");
        assert!(matches!(
            resolve_target(
                &listing,
                Some(&missing),
                &spec(ConflictResolution::AdoptIfValid)
            ),
            TargetResolution::Conflict(TargetConflict::EnrolledVolumeMissing { .. })
        ));
        let moved = enrollment("EE000000-0000-4000-8000-0000000000EE", VOLUME);
        assert!(matches!(
            resolve_target(
                &listing,
                Some(&moved),
                &spec(ConflictResolution::AdoptIfValid)
            ),
            TargetResolution::Conflict(TargetConflict::EnrolledVolumeMoved { .. })
        ));
    }

    #[test]
    fn unenrolled_label_adopts_only_when_permitted() {
        let listing = DiskUtilApfsList::parse(SINGLE).unwrap();
        assert_eq!(
            resolve_target(&listing, None, &spec(ConflictResolution::Reject)),
            TargetResolution::Conflict(TargetConflict::UnenrolledLabel { volume: id(VOLUME) })
        );
        assert!(matches!(
            resolve_target(&listing, None, &spec(ConflictResolution::AdoptIfValid)),
            TargetResolution::Adoptable(_)
        ));
    }

    #[test]
    fn duplicate_labels_never_adopt() {
        let listing = DiskUtilApfsList::parse(DUPLICATE).unwrap();
        assert!(matches!(
            resolve_target(&listing, None, &spec(ConflictResolution::AdoptIfValid)),
            TargetResolution::Conflict(TargetConflict::DuplicateLabel { ref volumes }) if volumes.len() == 2
        ));
    }

    #[test]
    fn label_in_other_container_is_adoptable_only_without_enrollment() {
        let listing = DiskUtilApfsList::parse(WRONG_CONTAINER).unwrap();
        assert!(matches!(
            resolve_target(&listing, None, &spec(ConflictResolution::AdoptIfValid)),
            TargetResolution::Adoptable(volume) if volume.container != id(CONTAINER)
        ));
    }

    #[test]
    fn malformed_identity_is_a_conflict_not_a_default() {
        let listing = DiskUtilApfsList::parse(MISSING_VOLUME_UUID).unwrap();
        assert!(matches!(
            resolve_target(&listing, None, &spec(ConflictResolution::AdoptIfValid)),
            TargetResolution::Conflict(TargetConflict::MalformedIdentity { .. })
        ));
    }

    /// The nil UUID identifies nothing wherever it is observed: a listed
    /// volume that reports it has no identity, enrolled or not, a startup
    /// container that reports it is malformed evidence, and a mount that
    /// reports it is of no identified volume.
    #[test]
    fn a_nil_identity_is_never_evidence_of_a_volume() {
        let malformed = TargetResolution::Conflict(TargetConflict::MalformedIdentity {
            device_identifier: Text::from("disk3s7"),
        });

        let mut nil_container = DiskUtilApfsList::parse(SINGLE).unwrap();
        for container in &mut nil_container.containers {
            container.container_uuid = Some(DiskUuid(Uuid::nil()));
        }
        assert_eq!(
            resolve_target(
                &nil_container,
                None,
                &spec(ConflictResolution::AdoptIfValid)
            ),
            malformed
        );
        assert_eq!(
            resolve_target(
                &nil_container,
                Some(&enrollment(CONTAINER, VOLUME)),
                &spec(ConflictResolution::Reject)
            ),
            malformed
        );
        assert!(matches!(
            startup_container(&nil_container),
            Err(BackendError::MalformedEvidence {
                tool: "diskutil",
                ..
            })
        ));

        let mut nil_volume = DiskUtilApfsList::parse(SINGLE).unwrap();
        for container in &mut nil_volume.containers {
            for volume in &mut container.volumes {
                if volume.name.as_deref() == Some("Workspace") {
                    volume.volume_uuid = Some(DiskUuid(Uuid::nil()));
                }
            }
        }
        assert_eq!(
            resolve_target(&nil_volume, None, &spec(ConflictResolution::AdoptIfValid)),
            malformed
        );

        assert_eq!(
            MountEvidence::of(&MountedAt::Volume {
                volume_uuid: Uuid::nil(),
                container_uuid: Some(uuid(CONTAINER)),
            }),
            MountEvidence::Unidentified
        );
        assert_eq!(
            MountEvidence::of(&MountedAt::Volume {
                volume_uuid: uuid(VOLUME),
                container_uuid: Some(Uuid::nil()),
            }),
            MountEvidence::Volume {
                volume: id(VOLUME),
                container: None,
            }
        );
    }

    #[test]
    fn the_startup_container_is_the_one_a_volume_is_created_in() {
        let listing = DiskUtilApfsList::parse(SINGLE).unwrap();
        let startup = startup_container(&listing).unwrap().unwrap();
        assert_eq!(startup.container, id(CONTAINER));
        assert_eq!(startup.reference.as_str(), "disk3");
    }

    /// `[1, {volume}]`: the workspace volume, enrolled.
    fn enrolled_bytes() -> Vec<u8> {
        [
            &b"\x82\x01\xa6\x00"[..],
            CONTAINER_BYTES,
            b"\x01",
            VOLUME_BYTES,
            b"\x02\x45disk3\x03\x47disk3s7\x04\x49Workspace\x05\x02",
        ]
        .concat()
    }

    /// The evidence of a host with nothing of the workspace on it, as a
    /// plan is committed to it: ten of its thirteen facts, the three that
    /// are absent (enrollment, automount, ownership) omitted.
    fn bare_host_bytes() -> Vec<u8> {
        [
            &b"\xaa\x00\x00\x02\xa2\x00"[..],
            CONTAINER_BYTES,
            b"\x01\x45disk3",
            b"\x03\x01\x04\x02\x05\x00\x07\x00",
            b"\x09\xa2\x00\xf4\x01\x01",
            b"\x0a\xa2\x00\x19\x01\xf5\x01\x14",
            b"\x0b\x19\x01\xed",
            b"\x0c\x49workspace",
        ]
        .concat()
    }

    #[test]
    fn evidence_is_committed_to_as_every_fact_a_plan_is_derived_from() {
        vector(&host(TargetResolution::Absent), &bare_host_bytes());
        vector(&TargetResolution::Enrolled(volume()), &enrolled_bytes());

        // The established host, automounted as well, states all thirteen.
        let established_bytes = [
            &b"\xad\x00"[..],
            &enrolled_bytes(),
            // The enrollment: `[0, {0: container, 1: volume}]`.
            b"\x01\x82\x00\xa2\x00",
            CONTAINER_BYTES,
            b"\x01",
            VOLUME_BYTES,
            b"\x02\xa2\x00",
            CONTAINER_BYTES,
            b"\x01\x45disk3",
            // Synthetic entry present; fstab `[0, {0: volume}]`.
            b"\x03\x00\x04\x82\x00\xa1\x00",
            VOLUME_BYTES,
            // Mounted: `[2, {0: volume, 1: container}]`.
            b"\x05\x82\x02\xa2\x00",
            VOLUME_BYTES,
            b"\x01",
            CONTAINER_BYTES,
            b"\x06\x52/Volumes/Workspace",
            // Root: `[1, {0: 501, 1: 20, 2: 0o755}]`.
            b"\x07\x82\x01\xa3\x00\x19\x01\xf5\x01\x14\x02\x19\x01\xed",
            b"\x08\xf5",
            b"\x09\xa2\x00\xf5\x01\x00",
            b"\x0a\xa2\x00\x19\x01\xf5\x01\x14",
            b"\x0b\x19\x01\xed",
            b"\x0c\x49workspace",
        ]
        .concat();
        let mut automounted = established();
        automounted.automounted_at =
            Some(condition::target(Path::new("/Volumes/Workspace")).unwrap());
        vector(&automounted, &established_bytes);

        // A fourteenth fact, evidence without its mount name, a nil
        // container, and a mode past the permission bits.
        let bare = bare_host_bytes();
        refuses::<MacOsEvidence>(&[&[0xab][..], &bare[1..], &[0x0d, 0x00]].concat());
        refuses::<MacOsEvidence>(&[&[0xa9][..], &bare[1..bare.len() - 11]].concat());
        refuses::<MacOsEvidence>(
            &[
                &b"\xaa\x00\x00\x02\xa2\x00\x50"[..],
                &[0; 16],
                &bare[6 + CONTAINER_BYTES.len()..],
            ]
            .concat(),
        );
        refuses::<MacOsEvidence>(
            &[
                &bare[..bare.len() - 15],
                b"\x0b\x19\x10\x00\x0c\x49workspace",
            ]
            .concat(),
        );
    }

    #[test]
    fn every_observation_is_recorded_under_its_number() {
        wire_cases(&[
            (&[0x00][..], PlistEvidence::Current),
            (&[0x01][..], PlistEvidence::Absent),
            (&[0x02][..], PlistEvidence::Differs),
        ]);
        wire_cases(&[
            (&[0x00][..], SyntheticEvidence::Present),
            (&[0x01][..], SyntheticEvidence::Missing),
            (
                &b"\x82\x02\xa1\x00\x47private"[..],
                SyntheticEvidence::Conflicting {
                    line: Text::from("private"),
                },
            ),
        ]);
        let present = [&b"\x82\x00\xa1\x00"[..], VOLUME_BYTES].concat();
        let other = [&b"\x82\x01\xa1\x00"[..], VOLUME_BYTES].concat();
        wire_cases(&[
            (&present[..], FstabEvidence::Present { volume: id(VOLUME) }),
            (
                &other[..],
                FstabEvidence::OtherOptions { volume: id(VOLUME) },
            ),
            (&[0x02][..], FstabEvidence::Missing),
            (
                &b"\x82\x03\xa1\x00\x47private"[..],
                FstabEvidence::Conflicting {
                    line: Text::from("private"),
                },
            ),
        ]);
        let foreign = [&b"\x82\x02\xa1\x00"[..], VOLUME_BYTES].concat();
        wire_cases(&[
            (&[0x00][..], MountEvidence::MountPointAbsent),
            (&[0x01][..], MountEvidence::Nothing),
            (
                &foreign[..],
                MountEvidence::Volume {
                    volume: id(VOLUME),
                    container: None,
                },
            ),
            (&[0x03][..], MountEvidence::Unidentified),
        ]);
        let missing = [
            &b"\x82\x00\xa2\x00"[..],
            CONTAINER_BYTES,
            b"\x01",
            VOLUME_BYTES,
        ]
        .concat();
        let moved = [
            &b"\x82\x01\xa3\x00"[..],
            CONTAINER_BYTES,
            b"\x01",
            VOLUME_BYTES,
            b"\x02",
            VOLUME_BYTES,
        ]
        .concat();
        let duplicate = [&b"\x82\x02\xa1\x00\x82"[..], VOLUME_BYTES, CONTAINER_BYTES].concat();
        let unenrolled = [&b"\x82\x03\xa1\x00"[..], VOLUME_BYTES].concat();
        wire_cases(&[
            (
                &missing[..],
                TargetConflict::EnrolledVolumeMissing {
                    container: id(CONTAINER),
                    volume: id(VOLUME),
                },
            ),
            (
                &moved[..],
                TargetConflict::EnrolledVolumeMoved {
                    expected_container: id(CONTAINER),
                    actual_container: id(VOLUME),
                    volume: id(VOLUME),
                },
            ),
            (
                &duplicate[..],
                TargetConflict::DuplicateLabel {
                    volumes: vec![id(VOLUME), id(CONTAINER)],
                },
            ),
            (
                &unenrolled[..],
                TargetConflict::UnenrolledLabel { volume: id(VOLUME) },
            ),
            (
                &b"\x82\x04\xa1\x00\x47disk3s7"[..],
                TargetConflict::MalformedIdentity {
                    device_identifier: Text::from("disk3s7"),
                },
            ),
            (&[0x05][..], TargetConflict::EnrollmentNotApfs),
        ]);
    }

    fn mounted(target: TargetResolution, mount: MountEvidence) -> MacOsEvidence {
        MacOsEvidence {
            target,
            mount,
            ..established()
        }
    }

    #[test]
    fn healthy_projection_requires_every_component() {
        let state = project(&established(), &spec(ConflictResolution::Reject)).unwrap();
        assert_eq!(state.health, StorageHealth::Healthy);
        assert_eq!(
            state.identity,
            StorageIdentityState::Known {
                identity: enrollment(CONTAINER, VOLUME).identity
            }
        );
        assert_eq!(state.availability, StorageAvailability::Available);
        assert_eq!(state.boot, BootIntegrationState::Installed);
        assert_eq!(state.ownership, OwnershipState::Correct);
    }

    #[test]
    fn projection_retains_both_apfs_identities_without_configuration_contents() {
        let enrolled = enrollment(CONTAINER, VOLUME);
        let elsewhere = ResourceUuid::new(Uuid::from_u128(9)).unwrap();
        let mut observed = mounted(
            TargetResolution::Conflict(TargetConflict::EnrolledVolumeMoved {
                expected_container: id(CONTAINER),
                actual_container: elsewhere,
                volume: id(VOLUME),
            }),
            MountEvidence::Unidentified,
        );
        observed.synthetic = SyntheticEvidence::Conflicting {
            line: Text::from("private"),
        };
        observed.fstab = FstabEvidence::Conflicting {
            line: Text::from("private"),
        };
        let state = project(&observed, &spec(ConflictResolution::Reject)).unwrap();
        assert_eq!(
            state.identity,
            StorageIdentityState::Mismatched {
                expected: enrolled.identity,
                observed: StorageIdentity::Apfs {
                    container_uuid: elsewhere,
                    volume_uuid: id(VOLUME),
                },
            }
        );
        assert_eq!(
            state.diagnostics,
            [
                StorageDiagnostic::EnrolledVolumeMoved,
                StorageDiagnostic::UnidentifiedMount,
                StorageDiagnostic::SyntheticConflict,
                StorageDiagnostic::FstabConflict,
            ]
        );
        assert!(!format!("{state:?}").contains("private"));
    }

    #[test]
    fn foreign_volume_at_mount_point_is_occupied_and_error() {
        let state = project(
            &mounted(
                TargetResolution::Enrolled(volume()),
                MountEvidence::Volume {
                    volume: ResourceUuid::new(Uuid::from_u128(1)).unwrap(),
                    container: None,
                },
            ),
            &spec(ConflictResolution::Reject),
        )
        .unwrap();
        assert_eq!(state.mount, MountState::OccupiedByOther);
        assert_eq!(state.health, StorageHealth::Error);
        assert!(
            state
                .diagnostics
                .iter()
                .any(|d| d.code() == "macos.mount.foreign_volume")
        );
    }

    #[test]
    fn conflict_projects_conflicting_with_error_diagnostic() {
        let state = project(
            &mounted(
                TargetResolution::Conflict(TargetConflict::DuplicateLabel {
                    volumes: vec![id(VOLUME)],
                }),
                MountEvidence::Nothing,
            ),
            &spec(ConflictResolution::Reject),
        )
        .unwrap();
        assert_eq!(state.availability, StorageAvailability::Conflicting);
        assert_eq!(state.health, StorageHealth::Error);
        assert!(
            state
                .diagnostics
                .iter()
                .any(|d| d.code() == "macos.apfs.duplicate_label")
        );
    }

    #[test]
    fn locked_volume_is_credential_unavailable() {
        let mut locked = volume();
        locked.encryption = VolumeEncryption::EncryptedLocked;
        let state = project(
            &mounted(TargetResolution::Enrolled(locked), MountEvidence::Nothing),
            &spec(ConflictResolution::Reject),
        )
        .unwrap();
        assert_eq!(
            state.encryption,
            EncryptionState::EncryptedCredentialUnavailable
        );
        assert_eq!(state.health, StorageHealth::Error);
    }

    #[test]
    fn synthetic_present_without_directory_is_reboot_required() {
        let state = project(
            &mounted(
                TargetResolution::Enrolled(volume()),
                MountEvidence::MountPointAbsent,
            ),
            &spec(ConflictResolution::Reject),
        )
        .unwrap();
        assert_eq!(state.boot, BootIntegrationState::RebootRequired);
        assert_eq!(state.mount, MountState::MountPointAbsent);
    }
}
