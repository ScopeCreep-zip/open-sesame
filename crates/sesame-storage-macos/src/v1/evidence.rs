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

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sesame_platform_unix::v1::custody::TrustedDirectory;
use sesame_storage_backend::v1::BackendError;
use sesame_storage_backend::v1::enrollment::EnrolledVolume;
use sesame_storage_backend::v1::specification::OwnerAccount;
use sesame_storage_types::v1::diagnostic::{DiagnosticSeverity, StorageDiagnostic};
use sesame_storage_types::v1::identity::{NilResourceUuid, ResourceUuid, StorageIdentity};
use sesame_storage_types::v1::policy::{ConflictResolution, WorkspaceStorageSpec};
use sesame_storage_types::v1::state::{
    BootIntegrationState, EncryptionState, MountState, OwnershipState, StorageAvailability,
    StorageHealth, StorageIdentityState, WorkspaceStorageCapabilities, WorkspaceStorageState,
};
use sesame_types::v1::{
    MACOS_MOUNTER_INSTALL_PATH, MACOS_MOUNTER_LAUNCHD_PLIST, MOUNTER_LAUNCHD_LABEL,
};
use uuid::Uuid;

use super::apfs::{self, LocatedVolume};
use super::backend::MacOsRoots;
use super::boot::{self, ServiceRegistration};
use super::diskutil::DiskUtilApfsList;
use super::encryption::{self, VolumeEncryption};
use super::mount::MountedAt;
use super::native::Native;
use super::{fstab, synthetic};

/// Largest system configuration file read.
pub const MAX_CONFIGURATION_BYTES: u64 = 1024 * 1024;

/// One listed APFS volume with typed identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeEvidence {
    pub container: Uuid,
    pub volume: Uuid,
    pub container_reference: String,
    pub device_identifier: String,
    pub name: Option<String>,
    pub encryption: VolumeEncryptionEvidence,
}

/// Per-volume encryption evidence (serializable mirror of the platform
/// classification).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VolumeEncryptionEvidence {
    Encrypted,
    EncryptedLocked,
    Unencrypted,
    Unknown,
}

impl From<VolumeEncryption> for VolumeEncryptionEvidence {
    fn from(value: VolumeEncryption) -> Self {
        match value {
            VolumeEncryption::Encrypted => Self::Encrypted,
            VolumeEncryption::EncryptedLocked => Self::EncryptedLocked,
            VolumeEncryption::Unencrypted => Self::Unencrypted,
            VolumeEncryption::Unknown => Self::Unknown,
        }
    }
}

/// How the workspace volume was resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TargetResolution {
    /// No enrollment and no volume carries the display label.
    Absent,
    /// The enrolled UUID pair is present.
    Enrolled(VolumeEvidence),
    /// No enrollment; exactly one volume carries the display label and
    /// the specification permits adoption.
    Adoptable(VolumeEvidence),
    /// Storage exists but cannot be positively identified as the
    /// workspace. Never planned against.
    Conflict(TargetConflict),
}

/// Why the target could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TargetConflict {
    /// The enrolled volume UUID is not listed.
    EnrolledVolumeMissing { container: Uuid, volume: Uuid },
    /// The enrolled volume is listed in a different container.
    EnrolledVolumeMoved {
        expected_container: Uuid,
        actual_container: Uuid,
        volume: Uuid,
    },
    /// More than one volume carries the display label.
    DuplicateLabel { name: String, volumes: Vec<Uuid> },
    /// A volume carries the display label but the specification refuses
    /// adoption.
    UnenrolledLabel { name: String, volume: Uuid },
    /// A listed volume has no UUID or no container UUID.
    MalformedIdentity { device_identifier: String },
    /// The enrollment names storage that is not an APFS volume.
    EnrollmentNotApfs,
}

/// `synthetic.conf` evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SyntheticEvidence {
    Present,
    Missing,
    Conflicting { line: String },
}

/// `fstab` evidence for the mount point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FstabEvidence {
    /// Names `volume`.
    Present {
        volume: Uuid,
    },
    /// Names `volume` with a type or options that are not the managed
    /// entry's.
    OtherOptions {
        volume: Uuid,
    },
    Missing,
    /// Is not UUID-based.
    Conflicting {
        line: String,
    },
}

/// What is mounted at the canonical mount point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MountEvidence {
    /// The synthetic directory does not exist yet.
    MountPointAbsent,
    Nothing,
    Volume {
        volume: Uuid,
        container: Option<Uuid>,
    },
    Unidentified,
}

/// Owner and mode of the mount root, observed without following links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RootNode {
    Absent,
    Directory { uid: u32, gid: u32, mode: u32 },
    Other { file_type: String },
}

/// The mounter's `LaunchDaemon` plist as installed, against the one this
/// build renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlistEvidence {
    /// The installed plist is the rendered one.
    Current,
    Absent,
    /// A plist is installed and is not the rendered one.
    Differs,
}

/// The boot mounter: its registration with launchd and its plist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootServiceEvidence {
    pub loaded: bool,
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

/// Canonical native evidence. Serialized (canonically) for the
/// evidence digest, so every field is deterministic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacOsEvidence {
    pub target: TargetResolution,
    pub enrollment: Option<StorageIdentity>,
    /// Container the volume will be created in when absent.
    pub startup_container: Option<Uuid>,
    pub startup_container_reference: Option<String>,
    pub synthetic: SyntheticEvidence,
    pub fstab: FstabEvidence,
    pub mount: MountEvidence,
    /// Where the target volume is mounted under `/Volumes` by its label,
    /// when it is: the automount it is unmounted from before it is
    /// mounted at the mount point.
    pub automounted_at: Option<PathBuf>,
    pub root: RootNode,
    pub ownership_enabled: Option<bool>,
    pub boot_service: BootServiceEvidence,
    pub owner: OwnerAccount,
    pub requested_mode: u32,
    pub mount_name: String,
}

impl sesame_types::v1::exact::Payload for MacOsEvidence {
    type Storage = Vec<u8>;
}

impl MacOsEvidence {
    /// The volume this plan targets, if positively identified.
    #[must_use]
    pub fn target_volume(&self) -> Option<&VolumeEvidence> {
        match &self.target {
            TargetResolution::Enrolled(volume) | TargetResolution::Adoptable(volume) => {
                Some(volume)
            }
            TargetResolution::Absent | TargetResolution::Conflict(_) => None,
        }
    }

    /// The identity of the targeted volume.
    /// # Errors
    /// Rejects placeholder UUIDs rather than reporting them as missing identity.
    pub fn identity(&self) -> Result<Option<StorageIdentity>, BackendError> {
        self.target_volume()
            .map(|volume| {
                StorageIdentity::apfs(volume.container, volume.volume).map_err(malformed_identity)
            })
            .transpose()
    }
}

// ============================================================================
// Collection
// ============================================================================

/// A located volume's evidence; a volume without a UUID pair has none (the
/// caller reports it as malformed identity).
fn located(volume: &LocatedVolume) -> Option<VolumeEvidence> {
    Some(VolumeEvidence {
        container: volume.container.container_uuid?.0,
        volume: volume.volume.volume_uuid?.0,
        container_reference: volume.container.container_reference.clone(),
        device_identifier: volume.volume.device_identifier.clone(),
        name: volume.volume.name.clone(),
        encryption: encryption::classify(&volume.volume).into(),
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
            container_uuid,
            volume_uuid,
        } = &enrollment.identity
        else {
            return TargetResolution::Conflict(TargetConflict::EnrollmentNotApfs);
        };
        let (enrolled_container, enrolled_volume) =
            (*container_uuid.as_uuid(), *volume_uuid.as_uuid());
        return match apfs::volume_by_uuid(listing, enrolled_volume) {
            None => TargetResolution::Conflict(TargetConflict::EnrolledVolumeMissing {
                container: enrolled_container,
                volume: enrolled_volume,
            }),
            Some(found) => match located(&found) {
                None => TargetResolution::Conflict(TargetConflict::MalformedIdentity {
                    device_identifier: found.volume.device_identifier,
                }),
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
            None => TargetResolution::Conflict(TargetConflict::MalformedIdentity {
                device_identifier: one.volume.device_identifier.clone(),
            }),
            // The backend refuses `PurgeAndRecreate` before it inspects
            // (`specification::existing_storage`); a caller of this
            // function alone gets the closed reading of it.
            Some(volume) => match spec.conflict_resolution {
                ConflictResolution::AdoptIfValid => TargetResolution::Adoptable(volume),
                ConflictResolution::Reject | ConflictResolution::PurgeAndRecreate => {
                    TargetResolution::Conflict(TargetConflict::UnenrolledLabel {
                        name: spec.volume_name.as_str().to_owned(),
                        volume: volume.volume,
                    })
                }
            },
        },
        many => TargetResolution::Conflict(TargetConflict::DuplicateLabel {
            name: spec.volume_name.as_str().to_owned(),
            volumes: many
                .iter()
                .filter_map(|located| located.volume.volume_uuid.map(|uuid| uuid.0))
                .collect(),
        }),
    }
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
        synthetic::SyntheticEntryState::Conflicting { line } => {
            SyntheticEvidence::Conflicting { line }
        }
    })
}

pub(super) fn inspect_fstab(
    roots: &MacOsRoots,
    mount_point: &Path,
    expected: Option<Uuid>,
) -> Result<FstabEvidence, BackendError> {
    let directory = roots.configuration()?;
    let contents = read_configuration(&directory, fstab::FSTAB)?;
    let mount_point = mount_point
        .to_str()
        .ok_or_else(|| BackendError::Inconsistent {
            detail: "mount point is not UTF-8".into(),
        })?;
    let expected_text = expected
        .map(|uuid| uuid.as_hyphenated().to_string())
        .unwrap_or_default();
    Ok(
        match fstab::inspect(&contents, mount_point, &expected_text) {
            fstab::FstabEntryState::Correct { .. } => match expected {
                Some(volume) => FstabEvidence::Present { volume },
                None => FstabEvidence::Missing,
            },
            fstab::FstabEntryState::OtherOptions { line } => match expected {
                Some(volume) => FstabEvidence::OtherOptions { volume },
                None => FstabEvidence::Conflicting { line },
            },
            fstab::FstabEntryState::WrongUuid { actual, line } => match Uuid::parse_str(&actual) {
                Ok(volume) => FstabEvidence::Present { volume },
                Err(_) => FstabEvidence::Conflicting { line },
            },
            fstab::FstabEntryState::Conflicting { line } => FstabEvidence::Conflicting { line },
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
    match native.mounted_at(mount_point) {
        Ok(MountedAt::Nothing) => Ok(MountEvidence::Nothing),
        Ok(MountedAt::Unidentified) => Ok(MountEvidence::Unidentified),
        Ok(MountedAt::Volume {
            volume_uuid,
            container_uuid,
        }) => Ok(MountEvidence::Volume {
            volume: volume_uuid,
            container: container_uuid,
        }),
        Err(error) => Err(BackendError::Inaccessible {
            subject: format!("mount at {}", mount_point.display()),
            source: Box::new(error),
        }),
    }
}

/// Where macOS automounts `volume` by its label, when it is mounted
/// there.
pub(super) fn inspect_automount(
    native: &impl Native,
    volume: &VolumeEvidence,
) -> Result<Option<PathBuf>, BackendError> {
    super::mount::automount(volume.name.as_deref(), volume.volume, |path| {
        native.mounted_at(path)
    })
    .map_err(|error| BackendError::Inaccessible {
        subject: "APFS automount".into(),
        source: Box::new(error),
    })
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

fn malformed_identity(_: NilResourceUuid) -> BackendError {
    BackendError::MalformedEvidence {
        tool: "diskutil",
        detail: "nil APFS container or volume UUID".into(),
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
) -> Result<(StorageAvailability, StorageIdentityState), BackendError> {
    Ok(match &evidence.target {
        TargetResolution::Absent => (StorageAvailability::Absent, StorageIdentityState::None),
        TargetResolution::Enrolled(volume) => (
            StorageAvailability::Available,
            StorageIdentityState::Known {
                identity: StorageIdentity::apfs(volume.container, volume.volume)
                    .map_err(malformed_identity)?,
            },
        ),
        TargetResolution::Adoptable(volume) => {
            diagnostics.push(StorageDiagnostic::UnenrolledVolume {
                volume: ResourceUuid::new(volume.volume).map_err(malformed_identity)?,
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
                    observed: StorageIdentity::apfs(*actual_container, *volume)
                        .map_err(malformed_identity)?,
                },
                _ => StorageIdentityState::Unknown,
            };
            (StorageAvailability::Conflicting, identity)
        }
    })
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
                path: mount_point.try_into().map_err(BackendError::Reservation)?,
            }
        }
        (MountEvidence::Volume { volume, .. }, _) => {
            diagnostics.push(match ResourceUuid::new(*volume) {
                Ok(volume) => StorageDiagnostic::ForeignVolume { volume },
                Err(_) => StorageDiagnostic::UnidentifiedMount,
            });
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
/// Rejects malformed native identifiers and directory mode bits.
pub fn project(
    evidence: &MacOsEvidence,
    spec: &WorkspaceStorageSpec,
) -> Result<WorkspaceStorageState, BackendError> {
    let mut diagnostics = Vec::new();
    let (availability, identity) = project_target(evidence, &mut diagnostics)?;
    let mount = project_mount(evidence, &spec.mount_point, &mut diagnostics)?;

    let encryption = match evidence.target_volume().map(|volume| volume.encryption) {
        Some(VolumeEncryptionEvidence::Encrypted) => EncryptionState::Encrypted,
        Some(VolumeEncryptionEvidence::EncryptedLocked) => {
            EncryptionState::EncryptedCredentialUnavailable
        }
        Some(VolumeEncryptionEvidence::Unencrypted) => EncryptionState::Unencrypted,
        Some(VolumeEncryptionEvidence::Unknown) | None => EncryptionState::Unknown,
    };

    let ownership = match (&evidence.root, &mount) {
        (RootNode::Directory { uid, gid, mode }, MountState::Mounted { .. }) => evidence
            .owner
            .ownership(spec.root_mode, *uid, *gid, *mode)?,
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

#[cfg(test)]
mod tests {
    use super::*;

    const SINGLE: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-single-volume.plist");
    const DUPLICATE: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-duplicate-labels.plist");
    const WRONG_CONTAINER: &[u8] =
        include_bytes!("../../tests/v1/fixtures/apfs-wrong-container.plist");
    const EMPTY: &[u8] = include_bytes!("../../tests/v1/fixtures/apfs-empty.plist");
    const MISSING_VOLUME_UUID: &[u8] =
        include_bytes!("../../tests/v1/fixtures/apfs-missing-volume-uuid.plist");

    const STARTUP_CONTAINER: &str = "C621463F-3A0E-4B83-B07C-3E3F1A12B7D9";
    const WORKSPACE_VOLUME: &str = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890";

    fn uuid(text: &str) -> Uuid {
        Uuid::parse_str(text).unwrap()
    }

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
        let mut enrolled = enrollment(STARTUP_CONTAINER, WORKSPACE_VOLUME);
        enrolled.identity = StorageIdentity::LinuxDedicated {
            backing: sesame_storage_types::v1::identity::BackingIdentity::Device {
                persistent_id: sesame_storage_types::v1::identity::DeviceIdentifier::new(
                    "wwn-0x5000c500a1b2c3d4",
                )
                .unwrap(),
                size_bytes: std::num::NonZeroU64::new(1 << 30).unwrap(),
            },
            luks_uuid: None,
            filesystem_uuid: sesame_storage_types::v1::identity::ResourceUuid::new(uuid(
                WORKSPACE_VOLUME,
            ))
            .unwrap(),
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
    }

    #[test]
    fn enrolled_pair_is_authoritative() {
        let listing = DiskUtilApfsList::parse(SINGLE).unwrap();
        let enrolled = enrollment(STARTUP_CONTAINER, WORKSPACE_VOLUME);
        assert!(matches!(
            resolve_target(&listing, Some(&enrolled), &spec(ConflictResolution::Reject)),
            TargetResolution::Enrolled(volume) if volume.volume == uuid(WORKSPACE_VOLUME)
        ));
    }

    #[test]
    fn enrolled_volume_missing_or_moved_is_a_conflict() {
        let listing = DiskUtilApfsList::parse(SINGLE).unwrap();
        let missing = enrollment(STARTUP_CONTAINER, "00000000-0000-4000-8000-000000000000");
        assert!(matches!(
            resolve_target(
                &listing,
                Some(&missing),
                &spec(ConflictResolution::AdoptIfValid)
            ),
            TargetResolution::Conflict(TargetConflict::EnrolledVolumeMissing { .. })
        ));
        let moved = enrollment("EE000000-0000-4000-8000-0000000000EE", WORKSPACE_VOLUME);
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
        assert!(matches!(
            resolve_target(&listing, None, &spec(ConflictResolution::Reject)),
            TargetResolution::Conflict(TargetConflict::UnenrolledLabel { .. })
        ));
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
            TargetResolution::Conflict(TargetConflict::DuplicateLabel { ref volumes, .. }) if volumes.len() == 2
        ));
    }

    #[test]
    fn label_in_other_container_is_adoptable_only_without_enrollment() {
        let listing = DiskUtilApfsList::parse(WRONG_CONTAINER).unwrap();
        assert!(matches!(
            resolve_target(&listing, None, &spec(ConflictResolution::AdoptIfValid)),
            TargetResolution::Adoptable(volume) if volume.container != uuid(STARTUP_CONTAINER)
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

    fn evidence(target: TargetResolution, mount: MountEvidence) -> MacOsEvidence {
        MacOsEvidence {
            target,
            enrollment: None,
            startup_container: Some(uuid(STARTUP_CONTAINER)),
            startup_container_reference: Some("disk3".into()),
            synthetic: SyntheticEvidence::Present,
            fstab: FstabEvidence::Present {
                volume: uuid(WORKSPACE_VOLUME),
            },
            mount,
            automounted_at: None,
            root: RootNode::Directory {
                uid: 501,
                gid: 20,
                mode: 0o755,
            },
            ownership_enabled: Some(true),
            boot_service: BootServiceEvidence {
                loaded: true,
                plist: PlistEvidence::Current,
            },
            owner: OwnerAccount { uid: 501, gid: 20 },
            requested_mode: 0o755,
            mount_name: "workspace".into(),
        }
    }

    fn workspace_volume() -> VolumeEvidence {
        VolumeEvidence {
            container: uuid(STARTUP_CONTAINER),
            volume: uuid(WORKSPACE_VOLUME),
            container_reference: "disk3".into(),
            device_identifier: "disk3s7".into(),
            name: Some("Workspace".into()),
            encryption: VolumeEncryptionEvidence::Unencrypted,
        }
    }

    #[test]
    fn healthy_projection_requires_every_component() {
        let state = project(
            &evidence(
                TargetResolution::Enrolled(workspace_volume()),
                MountEvidence::Volume {
                    volume: uuid(WORKSPACE_VOLUME),
                    container: Some(uuid(STARTUP_CONTAINER)),
                },
            ),
            &spec(ConflictResolution::Reject),
        )
        .unwrap();
        assert_eq!(state.health, StorageHealth::Healthy);
        assert_eq!(
            state.identity,
            StorageIdentityState::Known {
                identity: enrollment(STARTUP_CONTAINER, WORKSPACE_VOLUME).identity
            }
        );
        assert_eq!(state.availability, StorageAvailability::Available);
        assert_eq!(state.boot, BootIntegrationState::Installed);
        assert_eq!(state.ownership, OwnershipState::Correct);
    }

    #[test]
    fn projection_retains_both_apfs_identities_without_configuration_contents() {
        let enrolled = enrollment(STARTUP_CONTAINER, WORKSPACE_VOLUME);
        let mut observed = evidence(
            TargetResolution::Conflict(TargetConflict::EnrolledVolumeMoved {
                expected_container: uuid(STARTUP_CONTAINER),
                actual_container: Uuid::from_u128(9),
                volume: uuid(WORKSPACE_VOLUME),
            }),
            MountEvidence::Volume {
                volume: Uuid::nil(),
                container: None,
            },
        );
        observed.enrollment = Some(enrolled.identity.clone());
        observed.synthetic = SyntheticEvidence::Conflicting {
            line: "private".into(),
        };
        observed.fstab = FstabEvidence::Conflicting {
            line: "private".into(),
        };
        let state = project(&observed, &spec(ConflictResolution::Reject)).unwrap();
        assert_eq!(
            state.identity,
            StorageIdentityState::Mismatched {
                expected: enrolled.identity,
                observed: StorageIdentity::apfs(Uuid::from_u128(9), uuid(WORKSPACE_VOLUME))
                    .unwrap(),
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
        assert!(!serde_json::to_string(&state).unwrap().contains("private"));
    }

    #[test]
    fn foreign_volume_at_mount_point_is_occupied_and_error() {
        let state = project(
            &evidence(
                TargetResolution::Enrolled(workspace_volume()),
                MountEvidence::Volume {
                    volume: Uuid::from_u128(1),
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
            &evidence(
                TargetResolution::Conflict(TargetConflict::DuplicateLabel {
                    name: "Workspace".into(),
                    volumes: vec![Uuid::nil()],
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
        let mut volume = workspace_volume();
        volume.encryption = VolumeEncryptionEvidence::EncryptedLocked;
        let state = project(
            &evidence(TargetResolution::Enrolled(volume), MountEvidence::Nothing),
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
            &evidence(
                TargetResolution::Enrolled(workspace_volume()),
                MountEvidence::MountPointAbsent,
            ),
            &spec(ConflictResolution::Reject),
        )
        .unwrap();
        assert_eq!(state.boot, BootIntegrationState::RebootRequired);
        assert_eq!(state.mount, MountState::MountPointAbsent);
    }
}
