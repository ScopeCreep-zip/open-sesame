//! Mounting the enrolled volume, by UUID only.
//!
//! ```text
//! diskutil apfs list  → volume_by_uuid(enrolled volume)
//!                       require present, in the enrolled container,
//!                       with a container UUID, and not locked
//! wait for the synthetic mount point (bounded)
//! inspect mount point → already the enrolled volume: done
//!                     → a different volume or an unidentified
//!                       filesystem: refuse, never unmount a foreign mount
//! inspect /Volumes/<current name>
//!                     → the enrolled volume automounted there: unmount it
//! diskutil mount -mountPoint <mount point> <UUID>
//! poll the mount point (bounded) until the enrolled volume is there
//! ```
//!
//! Every native call is single-shot and bounded; convergence is a
//! bounded poll of fresh evidence, never a fixed sleep. The display
//! label from the enrollment is never used to select anything: the
//! automount path is derived from the name `diskutil` currently reports
//! for the UUID-resolved volume.

use std::path::{Path, PathBuf};
use std::time::Instant;

use sesame_storage_enrollment::v1::store::Enrollment;
use sesame_storage_macos::v1::apfs;
use sesame_storage_macos::v1::diskutil::DiskUtilApfsList;
use sesame_storage_macos::v1::encryption::{self, VolumeEncryption};
use sesame_storage_macos::v1::mount::{self, MountedAt};
use sesame_types::v1::{
    BOOT_MOUNT_POINT_DEADLINE, CONVERGENCE_POLL_INTERVAL, MOUNT_CONVERGENCE_DEADLINE,
};
use uuid::Uuid;

use super::error::MounterError;

/// Where macOS automounts a volume named `name`.
const AUTOMOUNT_ROOT: &str = "/Volumes";

/// What the mounter did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountOutcome {
    /// The enrolled volume was already at the mount point.
    AlreadyMounted,
    /// The enrolled volume was mounted (after unmounting an automount if
    /// one was found).
    Mounted { unmounted_automount: bool },
}

fn diskutil(error: impl std::error::Error + Send + Sync + 'static) -> MounterError {
    MounterError::DiskUtil(Box::new(error))
}

/// The enrolled volume as `diskutil` currently lists it, after every
/// identity and availability check.
struct ResolvedVolume {
    /// Current display name (an alias; used only to find an automount).
    name: Option<String>,
}

fn resolve(enrollment: &Enrollment) -> Result<ResolvedVolume, MounterError> {
    let listing = DiskUtilApfsList::query().map_err(diskutil)?;
    let volume = *enrollment.volume_uuid.as_uuid();
    let expected_container = *enrollment.container_uuid.as_uuid();
    let located = apfs::volume_by_uuid(&listing, volume)
        .ok_or(MounterError::EnrolledVolumeMissing { volume })?;
    let container = located
        .container
        .container_uuid
        .map(|uuid| uuid.0)
        .ok_or(MounterError::ContainerIdentityMissing { volume })?;
    if container != expected_container {
        return Err(MounterError::EnrolledVolumeMoved {
            volume,
            expected: expected_container,
            actual: container,
        });
    }
    if encryption::classify(&located.volume) == VolumeEncryption::EncryptedLocked {
        return Err(MounterError::VolumeLocked { volume });
    }
    Ok(ResolvedVolume {
        name: located.volume.name,
    })
}

/// Poll until the synthetic directory exists (without following a
/// link), or the deadline passes.
fn wait_for_mount_point(mount_point: &Path) -> Result<(), MounterError> {
    let started = Instant::now();
    loop {
        if std::fs::symlink_metadata(mount_point).is_ok_and(|metadata| metadata.is_dir()) {
            return Ok(());
        }
        let waited = started.elapsed();
        if waited >= BOOT_MOUNT_POINT_DEADLINE {
            return Err(MounterError::MountPointAbsent {
                path: mount_point.to_path_buf(),
                waited,
            });
        }
        tracing::debug!(
            elapsed_s = waited.as_secs(),
            "waiting for the synthetic mount point"
        );
        std::thread::sleep(
            CONVERGENCE_POLL_INTERVAL.min(BOOT_MOUNT_POINT_DEADLINE.saturating_sub(waited)),
        );
    }
}

/// Whether the enrolled volume, and only it, is at `path`.
fn holds_enrolled(path: &Path, expected: Uuid) -> Result<bool, MounterError> {
    match mount::inspect_path(path).map_err(diskutil)? {
        MountedAt::Nothing => Ok(false),
        MountedAt::Volume { volume_uuid, .. } if volume_uuid == expected => Ok(true),
        MountedAt::Volume { volume_uuid, .. } => Err(MounterError::MountPointOccupied {
            path: path.to_path_buf(),
            expected,
            actual: volume_uuid,
        }),
        MountedAt::Unidentified => Err(MounterError::MountPointOccupiedUnidentified {
            path: path.to_path_buf(),
        }),
    }
}

/// If the enrolled volume was automounted at `/Volumes/<name>`, unmount
/// it there. Anything else at that path is left alone.
fn unmount_automount(resolved: &ResolvedVolume, expected: Uuid) -> Result<bool, MounterError> {
    let Some(name) = resolved.name.as_deref() else {
        return Ok(false);
    };
    let automount = PathBuf::from(AUTOMOUNT_ROOT).join(name);
    match mount::inspect_path(&automount).map_err(diskutil)? {
        MountedAt::Volume { volume_uuid, .. } if volume_uuid == expected => {
            tracing::info!(path = %automount.display(), "enrolled volume is automounted; unmounting");
            mount::unmount_path(&automount).map_err(diskutil)?;
            Ok(true)
        }
        MountedAt::Nothing | MountedAt::Volume { .. } | MountedAt::Unidentified => Ok(false),
    }
}

/// Poll the mount point until the enrolled volume is there.
fn converge(mount_point: &Path, expected: Uuid) -> Result<(), MounterError> {
    let started = Instant::now();
    loop {
        if holds_enrolled(mount_point, expected)? {
            return Ok(());
        }
        let waited = started.elapsed();
        if waited >= MOUNT_CONVERGENCE_DEADLINE {
            return Err(MounterError::MountDidNotConverge {
                volume: expected,
                path: mount_point.to_path_buf(),
                waited,
            });
        }
        std::thread::sleep(
            CONVERGENCE_POLL_INTERVAL.min(MOUNT_CONVERGENCE_DEADLINE.saturating_sub(waited)),
        );
    }
}

/// Bring the enrolled volume to its mount point.
///
/// # Errors
///
/// See [`MounterError`]. A foreign mount at the mount point is refused,
/// never unmounted.
pub fn ensure_mounted(enrollment: &Enrollment) -> Result<MountOutcome, MounterError> {
    let expected = *enrollment.volume_uuid.as_uuid();
    let resolved = resolve(enrollment)?;
    wait_for_mount_point(&enrollment.mount_point)?;
    if holds_enrolled(&enrollment.mount_point, expected)? {
        return Ok(MountOutcome::AlreadyMounted);
    }
    let unmounted_automount = unmount_automount(&resolved, expected)?;
    mount::mount_by_uuid(expected, &enrollment.mount_point).map_err(diskutil)?;
    converge(&enrollment.mount_point, expected)?;
    Ok(MountOutcome::Mounted {
        unmounted_automount,
    })
}
