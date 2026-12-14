//! Mount inspection and mount/unmount by volume UUID.
//!
//! Every operation is single-shot and bounded. Identity is the volume
//! UUID: the caller compares what `diskutil info` reports at a path
//! with the UUID it expects and never mounts or unmounts by label.

use std::path::Path;

use uuid::Uuid;

use super::diskutil::{DiskUtilError, DiskUtilInfo, mutate, path_argument};

/// What is mounted at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountedAt {
    /// Nothing is mounted at the path (or the path does not exist).
    Nothing,
    /// A volume is mounted, identified by UUID and, when reported, by
    /// its container.
    Volume {
        volume_uuid: Uuid,
        container_uuid: Option<Uuid>,
    },
    /// A filesystem is mounted but reports no volume UUID.
    Unidentified,
}

/// Inspect what is mounted at `path`.
///
/// `diskutil info` on a path that is not a mount point exits non-zero;
/// that is `Nothing`, not an error.
///
/// # Errors
///
/// Execution failure, timeout, or malformed output.
pub fn inspect_path(path: &Path) -> Result<MountedAt, DiskUtilError> {
    match DiskUtilInfo::for_path(path) {
        Ok(info) => {
            let mounted_here = info
                .mount_point
                .as_deref()
                .is_some_and(|mount_point| mount_point == path);
            if !mounted_here {
                return Ok(MountedAt::Nothing);
            }
            Ok(info
                .volume_uuid
                .map_or(MountedAt::Unidentified, |volume_uuid| MountedAt::Volume {
                    volume_uuid: volume_uuid.0,
                    container_uuid: info.apfs_container_uuid.map(|uuid| uuid.0),
                }))
        }
        Err(DiskUtilError::NonZero { .. }) => Ok(MountedAt::Nothing),
        Err(error) => Err(error),
    }
}

/// Mount the volume `volume_uuid` at `mount_point`
/// (`diskutil mount -mountPoint <path> <UUID>`).
///
/// # Errors
///
/// Non-UTF-8 path, execution failure, timeout, or non-zero exit.
pub fn mount_by_uuid(volume_uuid: Uuid, mount_point: &Path) -> Result<(), DiskUtilError> {
    let uuid = volume_uuid.as_hyphenated().to_string().to_ascii_uppercase();
    mutate(
        "mount",
        &["mount", "-mountPoint", path_argument(mount_point)?, &uuid],
    )
}

/// Unmount whatever is mounted at `mount_point`. The caller has already
/// confirmed by UUID that it is the enrolled volume.
///
/// # Errors
///
/// Non-UTF-8 path, execution failure, timeout, or non-zero exit.
pub fn unmount_path(mount_point: &Path) -> Result<(), DiskUtilError> {
    mutate("unmount", &["unmount", path_argument(mount_point)?])
}

/// Force-unmount whatever is mounted at `mount_point`.
///
/// # Errors
///
/// Non-UTF-8 path, execution failure, timeout, or non-zero exit.
pub fn force_unmount_path(mount_point: &Path) -> Result<(), DiskUtilError> {
    mutate(
        "unmount force",
        &["unmount", "force", path_argument(mount_point)?],
    )
}
