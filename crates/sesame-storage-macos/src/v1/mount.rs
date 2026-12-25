//! Mount inspection and mount/unmount by volume UUID.
//!
//! Every operation is single-shot and bounded. Identity is the volume
//! UUID: the caller compares what `diskutil info` reports at a path
//! with the UUID it expects and never mounts or unmounts by label.

use std::path::{Path, PathBuf};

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

#[derive(Debug, thiserror::Error)]
pub enum AutomountError {
    #[error("invalid APFS automount name")]
    InvalidName,
    #[error("APFS automount inspection failed")]
    Inspection(#[from] DiskUtilError),
}

pub(super) fn component(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains('/') && !name.chars().any(char::is_control)
}

pub(super) fn absolute_target(path: &Path) -> bool {
    path.to_str()
        .and_then(|text| text.strip_prefix('/'))
        .is_some_and(|tail| tail.split('/').all(component))
}

/// Resolve a single volume name under `/Volumes` and check the mounted identity.
///
/// # Errors
/// Rejects a name that could redirect inspection or a failed native query.
pub fn automount(
    name: Option<&str>,
    expected: Uuid,
    inspect: impl FnOnce(&Path) -> Result<MountedAt, DiskUtilError>,
) -> Result<Option<PathBuf>, AutomountError> {
    let Some(name) = name else {
        return Ok(None);
    };
    if !component(name) {
        return Err(AutomountError::InvalidName);
    }
    let path = Path::new("/Volumes").join(name);
    match inspect(&path)? {
        MountedAt::Volume { volume_uuid, .. } if volume_uuid == expected => Ok(Some(path)),
        MountedAt::Volume { .. } | MountedAt::Nothing | MountedAt::Unidentified => Ok(None),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_name_can_select_an_automount_for_inspection() {
        let expected = Uuid::from_u128(1);
        assert_eq!(
            automount(None, expected, |_| panic!("no name")).unwrap(),
            None
        );
        for name in [
            "",
            ".",
            "..",
            "/workspace",
            "../other",
            "a/b",
            "a/",
            "a\0b",
            "a\nb",
        ] {
            assert!(matches!(
                automount(Some(name), expected, |_| panic!("invalid path inspected")),
                Err(AutomountError::InvalidName)
            ));
        }
        for (observed, selected) in [
            (MountedAt::Nothing, false),
            (MountedAt::Unidentified, false),
            (
                MountedAt::Volume {
                    volume_uuid: Uuid::from_u128(2),
                    container_uuid: None,
                },
                false,
            ),
            (
                MountedAt::Volume {
                    volume_uuid: expected,
                    container_uuid: None,
                },
                true,
            ),
        ] {
            let path = Path::new("/Volumes/Work Space");
            let result = automount(Some("Work Space"), expected, |candidate| {
                assert_eq!(candidate, path);
                Ok(observed)
            })
            .unwrap();
            assert_eq!(result.as_deref(), selected.then_some(path));
        }
        assert!(matches!(
            automount(Some("Work"), expected, |_| Err(
                DiskUtilError::OutputTooLarge
            )),
            Err(AutomountError::Inspection(DiskUtilError::OutputTooLarge))
        ));
    }
}
