//! Post-mount verification against fresh evidence.
//!
//! The mount point must hold exactly the enrolled volume UUID and
//! `diskutil` must report exactly the enrolled container UUID for it. A
//! missing container UUID is a verification failure, not a pass.

use std::path::Path;

use sesame_storage_macos::v1::mount::{self, MountedAt};
use uuid::Uuid;

use super::error::MounterError;
use sesame_storage_enrollment::v1::store::Enrollment;

fn diskutil(error: impl std::error::Error + Send + Sync + 'static) -> MounterError {
    MounterError::DiskUtil(Box::new(error))
}

/// Classify what `diskutil` reports at `path` against the enrolled pair.
///
/// # Errors
///
/// Nothing or the wrong volume at `path`, or a container that is absent
/// or differs from the enrolled one.
pub fn check(
    path: &Path,
    expected_volume: Uuid,
    expected_container: Uuid,
    observed: MountedAt,
) -> Result<(), MounterError> {
    match observed {
        MountedAt::Nothing => Err(MounterError::MountDidNotConverge {
            volume: expected_volume,
            path: path.to_path_buf(),
            waited: std::time::Duration::ZERO,
        }),
        MountedAt::Unidentified => Err(MounterError::MountPointOccupiedUnidentified {
            path: path.to_path_buf(),
        }),
        MountedAt::Volume { volume_uuid, .. } if volume_uuid != expected_volume => {
            Err(MounterError::WrongVolumeMounted {
                path: path.to_path_buf(),
                expected: expected_volume,
                actual: volume_uuid,
            })
        }
        MountedAt::Volume { container_uuid, .. } => {
            if container_uuid == Some(expected_container) {
                Ok(())
            } else {
                Err(MounterError::WrongContainerMounted {
                    path: path.to_path_buf(),
                    expected: expected_container,
                    actual: container_uuid,
                })
            }
        }
    }
}

/// Verify the mount with fresh evidence.
///
/// # Errors
///
/// See [`check`].
pub fn verify_mount(enrollment: &Enrollment) -> Result<(), MounterError> {
    let observed = mount::inspect_path(&enrollment.mount_point).map_err(diskutil)?;
    check(
        &enrollment.mount_point,
        *enrollment.volume_uuid.as_uuid(),
        *enrollment.container_uuid.as_uuid(),
        observed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const VOLUME: &str = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890";
    const CONTAINER: &str = "C621463F-3A0E-4B83-B07C-3E3F1A12B7D9";

    fn uuid(text: &str) -> Uuid {
        Uuid::parse_str(text).unwrap()
    }

    #[test]
    fn exact_pair_passes() {
        assert!(
            check(
                Path::new("/workspace"),
                uuid(VOLUME),
                uuid(CONTAINER),
                MountedAt::Volume {
                    volume_uuid: uuid(VOLUME),
                    container_uuid: Some(uuid(CONTAINER)),
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn missing_container_is_a_failure_not_a_pass() {
        assert!(matches!(
            check(
                Path::new("/workspace"),
                uuid(VOLUME),
                uuid(CONTAINER),
                MountedAt::Volume {
                    volume_uuid: uuid(VOLUME),
                    container_uuid: None,
                }
            ),
            Err(MounterError::WrongContainerMounted { actual: None, .. })
        ));
    }

    #[test]
    fn wrong_volume_wrong_container_nothing_and_unidentified_are_distinct() {
        let other = Uuid::nil();
        assert!(matches!(
            check(
                Path::new("/workspace"),
                uuid(VOLUME),
                uuid(CONTAINER),
                MountedAt::Volume {
                    volume_uuid: other,
                    container_uuid: Some(uuid(CONTAINER)),
                }
            ),
            Err(MounterError::WrongVolumeMounted { .. })
        ));
        assert!(matches!(
            check(
                Path::new("/workspace"),
                uuid(VOLUME),
                uuid(CONTAINER),
                MountedAt::Volume {
                    volume_uuid: uuid(VOLUME),
                    container_uuid: Some(other),
                }
            ),
            Err(MounterError::WrongContainerMounted {
                actual: Some(_),
                ..
            })
        ));
        assert!(matches!(
            check(
                Path::new("/workspace"),
                uuid(VOLUME),
                uuid(CONTAINER),
                MountedAt::Nothing
            ),
            Err(MounterError::MountDidNotConverge { .. })
        ));
        assert!(matches!(
            check(
                Path::new("/workspace"),
                uuid(VOLUME),
                uuid(CONTAINER),
                MountedAt::Unidentified
            ),
            Err(MounterError::MountPointOccupiedUnidentified { .. })
        ));
    }
}
