//! Typed mounter failures. Every variant names what was expected and
//! what was observed; none is collapsed into another. Off macOS only the
//! argument and platform variants exist.

#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::time::Duration;

#[cfg(target_os = "macos")]
use sesame_storage_enrollment::v1::store::EnrollmentError;
#[cfg(target_os = "macos")]
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum MounterError {
    /// The mounter was given arguments. It takes none, ever.
    #[error("the workspace mounter accepts no arguments (got {count})")]
    UnexpectedArguments { count: usize },

    // --- Enrollment (the mounter's sole authority) ---
    #[cfg(target_os = "macos")]
    #[error("no enrollment at {path}: no workspace volume is enrolled on this host")]
    EnrollmentAbsent { path: PathBuf },
    #[cfg(target_os = "macos")]
    #[error(transparent)]
    Enrollment(#[from] EnrollmentError),

    // --- Evidence ---
    #[cfg(target_os = "macos")]
    #[error("diskutil operation failed")]
    DiskUtil(#[from] sesame_storage_macos::v1::diskutil::DiskUtilError),
    #[cfg(target_os = "macos")]
    #[error("automount resolution failed")]
    Automount(#[from] sesame_storage_macos::v1::mount::AutomountError),
    #[cfg(target_os = "macos")]
    #[error("enrolled volume {volume} is not present in any APFS container")]
    EnrolledVolumeMissing { volume: Uuid },
    #[cfg(target_os = "macos")]
    #[error(
        "enrolled volume {volume} is in container {actual}, not the enrolled container {expected}"
    )]
    EnrolledVolumeMoved {
        volume: Uuid,
        expected: Uuid,
        actual: Uuid,
    },
    #[cfg(target_os = "macos")]
    #[error("enrolled volume {volume} is listed without a container UUID")]
    ContainerIdentityMissing { volume: Uuid },
    #[cfg(target_os = "macos")]
    #[error(
        "enrolled volume {volume} is encrypted and locked; no credential is available to mount it"
    )]
    VolumeLocked { volume: Uuid },

    // --- Mount point ---
    #[cfg(target_os = "macos")]
    #[error(
        "mount point {path} did not appear within {}ms (synthetic.conf not yet processed; reboot required)", .waited.as_millis()
    )]
    MountPointAbsent { path: PathBuf, waited: Duration },
    #[cfg(target_os = "macos")]
    #[error(
        "{path} is occupied by volume {actual}, not the enrolled {expected}; refusing to touch a foreign mount"
    )]
    MountPointOccupied {
        path: PathBuf,
        expected: Uuid,
        actual: Uuid,
    },
    #[cfg(target_os = "macos")]
    #[error("{path} is occupied by a filesystem without a volume UUID; refusing to touch it")]
    MountPointOccupiedUnidentified { path: PathBuf },

    // --- Convergence and verification ---
    #[cfg(target_os = "macos")]
    #[error("volume {volume} did not appear at {path} within {}ms after mounting", .waited.as_millis())]
    MountDidNotConverge {
        volume: Uuid,
        path: PathBuf,
        waited: Duration,
    },
    #[cfg(target_os = "macos")]
    #[error("after mounting, {path} holds volume {actual}, not {expected}")]
    WrongVolumeMounted {
        path: PathBuf,
        expected: Uuid,
        actual: Uuid,
    },
    #[cfg(target_os = "macos")]
    #[error("after mounting, {path} reports container {}, not the enrolled {expected}",
        .actual.as_ref().map_or_else(|| "unknown".to_owned(), ToString::to_string))]
    WrongContainerMounted {
        path: PathBuf,
        expected: Uuid,
        actual: Option<Uuid>,
    },

    /// Compiled for a platform that has no boot mounter.
    #[cfg(not(target_os = "macos"))]
    #[error("the workspace mounter is a macOS LaunchDaemon and does nothing on this platform")]
    UnsupportedPlatform,
}
