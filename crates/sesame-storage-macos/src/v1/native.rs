//! The host the backend acts on, as the backend sees it.
//!
//! Every fact the backend observes outside its own custody and every
//! mutation it makes outside it goes through [`Native`]: one call per
//! native operation, each single-shot and bounded. [`System`] is the
//! host itself (`diskutil`, `apfs.util`, `launchctl`, the mount root's
//! inode). The backend's evidence, plan, conditions and actions are
//! written against the trait, so they build on every Unix target and
//! the contract procedure runs over them against a modelled host.
//!
//! A call here is one attempt. Waiting for a state and trying a failed
//! command again are the driver's, under each action's persisted
//! deadline.

use std::path::Path;

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags};
use sesame_storage_backend::v1::BackendError;
use uuid::Uuid;

use super::boot::{self, LaunchctlError, ServiceRegistration};
use super::diskutil::{DiskUtilApfsList, DiskUtilError, DiskUtilInfo};
use super::evidence::RootNode;
use super::mount::{self, MountedAt};
use super::{apfs, synthetic};

/// The native operations of the APFS backend.
pub trait Native: Send + Sync + 'static {
    /// `diskutil apfs list`: every container and volume.
    ///
    /// # Errors
    ///
    /// The listing is not obtained or is malformed.
    fn apfs_list(&self) -> Result<DiskUtilApfsList, DiskUtilError>;

    /// `diskutil info` of the volume at `device_identifier`.
    ///
    /// # Errors
    ///
    /// The information is not obtained or is malformed.
    fn volume_info(&self, device_identifier: &str) -> Result<DiskUtilInfo, DiskUtilError>;

    /// What is mounted at `path`.
    ///
    /// # Errors
    ///
    /// The mount state is not obtained. Never "nothing is mounted".
    fn mounted_at(&self, path: &Path) -> Result<MountedAt, DiskUtilError>;

    /// Create the APFS volume `name` in `container_reference`, not
    /// mounted.
    ///
    /// # Errors
    ///
    /// The volume is not created.
    fn create_volume(
        &self,
        container_reference: &str,
        name: &str,
        case_sensitive: bool,
    ) -> Result<(), DiskUtilError>;

    /// Rename the volume at `device_identifier` to `name`.
    ///
    /// # Errors
    ///
    /// The volume is not renamed.
    fn rename_volume(&self, device_identifier: &str, name: &str) -> Result<(), DiskUtilError>;

    /// Enable ownership on the volume at `device_identifier`.
    ///
    /// # Errors
    ///
    /// Ownership is not enabled.
    fn enable_ownership(&self, device_identifier: &str) -> Result<(), DiskUtilError>;

    /// Delete the volume at `device_identifier`.
    ///
    /// # Errors
    ///
    /// The volume is not deleted.
    fn delete_volume(&self, device_identifier: &str) -> Result<(), DiskUtilError>;

    /// Mount `volume` at `mount_point`.
    ///
    /// # Errors
    ///
    /// The volume is not mounted there.
    fn mount(&self, volume: Uuid, mount_point: &Path) -> Result<(), DiskUtilError>;

    /// Unmount what is mounted at `path`.
    ///
    /// # Errors
    ///
    /// It stays mounted.
    fn unmount(&self, path: &Path) -> Result<(), DiskUtilError>;

    /// Unmount what is mounted at `path` whether or not it is in use.
    ///
    /// # Errors
    ///
    /// It stays mounted.
    fn force_unmount(&self, path: &Path) -> Result<(), DiskUtilError>;

    /// Ask APFS to create the synthetic entities `synthetic.conf` names,
    /// without a restart.
    ///
    /// # Errors
    ///
    /// They are not created now; they are at the next boot.
    fn materialize_synthetic(&self) -> Result<(), synthetic::MaterializationError>;

    /// Whether the synthetic directory `/name` exists, not following a
    /// link.
    fn mount_point_exists(&self, name: &str) -> bool;

    /// The node at `mount_point`, not following a link.
    ///
    /// # Errors
    ///
    /// The node is not examined. Never absence.
    fn root_node(&self, mount_point: &Path) -> Result<RootNode, BackendError>;

    /// Give the directory at `mount_point` the owner `uid:gid` and the
    /// mode `mode`, through one handle that follows no link.
    ///
    /// # Errors
    ///
    /// The directory is not opened, or its owner or mode is not set.
    fn set_root_ownership(
        &self,
        mount_point: &Path,
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> Result<(), BackendError>;

    /// Whether the system service `label` is registered with launchd.
    ///
    /// # Errors
    ///
    /// launchd is not asked. Never "not registered".
    fn service_registration(&self, label: &str) -> Result<ServiceRegistration, LaunchctlError>;

    /// Register the system service whose plist is at `plist_path`.
    ///
    /// # Errors
    ///
    /// The service is not registered.
    fn bootstrap(&self, plist_path: &str) -> Result<(), LaunchctlError>;

    /// Remove the system service `label` from launchd.
    ///
    /// # Errors
    ///
    /// The service stays registered.
    fn bootout(&self, label: &str) -> Result<(), LaunchctlError>;
}

/// The host itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

fn widen(mode: impl Into<u64>) -> u64 {
    mode.into()
}

fn narrow<T: TryFrom<u32>>(mode: u32) -> Option<T> {
    T::try_from(mode).ok()
}

fn io(operation: &'static str, errno: rustix::io::Errno) -> BackendError {
    BackendError::Io {
        operation,
        source: errno.into(),
    }
}

impl Native for System {
    fn apfs_list(&self) -> Result<DiskUtilApfsList, DiskUtilError> {
        DiskUtilApfsList::query()
    }

    fn volume_info(&self, device_identifier: &str) -> Result<DiskUtilInfo, DiskUtilError> {
        DiskUtilInfo::for_volume(device_identifier)
    }

    fn mounted_at(&self, path: &Path) -> Result<MountedAt, DiskUtilError> {
        mount::inspect_path(path)
    }

    fn create_volume(
        &self,
        container_reference: &str,
        name: &str,
        case_sensitive: bool,
    ) -> Result<(), DiskUtilError> {
        apfs::create_volume(container_reference, name, case_sensitive)
    }

    fn rename_volume(&self, device_identifier: &str, name: &str) -> Result<(), DiskUtilError> {
        apfs::rename_volume(device_identifier, name)
    }

    fn enable_ownership(&self, device_identifier: &str) -> Result<(), DiskUtilError> {
        apfs::enable_ownership(device_identifier)
    }

    fn delete_volume(&self, device_identifier: &str) -> Result<(), DiskUtilError> {
        apfs::delete_volume(device_identifier)
    }

    fn mount(&self, volume: Uuid, mount_point: &Path) -> Result<(), DiskUtilError> {
        mount::mount_by_uuid(volume, mount_point)
    }

    fn unmount(&self, path: &Path) -> Result<(), DiskUtilError> {
        mount::unmount_path(path)
    }

    fn force_unmount(&self, path: &Path) -> Result<(), DiskUtilError> {
        mount::force_unmount_path(path)
    }

    fn materialize_synthetic(&self) -> Result<(), synthetic::MaterializationError> {
        synthetic::materialize()
    }

    fn mount_point_exists(&self, name: &str) -> bool {
        synthetic::mount_point_exists(name)
    }

    fn root_node(&self, mount_point: &Path) -> Result<RootNode, BackendError> {
        match rustix::fs::statat(CWD, mount_point, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                let file_type = FileType::from_raw_mode(stat.st_mode);
                if file_type == FileType::Directory {
                    // `st_mode` is 16 bits on macOS and 32 on Linux: widened
                    // once, masked, and held to the 32 bits the evidence
                    // carries.
                    let mode = u32::try_from(widen(stat.st_mode) & 0o7777).map_err(|_| {
                        BackendError::MalformedEvidence {
                            tool: "fstatat",
                            detail: format!(
                                "permission bits of {} do not fit 32 bits",
                                mount_point.display()
                            ),
                        }
                    })?;
                    Ok(RootNode::Directory {
                        uid: stat.st_uid,
                        gid: stat.st_gid,
                        mode,
                    })
                } else {
                    Ok(RootNode::Other {
                        file_type: format!("{file_type:?}"),
                    })
                }
            }
            Err(rustix::io::Errno::NOENT) => Ok(RootNode::Absent),
            Err(errno) => Err(io("fstatat mount point", errno)),
        }
    }

    fn set_root_ownership(
        &self,
        mount_point: &Path,
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> Result<(), BackendError> {
        let root = rustix::fs::openat(
            CWD,
            mount_point,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| io("open mount root", errno))?;
        rustix::fs::fchown(
            &root,
            Some(rustix::process::Uid::from_raw(uid)),
            Some(rustix::process::Gid::from_raw(gid)),
        )
        .map_err(|errno| io("fchown mount root", errno))?;
        // The mode type is 16 bits on macOS and 32 on Linux; permission
        // bits fit both, and a value that does not is refused.
        let bits = narrow(mode).ok_or_else(|| BackendError::Inconsistent {
            detail: format!(
                "mode {mode:o} for {} does not fit the platform's mode type",
                mount_point.display()
            ),
        })?;
        rustix::fs::fchmod(&root, Mode::from_raw_mode(bits))
            .map_err(|errno| io("fchmod mount root", errno))
    }

    fn service_registration(&self, label: &str) -> Result<ServiceRegistration, LaunchctlError> {
        boot::registration(label)
    }

    fn bootstrap(&self, plist_path: &str) -> Result<(), LaunchctlError> {
        boot::bootstrap(plist_path)
    }

    fn bootout(&self, label: &str) -> Result<(), LaunchctlError> {
        boot::bootout(label)
    }
}
