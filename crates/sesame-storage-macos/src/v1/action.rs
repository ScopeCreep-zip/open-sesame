//! Exact native macOS actions and their execution.
//!
//! Every action names its target by stable identity (a volume
//! reference, the name reserved for the creation, the canonical mount
//! name) and never by a caller-supplied path or a device node. Each
//! execution is one bounded native operation through [`Native`]; the
//! executor polls the action's postcondition afterwards, so no action
//! sleeps or tries again.
//!
//! An action is safe to execute again while its precondition holds and
//! its postcondition does not: each either reconciles a file to one
//! content, or asks the host for a state and does nothing where the host
//! is already in it.
//!
//! System configuration writes go through locked descriptor-relative
//! reconciliation of `/private/etc` (`TrustedDirectory::reconcile_file`);
//! `LaunchDaemon` plists through custody of `/Library/LaunchDaemons`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sesame_platform_unix::v1::custody::{ReconcileError, TrustedDirectory};
use sesame_storage_backend::v1::enrollment::{EnrolledVolume, EnrollmentRecord};
use sesame_storage_backend::v1::{ActionOutcome, BackendError};
use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_storage_types::v1::outcome::DeferralReason;
use sesame_types::v1::MOUNTER_LAUNCHD_LABEL;
use uuid::Uuid;

use super::apfs;
use super::backend::MacOsRoots;
use super::boot::{LaunchctlError, ServiceRegistration};
use super::condition::VolumeRef;
use super::diskutil::DiskUtilError;
use super::evidence::{self, MAX_CONFIGURATION_BYTES};
use super::mount::MountedAt;
use super::native::Native;
use super::{fstab, synthetic};

/// One exact native action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MacOsAction {
    /// `diskutil apfs addVolume <container> APFS <reserved_name> -nomount`.
    /// The reserved name is unique to the operation, so the creation's
    /// postcondition observes exactly the volume this operation creates.
    CreateVolume {
        container: Uuid,
        container_reference: String,
        reserved_name: String,
        case_sensitive: bool,
    },
    /// Rename `volume` to its display label.
    RenameVolume { volume: VolumeRef, name: String },
    /// Durably record `volume` as the one the boot mounter mounts at
    /// `mount_point`.
    RecordEnrollment {
        volume: VolumeRef,
        label: String,
        mount_point: PathBuf,
    },
    /// Add the plain directory entry `name` to `synthetic.conf` and ask
    /// `apfs.util -t` to materialize it.
    WriteSyntheticEntry { name: String },
    /// Reconcile the managed `fstab` entry for `volume` at `mount_point`.
    WriteFstabEntry {
        volume: VolumeRef,
        mount_point: PathBuf,
    },
    /// Unmount `volume` from `path`, where the host shows it mounted;
    /// whether or not it is in use, when `force` is set.
    Unmount {
        volume: Uuid,
        path: PathBuf,
        force: bool,
    },
    /// `diskutil mount -mountPoint <mount_point> <volume>`.
    Mount {
        volume: VolumeRef,
        mount_point: PathBuf,
    },
    /// `diskutil enableOwnership` on `volume`, where it is not enabled.
    EnableOwnership { volume: VolumeRef },
    /// `fchown`/`fchmod` the mounted root of `volume`.
    SetRootOwnership {
        volume: VolumeRef,
        mount_point: PathBuf,
        uid: u32,
        gid: u32,
        mode: u32,
    },
    /// Install the mounter's `LaunchDaemon` plist as this build renders it
    /// and register it. A service registered from another plist is
    /// removed from launchd first.
    EnsureBootService,
    /// Remove the mounter from launchd and remove its plist.
    RemoveBootService,
    /// Remove the managed `fstab` entry for `mount_point`.
    RemoveFstabEntry { mount_point: PathBuf },
    /// `diskutil apfs deleteVolume` on `volume`, which is mounted
    /// nowhere. Destructive.
    DeleteVolume { volume: Uuid },
    /// Remove the enrollment.
    ForgetEnrollment,
    /// Remove the plain directory entry `name` from `synthetic.conf`.
    RemoveSyntheticEntry { name: String },
}

fn diskutil(error: DiskUtilError) -> BackendError {
    match error {
        DiskUtilError::Timeout {
            subcommand,
            timeout,
        } => BackendError::Timeout {
            operation: subcommand,
            elapsed: timeout,
        },
        DiskUtilError::NonZero { status, stderr, .. } => BackendError::CommandFailed {
            tool: "diskutil",
            exit_code: status,
            stderr,
        },
        other @ (DiskUtilError::Exec(_)
        | DiskUtilError::OutputTooLarge
        | DiskUtilError::Parse(_)
        | DiskUtilError::NonUtf8Argument) => BackendError::CommandFailed {
            tool: "diskutil",
            exit_code: None,
            stderr: other.to_string(),
        },
    }
}

fn launchctl(error: LaunchctlError) -> BackendError {
    match error {
        LaunchctlError::NonZero { status, stderr, .. } => BackendError::CommandFailed {
            tool: "launchctl",
            exit_code: Some(status),
            stderr,
        },
        other @ LaunchctlError::Exec(_) => BackendError::CommandFailed {
            tool: "launchctl",
            exit_code: None,
            stderr: other.to_string(),
        },
    }
}

/// The current device identifier of `volume`, from a fresh listing.
/// Device identifiers are aliases that change across reboots and are
/// never persisted.
fn device_of(native: &impl Native, volume: Uuid) -> Result<String, BackendError> {
    let listing = native.apfs_list().map_err(diskutil)?;
    apfs::volume_by_uuid(&listing, volume)
        .map(|located| located.volume.device_identifier)
        .ok_or_else(|| BackendError::Inconsistent {
            detail: format!(
                "APFS volume {volume} is not listed by diskutil; the action has no volume to \
                 act on"
            ),
        })
}

/// Refuse unless the host shows `volume` mounted at `path`.
fn require_mounted(native: &impl Native, volume: Uuid, path: &Path) -> Result<(), BackendError> {
    match native.mounted_at(path).map_err(diskutil)? {
        MountedAt::Volume { volume_uuid, .. } if volume_uuid == volume => Ok(()),
        other => Err(BackendError::Inconsistent {
            detail: format!(
                "{} holds {other:?}, not APFS volume {volume}; nothing is changed there",
                path.display()
            ),
        }),
    }
}

/// Reconcile the text file `name` of `directory` to what `transform`
/// makes of its present contents (an absent file reads as empty).
fn reconcile_text(
    directory: &TrustedDirectory,
    name: &str,
    transform: impl FnOnce(&str) -> String,
) -> Result<bool, BackendError> {
    directory
        .reconcile_file(name, MAX_CONFIGURATION_BYTES, |current| {
            let current = match current {
                None => String::new(),
                Some(bytes) => String::from_utf8(bytes.to_vec()).map_err(|_| {
                    BackendError::MalformedEvidence {
                        tool: "configuration",
                        detail: format!("{}/{name} is not UTF-8", directory.path().display()),
                    }
                })?,
            };
            Ok(Some(transform(&current).into_bytes()))
        })
        .map_err(|error| match error {
            ReconcileError::Custody(error) => BackendError::Inaccessible {
                subject: format!("{}/{name}", directory.path().display()),
                source: Box::new(error),
            },
            ReconcileError::Decide(error) => error,
        })
}

fn mount_point_text(mount_point: &Path) -> Result<&str, BackendError> {
    mount_point
        .to_str()
        .ok_or_else(|| BackendError::Inconsistent {
            detail: format!(
                "mount point {} is not UTF-8; fstab names a mount point as text",
                mount_point.display()
            ),
        })
}

fn executed(detail: String) -> ActionOutcome {
    ActionOutcome::Executed { detail }
}

/// Execute one action.
///
/// # Errors
///
/// Native command failure, timeout, custody violation, or a host that
/// is not in the state the action acts on. The executor inspects the
/// postcondition regardless.
pub(super) fn execute(
    native: &impl Native,
    roots: &MacOsRoots,
    enrollment: &impl EnrollmentRecord,
    action: &MacOsAction,
    established: Option<&StorageIdentity>,
) -> Result<ActionOutcome, BackendError> {
    match action {
        MacOsAction::CreateVolume {
            container_reference,
            reserved_name,
            case_sensitive,
            ..
        } => {
            native
                .create_volume(container_reference, reserved_name, *case_sensitive)
                .map_err(diskutil)?;
            Ok(executed(format!(
                "created APFS volume {reserved_name} in {container_reference}"
            )))
        }
        MacOsAction::RenameVolume { volume, name } => {
            let (_, volume) = volume.resolve(established)?;
            native
                .rename_volume(&device_of(native, volume)?, name)
                .map_err(diskutil)?;
            Ok(executed(format!("renamed {volume} to {name}")))
        }
        MacOsAction::RecordEnrollment {
            volume,
            label,
            mount_point,
        } => record_enrollment(enrollment, volume.resolve(established)?, label, mount_point),
        MacOsAction::WriteSyntheticEntry { name } => write_synthetic_entry(native, roots, name),
        MacOsAction::WriteFstabEntry {
            volume,
            mount_point,
        } => write_fstab_entry(roots, volume.resolve(established)?.1, mount_point),
        MacOsAction::Unmount {
            volume,
            path,
            force,
        } => unmount(native, *volume, path, *force),
        MacOsAction::Mount {
            volume,
            mount_point,
        } => {
            let (_, volume) = volume.resolve(established)?;
            native.mount(volume, mount_point).map_err(diskutil)?;
            Ok(executed(format!(
                "mounted {volume} at {}",
                mount_point.display()
            )))
        }
        MacOsAction::EnableOwnership { volume } => {
            enable_ownership(native, volume.resolve(established)?.1)
        }
        MacOsAction::SetRootOwnership {
            volume,
            mount_point,
            uid,
            gid,
            mode,
        } => {
            let (_, volume) = volume.resolve(established)?;
            require_mounted(native, volume, mount_point)?;
            native.set_root_ownership(mount_point, *uid, *gid, *mode)?;
            Ok(executed(format!(
                "root of {volume} owned by {uid}:{gid} mode {mode:o}"
            )))
        }
        MacOsAction::EnsureBootService => ensure_boot_service(native, roots),
        MacOsAction::RemoveBootService => remove_boot_service(native, roots),
        MacOsAction::RemoveFstabEntry { mount_point } => {
            let text = mount_point_text(mount_point)?;
            let directory = roots.configuration()?;
            reconcile_text(&directory, fstab::FSTAB, |current| {
                fstab::without_entry(current, text)
            })?;
            Ok(executed(format!("fstab names nothing at {text}")))
        }
        MacOsAction::DeleteVolume { volume } => delete_volume(native, *volume),
        MacOsAction::ForgetEnrollment => {
            enrollment.forget()?;
            Ok(executed("enrollment removed".into()))
        }
        MacOsAction::RemoveSyntheticEntry { name } => {
            let directory = roots.configuration()?;
            reconcile_text(&directory, synthetic::SYNTHETIC_CONF, |current| {
                synthetic::without_entry(current, name)
            })?;
            Ok(executed(format!("synthetic entry {name} removed")))
        }
    }
}

/// [`MacOsAction::WriteFstabEntry`] naming `volume` at `mount_point`.
fn write_fstab_entry(
    roots: &MacOsRoots,
    volume: Uuid,
    mount_point: &Path,
) -> Result<ActionOutcome, BackendError> {
    let mount_point = mount_point_text(mount_point)?;
    let directory = roots.configuration()?;
    let uuid = volume.as_hyphenated().to_string();
    reconcile_text(&directory, fstab::FSTAB, |current| {
        fstab::with_entry(current, &uuid, mount_point)
    })?;
    Ok(executed(format!("fstab names {volume} at {mount_point}")))
}

/// [`MacOsAction::Unmount`] of `volume` from `path`, where the host shows
/// it mounted; whether or not it is in use, when `force` is set.
fn unmount(
    native: &impl Native,
    volume: Uuid,
    path: &Path,
    force: bool,
) -> Result<ActionOutcome, BackendError> {
    require_mounted(native, volume, path)?;
    let unmounted = if force {
        native.force_unmount(path)
    } else {
        native.unmount(path)
    };
    unmounted.map_err(diskutil)?;
    Ok(executed(format!(
        "unmounted {volume} from {}",
        path.display()
    )))
}

/// [`MacOsAction::RecordEnrollment`] of the resolved `(container, volume)`.
fn record_enrollment(
    enrollment: &impl EnrollmentRecord,
    (container, volume): (Uuid, Uuid),
    label: &str,
    mount_point: &Path,
) -> Result<ActionOutcome, BackendError> {
    let identity =
        StorageIdentity::apfs(container, volume).map_err(|source| BackendError::Inaccessible {
            subject: format!("APFS identity {container}:{volume} to enroll"),
            source: Box::new(source),
        })?;
    enrollment.record(&EnrolledVolume {
        identity,
        label: label.to_owned(),
        mount_point: mount_point.to_owned(),
    })?;
    Ok(executed(format!(
        "enrolled {container}:{volume} at {}",
        mount_point.display()
    )))
}

/// [`MacOsAction::WriteSyntheticEntry`]: the entry written, then
/// materialized, or deferred to the next boot when `apfs.util` does not
/// materialize it.
fn write_synthetic_entry(
    native: &impl Native,
    roots: &MacOsRoots,
    name: &str,
) -> Result<ActionOutcome, BackendError> {
    let directory = roots.configuration()?;
    reconcile_text(&directory, synthetic::SYNTHETIC_CONF, |current| {
        synthetic::with_entry(current, name)
    })?;
    Ok(match native.materialize_synthetic() {
        Ok(()) => executed(format!("synthetic entry {name} written and materialized")),
        Err(error) => ActionOutcome::Deferred {
            reason: DeferralReason::RebootRequired,
            detail: format!(
                "synthetic entry {name} written; apfs.util did not materialize it: {error}"
            ),
        },
    })
}

/// [`MacOsAction::EnableOwnership`] on `volume`, where it is not enabled.
fn enable_ownership(native: &impl Native, volume: Uuid) -> Result<ActionOutcome, BackendError> {
    let device = device_of(native, volume)?;
    if native
        .volume_info(&device)
        .map_err(diskutil)?
        .global_permissions_enabled
    {
        return Ok(executed(format!("ownership is enabled on {volume}")));
    }
    native.enable_ownership(&device).map_err(diskutil)?;
    Ok(executed(format!("enabled ownership on {volume}")))
}

/// [`MacOsAction::EnsureBootService`].
fn ensure_boot_service(
    native: &impl Native,
    roots: &MacOsRoots,
) -> Result<ActionOutcome, BackendError> {
    let daemons = roots.launch_daemons()?;
    let name = evidence::mounter_plist_name()?;
    let rendered = evidence::rendered_mounter_plist();
    let before = evidence::inspect_boot_service(native, roots, MOUNTER_LAUNCHD_LABEL)?;
    // A registration made from another plist stays what launchd runs until
    // it is removed; the plist alone changes nothing.
    if before.loaded && !before.is_current() {
        native.bootout(MOUNTER_LAUNCHD_LABEL).map_err(launchctl)?;
    }
    reconcile_text(&daemons, name, |_| rendered)?;
    if native
        .service_registration(MOUNTER_LAUNCHD_LABEL)
        .map_err(launchctl)?
        == ServiceRegistration::Absent
    {
        let plist = daemons.path().join(name);
        let plist = plist.to_str().ok_or_else(|| BackendError::Inconsistent {
            detail: format!(
                "the mounter plist path {} is not UTF-8; launchctl takes it as text",
                plist.display()
            ),
        })?;
        native.bootstrap(plist).map_err(launchctl)?;
    }
    Ok(executed(format!(
        "boot mounter {MOUNTER_LAUNCHD_LABEL} registered"
    )))
}

/// [`MacOsAction::RemoveBootService`].
fn remove_boot_service(
    native: &impl Native,
    roots: &MacOsRoots,
) -> Result<ActionOutcome, BackendError> {
    if native
        .service_registration(MOUNTER_LAUNCHD_LABEL)
        .map_err(launchctl)?
        == ServiceRegistration::Loaded
    {
        native.bootout(MOUNTER_LAUNCHD_LABEL).map_err(launchctl)?;
    }
    let daemons = roots.launch_daemons()?;
    let name = evidence::mounter_plist_name()?;
    daemons
        .remove_file(name)
        .map_err(|error| BackendError::Inaccessible {
            subject: format!("{}/{name}", daemons.path().display()),
            source: Box::new(error),
        })?;
    Ok(executed(format!(
        "boot mounter {MOUNTER_LAUNCHD_LABEL} removed"
    )))
}

/// [`MacOsAction::DeleteVolume`] of `volume`, refused while it is mounted.
fn delete_volume(native: &impl Native, volume: Uuid) -> Result<ActionOutcome, BackendError> {
    let device = device_of(native, volume)?;
    let info = native.volume_info(&device).map_err(diskutil)?;
    if let Some(mounted) = info.mount_point.filter(|path| !path.as_os_str().is_empty()) {
        return Err(BackendError::Inconsistent {
            detail: format!(
                "APFS volume {volume} is mounted at {}; a mounted volume is not deleted; \
                 nothing is deleted",
                mounted.display()
            ),
        });
    }
    native.delete_volume(&device).map_err(diskutil)?;
    Ok(executed(format!("deleted volume {volume}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTAINER: &str = "C621463F-3A0E-4B83-B07C-3E3F1A12B7D9";
    const VOLUME: &str = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890";

    #[test]
    fn actions_serialize_without_device_nodes() {
        let json = serde_json::to_string(&MacOsAction::Mount {
            volume: VolumeRef::Established,
            mount_point: PathBuf::from("/workspace"),
        })
        .unwrap();
        assert!(!json.contains("disk"));
        assert!(json.contains("Established"));
    }

    #[test]
    fn actions_reject_unknown_fields() {
        let json =
            r#"{"Mount":{"volume":"Established","mount_point":"/workspace","device":"disk3s7"}}"#;
        assert!(serde_json::from_str::<MacOsAction>(json).is_err());
    }

    /// One value of every variant. The match is exhaustive on purpose: a
    /// new variant fails to compile here until it is added to the list
    /// that the round-trip test below journals and reads back.
    fn every_variant() -> Vec<MacOsAction> {
        let container = Uuid::parse_str(CONTAINER).unwrap();
        let volume = Uuid::parse_str(VOLUME).unwrap();
        let known = VolumeRef::Known { container, volume };
        let mount_point = PathBuf::from("/workspace");
        let all = vec![
            MacOsAction::CreateVolume {
                container,
                container_reference: "disk3".into(),
                reserved_name: "Workspace-0".into(),
                case_sensitive: false,
            },
            MacOsAction::RenameVolume {
                volume: VolumeRef::Established,
                name: "Workspace".into(),
            },
            MacOsAction::RecordEnrollment {
                volume: known,
                label: "Workspace".into(),
                mount_point: mount_point.clone(),
            },
            MacOsAction::WriteSyntheticEntry {
                name: "workspace".into(),
            },
            MacOsAction::WriteFstabEntry {
                volume: known,
                mount_point: mount_point.clone(),
            },
            MacOsAction::Unmount {
                volume,
                path: PathBuf::from("/Volumes/Workspace"),
                force: false,
            },
            MacOsAction::Mount {
                volume: known,
                mount_point: mount_point.clone(),
            },
            MacOsAction::EnableOwnership { volume: known },
            MacOsAction::SetRootOwnership {
                volume: VolumeRef::Established,
                mount_point: mount_point.clone(),
                uid: 501,
                gid: 20,
                mode: 0o755,
            },
            MacOsAction::EnsureBootService,
            MacOsAction::RemoveBootService,
            MacOsAction::RemoveFstabEntry { mount_point },
            MacOsAction::DeleteVolume { volume },
            MacOsAction::ForgetEnrollment,
            MacOsAction::RemoveSyntheticEntry {
                name: "workspace".into(),
            },
        ];
        for action in &all {
            match action {
                MacOsAction::CreateVolume { .. }
                | MacOsAction::RenameVolume { .. }
                | MacOsAction::RecordEnrollment { .. }
                | MacOsAction::WriteSyntheticEntry { .. }
                | MacOsAction::WriteFstabEntry { .. }
                | MacOsAction::Unmount { .. }
                | MacOsAction::Mount { .. }
                | MacOsAction::EnableOwnership { .. }
                | MacOsAction::SetRootOwnership { .. }
                | MacOsAction::EnsureBootService
                | MacOsAction::RemoveBootService
                | MacOsAction::RemoveFstabEntry { .. }
                | MacOsAction::DeleteVolume { .. }
                | MacOsAction::ForgetEnrollment
                | MacOsAction::RemoveSyntheticEntry { .. } => {}
            }
        }
        all
    }

    #[test]
    fn every_variant_round_trips_through_the_journal_encoding() {
        let all = every_variant();
        assert_eq!(all.len(), 15);
        for action in all {
            let json = serde_json::to_string(&action).unwrap();
            let back: MacOsAction = serde_json::from_str(&json).unwrap();
            assert_eq!(back, action, "{json}");
            assert!(!json.contains("disk3s"), "no device node in {json}");
        }
    }

    #[test]
    fn a_command_failure_keeps_its_exit_status_and_a_timeout_its_bound() {
        assert!(matches!(
            diskutil(DiskUtilError::NonZero {
                subcommand: "apfs deleteVolume",
                status: Some(1),
                stderr: "Resource busy".into(),
            }),
            BackendError::CommandFailed {
                tool: "diskutil",
                exit_code: Some(1),
                stderr,
            } if stderr == "Resource busy"
        ));
        let bound = std::time::Duration::from_mins(2);
        assert!(matches!(
            diskutil(DiskUtilError::Timeout {
                subcommand: "mount",
                timeout: bound,
            }),
            BackendError::Timeout {
                operation: "mount",
                elapsed,
            } if elapsed == bound
        ));
    }
}
