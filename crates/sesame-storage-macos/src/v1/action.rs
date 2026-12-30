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

use std::path::Path;

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, TryClone};
use sesame_platform_unix::v1::custody::{ReconcileError, TrustedDirectory};
use sesame_storage_backend::v1::enrollment::{EnrolledVolume, EnrollmentRecord};
use sesame_storage_backend::v1::{ActionOutcome, BackendError, NativeIntent, ReplayError};
use sesame_storage_types::v1::identity::{ResourceUuid, StorageIdentity};
use sesame_storage_types::v1::outcome::DeferralReason;
use sesame_storage_types::v1::specification::PermissionMode;
use sesame_types::v1::MOUNTER_LAUNCHD_LABEL;

use super::apfs;
use super::backend::MacOsRoots;
use super::boot::{LaunchctlError, ServiceRegistration};
use super::condition::{Name, Target, VolumeRef};
use super::diskutil::DiskUtilError;
use super::evidence::{self, MAX_CONFIGURATION_BYTES};
use super::mount::MountedAt;
use super::native::Native;
use super::{fstab, synthetic};

/// One exact native action, recorded as itself. Every field is of a type
/// that holds its own domain (a [`Name`], a [`Target`], an identity that is
/// never nil, a mode of permission bits), so a recorded action is in the
/// native domain by being an action at all and is replayed by copying it.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum MacOsAction {
    /// `diskutil apfs addVolume <container> APFS <reserved_name> -nomount`.
    /// The reserved name is unique to the operation, so the creation's
    /// postcondition observes exactly the volume this operation creates.
    #[cbor(n = 0)]
    CreateVolume {
        #[cbor(n = 0)]
        container: ResourceUuid,
        #[cbor(n = 1)]
        container_reference: Name,
        #[cbor(n = 2)]
        reserved_name: Name,
        #[cbor(n = 3)]
        case_sensitive: bool,
    },
    /// Rename `volume` to its display label.
    #[cbor(n = 1)]
    RenameVolume {
        #[cbor(n = 0)]
        volume: VolumeRef,
        #[cbor(n = 1)]
        name: Name,
    },
    /// Durably record `volume` as the one the boot mounter mounts at
    /// `mount_point`.
    #[cbor(n = 2)]
    RecordEnrollment {
        #[cbor(n = 0)]
        volume: VolumeRef,
        #[cbor(n = 1)]
        label: Name,
        #[cbor(n = 2)]
        mount_point: Target,
    },
    /// Add the plain directory entry `name` to `synthetic.conf` and ask
    /// `apfs.util -t` to materialize it.
    #[cbor(n = 3)]
    WriteSyntheticEntry {
        #[cbor(n = 0)]
        name: Name,
    },
    /// Reconcile the managed `fstab` entry for `volume` at `mount_point`.
    #[cbor(n = 4)]
    WriteFstabEntry {
        #[cbor(n = 0)]
        volume: VolumeRef,
        #[cbor(n = 1)]
        mount_point: Target,
    },
    /// Unmount `volume` from `path`, where the host shows it mounted;
    /// whether or not it is in use, when `force` is set.
    #[cbor(n = 5)]
    Unmount {
        #[cbor(n = 0)]
        volume: ResourceUuid,
        #[cbor(n = 1)]
        path: Target,
        #[cbor(n = 2)]
        force: bool,
    },
    /// `diskutil mount -mountPoint <mount_point> <volume>`.
    #[cbor(n = 6)]
    Mount {
        #[cbor(n = 0)]
        volume: VolumeRef,
        #[cbor(n = 1)]
        mount_point: Target,
    },
    /// `diskutil enableOwnership` on `volume`, where it is not enabled.
    #[cbor(n = 7)]
    EnableOwnership {
        #[cbor(n = 0)]
        volume: VolumeRef,
    },
    /// `fchown`/`fchmod` the mounted root of `volume`.
    #[cbor(n = 8)]
    SetRootOwnership {
        #[cbor(n = 0)]
        volume: VolumeRef,
        #[cbor(n = 1)]
        mount_point: Target,
        #[cbor(n = 2)]
        uid: u32,
        #[cbor(n = 3)]
        gid: u32,
        #[cbor(n = 4)]
        mode: PermissionMode,
    },
    /// Install the mounter's `LaunchDaemon` plist as this build renders it
    /// and register it. A service registered from another plist is
    /// removed from launchd first.
    #[cbor(n = 9)]
    EnsureBootService,
    /// Remove the mounter from launchd and remove its plist.
    #[cbor(n = 10)]
    RemoveBootService,
    /// Remove the managed `fstab` entry for `mount_point`.
    #[cbor(n = 11)]
    RemoveFstabEntry {
        #[cbor(n = 0)]
        mount_point: Target,
    },
    /// `diskutil apfs deleteVolume` on `volume`, which is mounted
    /// nowhere. Destructive.
    #[cbor(n = 12)]
    DeleteVolume {
        #[cbor(n = 0)]
        volume: ResourceUuid,
    },
    /// Remove the enrollment.
    #[cbor(n = 13)]
    ForgetEnrollment,
    /// Remove the plain directory entry `name` from `synthetic.conf`.
    #[cbor(n = 14)]
    RemoveSyntheticEntry {
        #[cbor(n = 0)]
        name: Name,
    },
}

impl sesame_types::v1::exact::Payload for MacOsAction {
    type Storage = Vec<u8>;
}

impl NativeIntent for MacOsAction {
    type Durable = Self;

    fn durable(&self) -> &Self {
        self
    }

    fn replay(stored: &Self) -> Result<Self, ReplayError> {
        Ok(stored.try_clone()?)
    }

    fn reclaim(self) {
        drop(self);
    }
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
fn device_of(native: &impl Native, volume: ResourceUuid) -> Result<String, BackendError> {
    let listing = native.apfs_list().map_err(diskutil)?;
    apfs::volume_by_uuid(&listing, *volume.as_uuid())
        .map(|located| located.volume.device_identifier)
        .ok_or_else(|| BackendError::Inconsistent {
            detail: format!(
                "APFS volume {} is not listed by diskutil; the action has no volume to \
                 act on",
                volume.as_uuid()
            ),
        })
}

/// Refuse unless the host shows `volume` mounted at `path`.
fn require_mounted(
    native: &impl Native,
    volume: ResourceUuid,
    path: &Path,
) -> Result<(), BackendError> {
    match native.mounted_at(path).map_err(diskutil)? {
        MountedAt::Volume { volume_uuid, .. } if volume_uuid == *volume.as_uuid() => Ok(()),
        other => Err(BackendError::Inconsistent {
            detail: format!(
                "{} holds {other:?}, not APFS volume {}; nothing is changed there",
                path.display(),
                volume.as_uuid()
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
                .create_volume(
                    container_reference.as_str(),
                    reserved_name.as_str(),
                    *case_sensitive,
                )
                .map_err(diskutil)?;
        }
        MacOsAction::RenameVolume { volume, name } => {
            let (_, volume) = volume.resolve(established)?;
            native
                .rename_volume(&device_of(native, volume)?, name.as_str())
                .map_err(diskutil)?;
        }
        MacOsAction::RecordEnrollment {
            volume,
            label,
            mount_point,
        } => record_enrollment(
            enrollment,
            volume.resolve(established)?,
            label.as_str(),
            Path::new(mount_point.as_str()),
        )?,
        MacOsAction::WriteSyntheticEntry { name } => {
            return write_synthetic_entry(native, roots, name.as_str());
        }
        MacOsAction::WriteFstabEntry {
            volume,
            mount_point,
        } => write_fstab_entry(roots, volume.resolve(established)?.1, mount_point.as_str())?,
        MacOsAction::Unmount {
            volume,
            path,
            force,
        } => unmount(native, *volume, Path::new(path.as_str()), *force)?,
        MacOsAction::Mount {
            volume,
            mount_point,
        } => {
            let (_, volume) = volume.resolve(established)?;
            native
                .mount(*volume.as_uuid(), Path::new(mount_point.as_str()))
                .map_err(diskutil)?;
        }
        MacOsAction::EnableOwnership { volume } => {
            enable_ownership(native, volume.resolve(established)?.1)?;
        }
        MacOsAction::SetRootOwnership {
            volume,
            mount_point,
            uid,
            gid,
            mode,
        } => {
            let (_, volume) = volume.resolve(established)?;
            let mount_point = Path::new(mount_point.as_str());
            require_mounted(native, volume, mount_point)?;
            native.set_root_ownership(mount_point, *uid, *gid, *mode)?;
        }
        MacOsAction::EnsureBootService => ensure_boot_service(native, roots)?,
        MacOsAction::RemoveBootService => remove_boot_service(native, roots)?,
        MacOsAction::RemoveFstabEntry { mount_point } => {
            let directory = roots.configuration()?;
            reconcile_text(&directory, fstab::FSTAB, |current| {
                fstab::without_entry(current, mount_point.as_str())
            })?;
        }
        MacOsAction::DeleteVolume { volume } => delete_volume(native, *volume)?,
        MacOsAction::ForgetEnrollment => enrollment.forget()?,
        MacOsAction::RemoveSyntheticEntry { name } => {
            let directory = roots.configuration()?;
            reconcile_text(&directory, synthetic::SYNTHETIC_CONF, |current| {
                synthetic::without_entry(current, name.as_str())
            })?;
        }
    }
    Ok(ActionOutcome::Executed)
}

/// [`MacOsAction::WriteFstabEntry`] naming `volume` at `mount_point`, which
/// `fstab` names as the text it is.
fn write_fstab_entry(
    roots: &MacOsRoots,
    volume: ResourceUuid,
    mount_point: &str,
) -> Result<(), BackendError> {
    let directory = roots.configuration()?;
    let uuid = volume.as_uuid().as_hyphenated().to_string();
    reconcile_text(&directory, fstab::FSTAB, |current| {
        fstab::with_entry(current, &uuid, mount_point)
    })?;
    Ok(())
}

/// [`MacOsAction::Unmount`] of `volume` from `path`, where the host shows
/// it mounted; whether or not it is in use, when `force` is set.
fn unmount(
    native: &impl Native,
    volume: ResourceUuid,
    path: &Path,
    force: bool,
) -> Result<(), BackendError> {
    require_mounted(native, volume, path)?;
    let unmounted = if force {
        native.force_unmount(path)
    } else {
        native.unmount(path)
    };
    unmounted.map_err(diskutil)
}

/// [`MacOsAction::RecordEnrollment`] of the resolved `(container, volume)`.
fn record_enrollment(
    enrollment: &impl EnrollmentRecord,
    (container_uuid, volume_uuid): (ResourceUuid, ResourceUuid),
    label: &str,
    mount_point: &Path,
) -> Result<(), BackendError> {
    enrollment.record(&EnrolledVolume {
        identity: StorageIdentity::Apfs {
            container_uuid,
            volume_uuid,
        },
        label: label.to_owned(),
        mount_point: mount_point.to_owned(),
    })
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
        Ok(()) => ActionOutcome::Executed,
        Err(error) => {
            tracing::warn!(
                errno = sesame_types::v1::PrivateCause::errno(&error),
                exit_code = error.exit_code(),
                "synthetic entry deferred to reboot"
            );
            ActionOutcome::Deferred(DeferralReason::RebootRequired)
        }
    })
}

/// [`MacOsAction::EnableOwnership`] on `volume`, where it is not enabled.
fn enable_ownership(native: &impl Native, volume: ResourceUuid) -> Result<(), BackendError> {
    let device = device_of(native, volume)?;
    if native
        .volume_info(&device)
        .map_err(diskutil)?
        .global_permissions_enabled
    {
        return Ok(());
    }
    native.enable_ownership(&device).map_err(diskutil)
}

/// [`MacOsAction::EnsureBootService`].
fn ensure_boot_service(native: &impl Native, roots: &MacOsRoots) -> Result<(), BackendError> {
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
    Ok(())
}

/// [`MacOsAction::RemoveBootService`].
fn remove_boot_service(native: &impl Native, roots: &MacOsRoots) -> Result<(), BackendError> {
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
    Ok(())
}

/// [`MacOsAction::DeleteVolume`] of `volume`, refused while it is mounted.
fn delete_volume(native: &impl Native, volume: ResourceUuid) -> Result<(), BackendError> {
    let device = device_of(native, volume)?;
    let info = native.volume_info(&device).map_err(diskutil)?;
    if let Some(mounted) = info.mount_point.filter(|path| !path.as_os_str().is_empty()) {
        return Err(BackendError::Inconsistent {
            detail: format!(
                "APFS volume {} is mounted at {}; a mounted volume is not deleted; \
                 nothing is deleted",
                volume.as_uuid(),
                mounted.display()
            ),
        });
    }
    native.delete_volume(&device).map_err(diskutil)
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::condition::literals::{
        AUTOMOUNT, CONTAINER, CONTAINER_BYTES, ESTABLISHED, VOLUME, VOLUME_BYTES, WORKSPACE, at,
        id, known, known_bytes, named, recorded,
    };
    use sesame_types::v1::exact::test_seams::{complete, refuses, wire_cases};

    /// Every action as the journal records it, one literal per variant in
    /// the order of their numbers: a variant added without its literal is
    /// the number after the last, which the table requires refused. No
    /// action carries a device node: a volume is its identity or what the
    /// operation establishes, and a container reference is one name.
    #[expect(
        clippy::too_many_lines,
        reason = "one table: a literal per variant, in the order of their numbers"
    )]
    fn every_variant() -> Vec<(Vec<u8>, MacOsAction)> {
        let known_bytes = known_bytes();
        vec![
            (
                recorded(
                    0,
                    4,
                    &[
                        b"\x00",
                        CONTAINER_BYTES,
                        b"\x01\x45disk3\x02\x4bWorkspace-0\x03\xf4",
                    ],
                ),
                MacOsAction::CreateVolume {
                    container: id(CONTAINER),
                    container_reference: named("disk3"),
                    reserved_name: named("Workspace-0"),
                    case_sensitive: false,
                },
            ),
            (
                recorded(1, 2, &[b"\x00", ESTABLISHED, b"\x01\x49Workspace"]),
                MacOsAction::RenameVolume {
                    volume: VolumeRef::Established,
                    name: named("Workspace"),
                },
            ),
            (
                recorded(
                    2,
                    3,
                    &[b"\x00", &known_bytes, b"\x01\x49Workspace\x02", WORKSPACE],
                ),
                MacOsAction::RecordEnrollment {
                    volume: known(),
                    label: named("Workspace"),
                    mount_point: at("/workspace"),
                },
            ),
            (
                recorded(3, 1, &[b"\x00\x49workspace"]),
                MacOsAction::WriteSyntheticEntry {
                    name: named("workspace"),
                },
            ),
            (
                recorded(4, 2, &[b"\x00", &known_bytes, b"\x01", WORKSPACE]),
                MacOsAction::WriteFstabEntry {
                    volume: known(),
                    mount_point: at("/workspace"),
                },
            ),
            (
                recorded(
                    5,
                    3,
                    &[b"\x00", VOLUME_BYTES, b"\x01", AUTOMOUNT, b"\x02\xf4"],
                ),
                MacOsAction::Unmount {
                    volume: id(VOLUME),
                    path: at("/Volumes/Workspace"),
                    force: false,
                },
            ),
            (
                recorded(6, 2, &[b"\x00", &known_bytes, b"\x01", WORKSPACE]),
                MacOsAction::Mount {
                    volume: known(),
                    mount_point: at("/workspace"),
                },
            ),
            (
                recorded(7, 1, &[b"\x00", &known_bytes]),
                MacOsAction::EnableOwnership { volume: known() },
            ),
            (
                recorded(
                    8,
                    5,
                    &[
                        b"\x00",
                        ESTABLISHED,
                        b"\x01",
                        WORKSPACE,
                        b"\x02\x19\x01\xf5\x03\x14\x04\x19\x01\xed",
                    ],
                ),
                MacOsAction::SetRootOwnership {
                    volume: VolumeRef::Established,
                    mount_point: at("/workspace"),
                    uid: 501,
                    gid: 20,
                    mode: PermissionMode::new(0o755).unwrap(),
                },
            ),
            (vec![0x09], MacOsAction::EnsureBootService),
            (vec![0x0a], MacOsAction::RemoveBootService),
            (
                recorded(11, 1, &[b"\x00", WORKSPACE]),
                MacOsAction::RemoveFstabEntry {
                    mount_point: at("/workspace"),
                },
            ),
            (
                recorded(12, 1, &[b"\x00", VOLUME_BYTES]),
                MacOsAction::DeleteVolume { volume: id(VOLUME) },
            ),
            (vec![0x0d], MacOsAction::ForgetEnrollment),
            (
                recorded(14, 1, &[b"\x00\x49workspace"]),
                MacOsAction::RemoveSyntheticEntry {
                    name: named("workspace"),
                },
            ),
        ]
    }

    #[test]
    fn every_action_is_recorded_under_its_number() {
        let all = every_variant();
        assert_eq!(all.len(), 15);
        let cases: Vec<(&[u8], MacOsAction)> = all
            .iter()
            .map(|(wire, action)| (wire.as_slice(), action.clone()))
            .collect();
        wire_cases(&cases);
        // Each is replayed from the record that lends it, into storage of
        // its own, and both are reclaimed.
        for (wire, action) in &all {
            complete(wire, |stored: &MacOsAction| {
                let replayed = MacOsAction::replay(stored).unwrap();
                assert_eq!(&replayed, action);
                replayed.reclaim();
            });
        }
        let (wire, _) = &all[3];
        complete(wire, |stored: &MacOsAction| {
            let replayed = MacOsAction::replay(stored).unwrap();
            let (
                MacOsAction::WriteSyntheticEntry { name: copy },
                MacOsAction::WriteSyntheticEntry { name: lent },
            ) = (&replayed, stored)
            else {
                panic!("expected a synthetic entry, got {stored:?}");
            };
            assert_ne!(copy.as_str().as_ptr(), lent.as_str().as_ptr());
        });
    }

    /// What replay refused of a decoded action is now no action: a field
    /// no action has (a device node beside a mount), a name that reaches
    /// another directory, and the nil volume are each refused where they
    /// are read.
    #[test]
    fn a_record_outside_the_native_domain_is_no_action() {
        // `[6, {0: 1, 1: "/workspace", 2: "disk3s7"}]`
        refuses::<MacOsAction>(&recorded(
            6,
            3,
            &[b"\x00", ESTABLISHED, b"\x01", WORKSPACE, b"\x02\x47disk3s7"],
        ));
        refuses::<MacOsAction>(&recorded(3, 1, &[b"\x00\x48../other"]));
        refuses::<MacOsAction>(&recorded(12, 1, &[b"\x00\x50", &[0; 16]]));
        assert!(Name::new("../other").is_err());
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
