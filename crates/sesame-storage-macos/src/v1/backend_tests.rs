//! The backend against a modelled host.
//!
//! [`Mac`] is a host as [`Native`] shows one: containers and volumes,
//! what is mounted where, the synthetic directories, the mount root's
//! owner and mode, and launchd's registrations. Each native call changes
//! the model the way the mechanism changes a host, and refuses what the
//! mechanism refuses. The system configuration files are real files in
//! directories the test owns, under the test's own custody, so
//! `synthetic.conf`, `fstab` and the `LaunchDaemon` plist are written and
//! read by the code that writes and reads them on an installed system.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use sesame_storage_backend::v1::conformance::{self, Converged, Violation};
use sesame_storage_backend::v1::enrollment::EnrolledVolume;
use sesame_storage_backend::v1::specification::OwnerAccount;
use sesame_storage_types::v1::outcome::DeferralReason;
use sesame_storage_types::v1::policy::ConflictResolution;
use sesame_storage_types::v1::scope::AccountName;
use sesame_storage_types::v1::specification::PermissionMode;
use sesame_storage_types::v1::state::StorageAvailability;
use uuid::Uuid;

use super::super::boot::{LaunchctlError, ServiceRegistration};
use super::super::condition::VolumeRef;
use super::super::diskutil::{ApfsContainer, ApfsVolume, DiskUtilError, DiskUtilInfo, DiskUuid};
use super::super::fstab;
use super::super::synthetic::MaterializationError;
use super::*;

const STARTUP_CONTAINER: u128 = 0xC621_463F_3A0E_4B83_B07C_3E3F_1A12_B7D9;
const STARTUP_REFERENCE: &str = "disk3";
const OWNER: OwnerAccount = OwnerAccount { uid: 501, gid: 20 };

struct Fixed;

impl AccountResolver for Fixed {
    fn resolve(&self, _: &str) -> Result<Option<OwnerAccount>, BackendError> {
        Ok(Some(OWNER))
    }
}

/// An enrollment record a test can read beside the backend that keeps it.
#[derive(Clone, Default)]
struct Recorded(Arc<Mutex<Option<EnrolledVolume>>>);

impl Recorded {
    fn now(&self) -> Option<EnrolledVolume> {
        self.0.lock().unwrap().clone()
    }
}

impl EnrollmentRecord for Recorded {
    fn load(&self) -> Result<Option<EnrolledVolume>, BackendError> {
        Ok(self.now())
    }

    fn record(&self, volume: &EnrolledVolume) -> Result<(), BackendError> {
        *self.0.lock().unwrap() = Some(volume.clone());
        Ok(())
    }

    fn forget(&self) -> Result<(), BackendError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }

    fn location(&self) -> PathBuf {
        PathBuf::from("/model/enrollment")
    }
}

#[derive(Debug, Clone)]
struct Volume {
    uuid: Uuid,
    device: String,
    name: String,
    system: bool,
    ownership: bool,
}

#[derive(Default)]
struct Host {
    volumes: Vec<Volume>,
    mounts: BTreeMap<PathBuf, Uuid>,
    /// Synthetic directories that exist at the root.
    directories: BTreeSet<String>,
    /// Owner and mode of each mounted volume's root.
    roots: BTreeMap<Uuid, (u32, u32, PermissionMode)>,
    services: BTreeSet<String>,
    created: u32,
    bootouts: u32,
    /// `apfs.util -t` fails: the entry waits for a reboot.
    materialization_failure: Option<MaterializationError>,
}

/// The modelled host. Clones share one host.
#[derive(Clone)]
struct Mac {
    host: Arc<Mutex<Host>>,
    /// Where the test keeps `synthetic.conf`, which `apfs.util` reads.
    configuration: PathBuf,
}

fn mode(bits: u32) -> PermissionMode {
    PermissionMode::new(bits).unwrap()
}

fn refused(subcommand: &'static str, stderr: impl Into<String>) -> DiskUtilError {
    DiskUtilError::NonZero {
        subcommand,
        status: Some(1),
        stderr: stderr.into(),
    }
}

impl Mac {
    fn with<T>(&self, read: impl FnOnce(&mut Host) -> T) -> T {
        read(&mut self.host.lock().unwrap())
    }

    /// A volume that exists before the backend acts.
    fn add_volume(&self, uuid: u128, name: &str) -> Uuid {
        let uuid = Uuid::from_u128(uuid);
        self.with(|host| {
            let device = format!("{STARTUP_REFERENCE}s{}", host.volumes.len() + 1);
            host.volumes.push(Volume {
                uuid,
                device,
                name: name.to_owned(),
                system: false,
                ownership: true,
            });
        });
        uuid
    }

    fn named(&self, name: &str) -> Vec<Uuid> {
        self.with(|host| {
            host.volumes
                .iter()
                .filter(|volume| volume.name == name)
                .map(|volume| volume.uuid)
                .collect()
        })
    }
}

impl Native for Mac {
    fn apfs_list(&self) -> Result<DiskUtilApfsList, DiskUtilError> {
        self.with(|host| {
            Ok(DiskUtilApfsList {
                containers: vec![ApfsContainer {
                    container_reference: STARTUP_REFERENCE.into(),
                    container_uuid: Some(DiskUuid(Uuid::from_u128(STARTUP_CONTAINER))),
                    volumes: host
                        .volumes
                        .iter()
                        .map(|volume| ApfsVolume {
                            name: Some(volume.name.clone()),
                            volume_uuid: Some(DiskUuid(volume.uuid)),
                            device_identifier: volume.device.clone(),
                            file_vault: Some(false),
                            locked: Some(false),
                            roles: if volume.system {
                                vec!["System".into()]
                            } else {
                                Vec::new()
                            },
                        })
                        .collect(),
                }],
            })
        })
    }

    fn volume_info(&self, device_identifier: &str) -> Result<DiskUtilInfo, DiskUtilError> {
        self.with(|host| {
            let volume = host
                .volumes
                .iter()
                .find(|volume| volume.device == device_identifier)
                .ok_or_else(|| refused("info", format!("no disk {device_identifier}")))?;
            Ok(DiskUtilInfo {
                parent_whole_disk: STARTUP_REFERENCE.into(),
                global_permissions_enabled: volume.ownership,
                mount_point: host
                    .mounts
                    .iter()
                    .find(|(_, mounted)| **mounted == volume.uuid)
                    .map(|(path, _)| path.clone()),
                volume_uuid: Some(DiskUuid(volume.uuid)),
                volume_name: Some(volume.name.clone()),
                file_vault: false,
                locked: false,
                device_identifier: volume.device.clone(),
                apfs_container_reference: STARTUP_REFERENCE.into(),
                apfs_container_uuid: Some(DiskUuid(Uuid::from_u128(STARTUP_CONTAINER))),
            })
        })
    }

    fn mounted_at(&self, path: &Path) -> Result<MountedAt, DiskUtilError> {
        self.with(|host| {
            Ok(host
                .mounts
                .get(path)
                .map_or(MountedAt::Nothing, |volume| MountedAt::Volume {
                    volume_uuid: *volume,
                    container_uuid: Some(Uuid::from_u128(STARTUP_CONTAINER)),
                }))
        })
    }

    fn create_volume(
        &self,
        container_reference: &str,
        name: &str,
        _case_sensitive: bool,
    ) -> Result<(), DiskUtilError> {
        if container_reference != STARTUP_REFERENCE {
            return Err(refused(
                "apfs addVolume",
                format!("no container {container_reference}"),
            ));
        }
        self.with(|host| {
            host.created += 1;
            host.volumes.push(Volume {
                uuid: Uuid::from_u128(
                    0xB000_0000_0000_4000_8000_0000_0000_0000 + u128::from(host.created),
                ),
                device: format!("{STARTUP_REFERENCE}s{}", 100 + host.created),
                name: name.to_owned(),
                system: false,
                // A new volume does not honor ownership until it is
                // enabled.
                ownership: false,
            });
        });
        Ok(())
    }

    fn rename_volume(&self, device_identifier: &str, name: &str) -> Result<(), DiskUtilError> {
        self.with(|host| {
            let volume = host
                .volumes
                .iter_mut()
                .find(|volume| volume.device == device_identifier)
                .ok_or_else(|| refused("rename", format!("no disk {device_identifier}")))?;
            volume.name = name.to_owned();
            Ok(())
        })
    }

    fn enable_ownership(&self, device_identifier: &str) -> Result<(), DiskUtilError> {
        self.with(|host| {
            let volume = host
                .volumes
                .iter_mut()
                .find(|volume| volume.device == device_identifier)
                .ok_or_else(|| {
                    refused("enableOwnership", format!("no disk {device_identifier}"))
                })?;
            volume.ownership = true;
            Ok(())
        })
    }

    fn delete_volume(&self, device_identifier: &str) -> Result<(), DiskUtilError> {
        self.with(|host| {
            let uuid = host
                .volumes
                .iter()
                .find(|volume| volume.device == device_identifier)
                .map(|volume| volume.uuid)
                .ok_or_else(|| {
                    refused("apfs deleteVolume", format!("no disk {device_identifier}"))
                })?;
            if host.mounts.values().any(|mounted| *mounted == uuid) {
                return Err(refused("apfs deleteVolume", "the volume is in use"));
            }
            host.volumes.retain(|volume| volume.uuid != uuid);
            host.roots.remove(&uuid);
            Ok(())
        })
    }

    fn mount(&self, volume: Uuid, mount_point: &Path) -> Result<(), DiskUtilError> {
        self.with(|host| {
            let name = mount_point.file_name().and_then(|name| name.to_str());
            let under_volumes = mount_point.starts_with("/Volumes");
            if !under_volumes && !name.is_some_and(|name| host.directories.contains(name)) {
                return Err(refused("mount", "the mount point does not exist"));
            }
            if !host.volumes.iter().any(|listed| listed.uuid == volume) {
                return Err(refused("mount", format!("no volume {volume}")));
            }
            if host.mounts.contains_key(mount_point) || host.mounts.values().any(|m| *m == volume) {
                return Err(refused("mount", "already mounted"));
            }
            host.mounts.insert(mount_point.to_path_buf(), volume);
            Ok(())
        })
    }

    fn unmount(&self, path: &Path) -> Result<(), DiskUtilError> {
        self.with(|host| {
            host.mounts
                .remove(path)
                .map(|_| ())
                .ok_or_else(|| refused("unmount", "nothing is mounted there"))
        })
    }

    fn force_unmount(&self, path: &Path) -> Result<(), DiskUtilError> {
        self.unmount(path)
    }

    fn materialize_synthetic(&self) -> Result<(), MaterializationError> {
        if let Some(error) = self.with(|host| host.materialization_failure.take()) {
            return Err(error);
        }
        let contents = std::fs::read_to_string(self.configuration.join("synthetic.conf"))?;
        self.with(|host| {
            for line in contents.lines() {
                let line = line.trim();
                if !line.is_empty() && !line.starts_with('#') && !line.contains('\t') {
                    host.directories.insert(line.to_owned());
                }
            }
        });
        Ok(())
    }

    fn mount_point_exists(&self, name: &str) -> bool {
        self.with(|host| host.directories.contains(name))
    }

    fn root_node(&self, mount_point: &Path) -> Result<Node, BackendError> {
        self.with(|host| {
            let directory = |(uid, gid, mode)| Node::Directory { uid, gid, mode };
            // A volume's root is root's until it is given away; so is the
            // synthetic directory under it.
            let unowned = (0, 0, mode(0o755));
            if let Some(volume) = host.mounts.get(mount_point) {
                return Ok(directory(*host.roots.get(volume).unwrap_or(&unowned)));
            }
            let name = mount_point.file_name().and_then(|name| name.to_str());
            Ok(
                if name.is_some_and(|name| host.directories.contains(name)) {
                    directory(unowned)
                } else {
                    Node::Absent
                },
            )
        })
    }

    fn set_root_ownership(
        &self,
        mount_point: &Path,
        uid: u32,
        gid: u32,
        mode: PermissionMode,
    ) -> Result<(), BackendError> {
        self.with(|host| {
            let volume = *host
                .mounts
                .get(mount_point)
                .ok_or_else(|| BackendError::Io {
                    operation: "open mount root",
                    source: std::io::ErrorKind::NotFound.into(),
                })?;
            host.roots.insert(volume, (uid, gid, mode));
            Ok(())
        })
    }

    fn service_registration(&self, label: &str) -> Result<ServiceRegistration, LaunchctlError> {
        Ok(if self.with(|host| host.services.contains(label)) {
            ServiceRegistration::Loaded
        } else {
            ServiceRegistration::Absent
        })
    }

    fn bootstrap(&self, plist_path: &str) -> Result<(), LaunchctlError> {
        if !Path::new(plist_path).is_file() {
            return Err(LaunchctlError::NonZero {
                subcommand: "bootstrap",
                status: 5,
                stderr: format!("{plist_path}: no such file"),
            });
        }
        self.with(|host| host.services.insert(MOUNTER_LAUNCHD_LABEL.to_owned()));
        Ok(())
    }

    fn bootout(&self, label: &str) -> Result<(), LaunchctlError> {
        self.with(|host| {
            host.bootouts += 1;
            if host.services.remove(label) {
                Ok(())
            } else {
                Err(LaunchctlError::NonZero {
                    subcommand: "bootout",
                    status: 3,
                    stderr: "no such process".into(),
                })
            }
        })
    }
}

struct Fixture {
    _directory: sesame_platform_unix::v1::test_seams::CustodyRoot,
    configuration: PathBuf,
    launch_daemons: PathBuf,
    mac: Mac,
    enrollment: Recorded,
    backend: MacOsBackend<Recorded, Fixed, Mac>,
    spec: WorkspaceStorageSpec,
}

/// A Mac with its startup volume and nothing of the workspace on it.
fn fixture() -> Fixture {
    let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let base = directory.path();
    let (configuration, launch_daemons) = (base.join("etc"), base.join("LaunchDaemons"));
    for path in [&configuration, &launch_daemons] {
        std::fs::create_dir(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mac = Mac {
        host: Arc::default(),
        configuration: configuration.clone(),
    };
    mac.with(|host| {
        host.volumes.push(Volume {
            uuid: Uuid::from_u128(0x5151_0000_0000_4000_8000_0000_0000_0001),
            device: format!("{STARTUP_REFERENCE}s1"),
            name: "Macintosh HD".into(),
            system: true,
            ownership: true,
        });
    });
    let enrollment = Recorded::default();
    let backend = MacOsBackend::at(
        Path::new("/workspace"),
        MacOsRoots::held_by_this_user(configuration.clone(), launch_daemons.clone()),
        enrollment.clone(),
        Fixed,
        mac.clone(),
    )
    .unwrap();
    Fixture {
        _directory: directory,
        configuration,
        launch_daemons,
        mac,
        enrollment,
        backend,
        spec: WorkspaceStorageSpec::default_for_user(AccountName::new("test").unwrap()),
    }
}

impl Fixture {
    fn converge(&self) -> Result<Converged, Violation> {
        conformance::converge(&self.backend, &self.spec, &OperationId::generate())
    }

    /// The identifiers applied, without their order prefix.
    fn applied(&self) -> Vec<String> {
        self.converge()
            .unwrap()
            .applied
            .iter()
            .map(|id| id.split_once('-').unwrap().1.to_owned())
            .collect()
    }

    /// The one volume under the display label.
    fn workspace_volume(&self) -> Uuid {
        let named = self.mac.named("Workspace");
        assert_eq!(named.len(), 1, "one volume named Workspace: {named:?}");
        named.into_iter().next().unwrap()
    }

    fn plist(&self) -> PathBuf {
        self.launch_daemons
            .join(evidence::mounter_plist_name().unwrap())
    }

    fn fstab(&self) -> String {
        std::fs::read_to_string(self.configuration.join(fstab::FSTAB)).unwrap()
    }
}

const ESTABLISHMENT: [&str; 9] = [
    "create-volume",
    "rename-volume",
    "enroll",
    "synthetic-entry",
    "fstab-entry",
    "mount",
    "enable-ownership",
    "root-ownership",
    "boot-service",
];

#[test]
fn mount_point_must_be_a_single_root_component() {
    let f = fixture();
    let at = |path: &str| {
        MacOsBackend::at(
            Path::new(path),
            MacOsRoots::installed(),
            Recorded::default(),
            Fixed,
            f.mac.clone(),
        )
    };
    assert!(at("/workspace").is_ok());
    assert!(at("/mnt/workspace").is_err());
    assert!(at("workspace").is_err());
    // One component that is no name: nothing could be stated over it.
    assert!(at("/work\nspace").is_err());
}

/// What a host reports under the nil UUID is no volume: the mount point is
/// occupied by a filesystem without identity, and nothing is planned.
#[test]
fn a_mount_that_reports_the_nil_identity_is_unidentified_and_never_planned_against() {
    let f = fixture();
    f.mac.with(|host| {
        host.directories.insert("workspace".into());
        host.mounts.insert(PathBuf::from("/workspace"), Uuid::nil());
    });
    let (_, evidence) = f.backend.inspect(&f.spec).unwrap();
    assert_eq!(evidence.mount, MountEvidence::Unidentified);
    let error = f
        .backend
        .derive_plan(&f.spec, &evidence)
        .unwrap_err()
        .to_string();
    assert!(error.contains("reports no volume UUID"), "{error}");
}

#[test]
fn the_backend_holds_its_contract_from_a_host_with_no_volume_and_when_established() {
    let f = fixture();
    assert_eq!(f.applied(), ESTABLISHMENT);

    // The volume the operation created, under the display label, is the
    // one enrolled, named in fstab under the managed options, mounted,
    // and the owner's.
    let volume = f.workspace_volume();
    let identity = StorageIdentity::apfs(Uuid::from_u128(STARTUP_CONTAINER), volume).unwrap();
    assert_eq!(f.enrollment.now().unwrap().identity, identity);
    assert_eq!(
        f.fstab().lines().last().unwrap(),
        fstab::entry_line(&volume.to_string(), "/workspace")
    );
    f.mac.with(|host| {
        assert_eq!(host.mounts.get(Path::new("/workspace")), Some(&volume));
        assert_eq!(
            host.roots.get(&volume),
            Some(&(OWNER.uid, OWNER.gid, mode(0o755)))
        );
        assert!(host.services.contains(MOUNTER_LAUNCHD_LABEL));
        assert!(host.volumes.iter().all(|listed| listed.ownership));
    });
    assert_eq!(
        std::fs::read_to_string(f.plist()).unwrap(),
        evidence::rendered_mounter_plist()
    );

    assert_eq!(
        f.applied(),
        Vec::<String>::new(),
        "an established host applies nothing"
    );
    let (state, _) = f.backend.inspect(&f.spec).unwrap();
    assert_eq!(state.availability, StorageAvailability::Available);
}

#[test]
fn an_action_of_a_creating_plan_has_no_volume_until_its_creation_is_established() {
    let f = fixture();
    let rename = MacOsAction::RenameVolume {
        volume: VolumeRef::Established,
        name: Name::new("Workspace").unwrap(),
    };
    let error = f
        .backend
        .apply_action(&rename, None)
        .unwrap_err()
        .to_string();
    assert!(error.contains("has established none"), "{error}");
    assert_eq!(f.mac.named("Workspace"), Vec::<Uuid>::new());
    assert_eq!(f.mac.with(|host| host.created), 0);
}

#[test]
fn a_volume_that_carries_the_label_is_a_conflict_unless_the_specification_adopts_it() {
    let mut f = fixture();
    let found = f
        .mac
        .add_volume(0xA1B2_C3D4_E5F6_4890_ABCD_EF12_3456_7890, "Workspace");
    f.mac.with(|host| {
        host.mounts
            .insert(PathBuf::from("/Volumes/Workspace"), found)
    });

    let (state, evidence) = f.backend.inspect(&f.spec).unwrap();
    assert_eq!(state.availability, StorageAvailability::Conflicting);
    let error = f
        .backend
        .derive_plan(&f.spec, &evidence)
        .unwrap_err()
        .to_string();
    assert!(error.contains("conflict_resolution = Reject"), "{error}");

    f.spec.conflict_resolution = ConflictResolution::AdoptIfValid;
    assert_eq!(
        f.applied(),
        [
            "enroll",
            "synthetic-entry",
            "fstab-entry",
            "unmount-automount",
            "mount",
            "root-ownership",
            "boot-service",
        ]
    );
    assert_eq!(f.mac.named("Workspace"), [found], "nothing is created");
    f.mac.with(|host| {
        assert_eq!(host.mounts.len(), 1);
        assert_eq!(host.mounts.get(Path::new("/workspace")), Some(&found));
    });
}

#[test]
fn a_purge_removes_everything_establishing_wrote_and_then_plans_nothing() {
    let mut f = fixture();
    f.converge().unwrap();
    f.spec.destruction = DestructionPolicy::PurgeAll;
    assert_eq!(
        f.applied(),
        [
            "remove-boot-service",
            "remove-fstab-entry",
            "unmount-volume",
            "delete-volume",
            "forget-enrollment",
            "remove-synthetic-entry",
        ]
    );
    assert_eq!(f.mac.named("Workspace"), Vec::<Uuid>::new());
    assert!(f.enrollment.now().is_none());
    assert_eq!(f.fstab(), "");
    assert!(!f.plist().exists());
    f.mac.with(|host| {
        assert!(host.mounts.is_empty());
        assert!(host.services.is_empty());
        assert_eq!(host.volumes.len(), 1, "the startup volume is left");
    });
    assert_eq!(
        f.applied(),
        Vec::<String>::new(),
        "a purged host applies nothing"
    );
}

#[test]
fn a_purge_leaves_a_volume_that_only_carries_the_label() {
    let mut f = fixture();
    let found = f
        .mac
        .add_volume(0xA1B2_C3D4_E5F6_4890_ABCD_EF12_3456_7890, "Workspace");
    f.spec.conflict_resolution = ConflictResolution::AdoptIfValid;
    f.spec.destruction = DestructionPolicy::PurgeAll;
    let (_, evidence) = f.backend.inspect(&f.spec).unwrap();
    let error = f
        .backend
        .derive_plan(&f.spec, &evidence)
        .unwrap_err()
        .to_string();
    assert!(error.contains("nothing is deleted"), "{error}");
    assert_eq!(f.mac.named("Workspace"), [found]);
}

#[test]
fn a_mounted_volume_is_not_deleted() {
    let f = fixture();
    f.converge().unwrap();
    let volume = f.workspace_volume();
    let error = f
        .backend
        .apply_action(
            &MacOsAction::DeleteVolume {
                volume: ResourceUuid::new(volume).unwrap(),
            },
            None,
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("mounted at /workspace"), "{error}");
    assert_eq!(f.mac.named("Workspace"), [volume]);
}

#[test]
fn a_service_registered_from_another_plist_is_removed_before_the_plist_is_replaced() {
    let f = fixture();
    f.converge().unwrap();
    // An earlier version in the plist's place, put there through the
    // custody the backend keeps the directory in.
    TrustedDirectory::open(&f.launch_daemons, CustodyPolicy::user_configuration())
        .unwrap()
        .replace_file(
            evidence::mounter_plist_name().unwrap(),
            b"<plist>an earlier version</plist>",
        )
        .unwrap();

    assert_eq!(f.applied(), ["boot-service"]);
    assert_eq!(f.mac.with(|host| host.bootouts), 1);
    assert!(
        f.mac
            .with(|host| host.services.contains(MOUNTER_LAUNCHD_LABEL))
    );
    assert_eq!(
        std::fs::read_to_string(f.plist()).unwrap(),
        evidence::rendered_mounter_plist()
    );
}

#[test]
fn a_synthetic_entry_that_is_not_materialized_defers_to_a_reboot() {
    for (failure, errno, exit_code) in [
        (
            MaterializationError::from(std::io::Error::from_raw_os_error(13)),
            Some(13),
            None,
        ),
        (
            MaterializationError::from(std::io::Error::other("private-native-subject")),
            None,
            None,
        ),
        (MaterializationError::Exit(Some(1)), None, Some(1)),
        (MaterializationError::Exit(None), None, None),
    ] {
        assert_eq!(sesame_types::v1::PrivateCause::errno(&failure), errno);
        assert_eq!(failure.exit_code(), exit_code);
        for rendered in [
            failure.to_string(),
            format!("{failure:#}"),
            format!("{failure:?}"),
            format!("{failure:#?}"),
        ] {
            assert!(!rendered.contains("private-native-subject"));
        }
        if let MaterializationError::Io(cause) = &failure {
            assert!(cause.inspect::<std::io::Error>().is_some());
            assert!(std::error::Error::source(cause).is_none());
        }
        let f = fixture();
        f.mac
            .with(|host| host.materialization_failure = Some(failure));
        assert!(matches!(
            f.converge(),
            Err(Violation::Deferred {
                reason: DeferralReason::RebootRequired,
                action_id,
            }) if action_id.as_str() == "03-synthetic-entry"
        ));
        let contents = std::fs::read_to_string(f.configuration.join("synthetic.conf")).unwrap();
        assert_eq!(
            contents.lines().filter(|line| *line == "workspace").count(),
            1
        );
        f.mac.with(|host| {
            assert!(host.materialization_failure.is_none());
            assert!(!host.directories.contains("workspace"));
            assert!(host.mounts.is_empty());
        });
    }
}

#[test]
fn an_enrollment_for_another_mount_point_is_refused_and_left_as_it_is() {
    let f = fixture();
    let elsewhere = EnrolledVolume {
        identity: StorageIdentity::apfs(Uuid::from_u128(STARTUP_CONTAINER), Uuid::from_u128(7))
            .unwrap(),
        label: "Workspace".into(),
        mount_point: PathBuf::from("/elsewhere"),
    };
    f.enrollment.record(&elsewhere).unwrap();
    let error = f.backend.inspect(&f.spec).unwrap_err().to_string();
    assert!(error.contains("/elsewhere"), "{error}");
    assert_eq!(f.enrollment.now(), Some(elsewhere));
}

/// A mode's domain holds the set-ID and sticky bits a host can report; a
/// specification that asks for one is refused before the host is read.
#[test]
fn a_requested_mode_with_set_id_or_sticky_bits_is_refused_before_anything_is_inspected() {
    let mut f = fixture();
    f.spec.root_mode = mode(0o1755);
    let error = f.backend.inspect(&f.spec).unwrap_err().to_string();
    assert!(error.contains("set-ID or sticky bits"), "{error}");
}

#[test]
fn a_specification_that_purges_to_recreate_is_refused_before_anything_is_inspected() {
    let mut f = fixture();
    f.spec.conflict_resolution = ConflictResolution::PurgeAndRecreate;
    let error = f.backend.inspect(&f.spec).unwrap_err().to_string();
    assert!(error.contains("PurgeAndRecreate"), "{error}");
}
