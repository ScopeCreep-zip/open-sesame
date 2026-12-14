//! Typed, journaled conditions on macOS workspace storage.
//!
//! Each variant is one fact re-observable from fresh evidence at any
//! later time, including after a crash, a helper restart, or a reboot.
//! Conditions carry stable identity (UUIDs, the reserved creation
//! name, the canonical mount name), never device nodes or display
//! labels alone, so a persisted condition cannot be satisfied by a
//! different volume that happens to share a label.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sesame_storage_backend::v1::BackendError;
use sesame_storage_types::v1::identity::StorageIdentity;
use uuid::Uuid;

/// The volume an action or a condition is about.
///
/// A plan made for a volume that exists names it by the identity its
/// evidence holds. A plan that creates the volume has no identity to
/// name: the identity exists once the volume does. Its later actions
/// name the volume the operation establishes, and the backend resolves
/// that from the identity the driver hands every call (the one the
/// creation's postcondition observes, kept in the driver's durable
/// record). No journaled action carries a placeholder identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum VolumeRef {
    /// The volume `volume` of container `container`.
    Known { container: Uuid, volume: Uuid },
    /// The volume the operation establishes.
    Established,
}

impl VolumeRef {
    /// The container and volume UUIDs this reference names, given the
    /// identity the operation holds.
    ///
    /// # Errors
    ///
    /// The reference is to what the operation establishes and the
    /// operation holds no APFS identity: its creation is not complete.
    pub fn resolve(
        self,
        established: Option<&StorageIdentity>,
    ) -> Result<(Uuid, Uuid), BackendError> {
        match (self, established) {
            (Self::Known { container, volume }, _) => Ok((container, volume)),
            (
                Self::Established,
                Some(StorageIdentity::Apfs {
                    container_uuid,
                    volume_uuid,
                }),
            ) => Ok((*container_uuid.as_uuid(), *volume_uuid.as_uuid())),
            (Self::Established, Some(other)) => Err(BackendError::Inconsistent {
                detail: format!(
                    "the operation establishes {other:?}, which is not an APFS volume; an \
                     action of the APFS backend has no volume to act on"
                ),
            }),
            (Self::Established, None) => Err(BackendError::Inconsistent {
                detail: "the action names the volume its operation establishes, and the \
                         operation has established none: the creation of the volume is not \
                         recorded as complete"
                    .into(),
            }),
        }
    }
}

/// A condition on the workspace storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MacOsCondition {
    /// No APFS volume anywhere is named `name`.
    NoVolumeNamed { name: String },
    /// Exactly one APFS volume is named `name`, in the container
    /// `container`, and it reports a volume UUID.
    UniqueVolumeNamed { container: Uuid, name: String },
    /// `volume` is listed, in its container.
    VolumeIdentity { volume: VolumeRef },
    /// `volume` is named `name`.
    VolumeNamed { volume: VolumeRef, name: String },
    /// Ownership (`GlobalPermissionsEnabled`) is enabled on `volume`.
    OwnershipEnabled { volume: VolumeRef },
    /// `synthetic.conf` contains (or, when `present` is false, does not
    /// contain) the plain directory entry `name`.
    SyntheticEntry { name: String, present: bool },
    /// The synthetic directory `/name` exists at the root.
    MountPointExists { name: String },
    /// `fstab` holds the managed entry naming `volume` for `mount_point`
    /// (or, when `present` is false, does not hold it).
    FstabEntry {
        mount_point: PathBuf,
        volume: VolumeRef,
        present: bool,
    },
    /// `fstab` names `volume` for `mount_point`, under the managed
    /// options or any other.
    FstabNames { mount_point: PathBuf, volume: Uuid },
    /// `fstab` has no entry for `mount_point`.
    NoFstabEntry { mount_point: PathBuf },
    /// Nothing is mounted at `path`.
    NothingMountedAt { path: PathBuf },
    /// `volume` is mounted at `mount_point`.
    MountedAt {
        mount_point: PathBuf,
        volume: VolumeRef,
    },
    /// The root of `volume`, mounted at `mount_point`, is owned by
    /// `uid:gid` with permission bits `mode`.
    RootOwnership {
        mount_point: PathBuf,
        volume: VolumeRef,
        uid: u32,
        gid: u32,
        mode: u32,
    },
    /// The enrollment records exactly `volume` and `mount_point`.
    Enrolled {
        volume: VolumeRef,
        mount_point: PathBuf,
    },
    /// The host is enrolled to mount an APFS volume at `mount_point`.
    EnrollmentRecorded { mount_point: PathBuf },
    /// The host is enrolled to no volume.
    NotEnrolled,
    /// `volume` is listed and `diskutil` reports it mounted nowhere.
    VolumeNotMounted { volume: Uuid },
    /// The boot mounter `LaunchDaemon` `label` is registered with launchd
    /// and the installed plist is the one this build renders.
    BootServiceCurrent { label: String },
    /// A `LaunchDaemon` `label` is registered, or a plist for it is
    /// installed, or both.
    BootServiceInstalled { label: String },
    /// No `LaunchDaemon` `label` is registered and no plist for it is
    /// installed.
    BootServiceAbsent { label: String },
    /// No volume with UUID `volume` exists.
    VolumeAbsent { volume: Uuid },
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTAINER: &str = "C621463F-3A0E-4B83-B07C-3E3F1A12B7D9";
    const VOLUME: &str = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890";

    fn known() -> VolumeRef {
        VolumeRef::Known {
            container: Uuid::parse_str(CONTAINER).unwrap(),
            volume: Uuid::parse_str(VOLUME).unwrap(),
        }
    }

    #[test]
    fn conditions_round_trip_and_reject_unknown_fields() {
        let condition = MacOsCondition::FstabEntry {
            mount_point: PathBuf::from("/workspace"),
            volume: VolumeRef::Established,
            present: true,
        };
        let json = serde_json::to_string(&condition).unwrap();
        assert_eq!(
            serde_json::from_str::<MacOsCondition>(&json).unwrap(),
            condition
        );
        let tampered = json.replacen("\"present\"", "\"present\":true,\"extra\"", 1);
        assert!(serde_json::from_str::<MacOsCondition>(&tampered).is_err());
    }

    #[test]
    fn identity_bearing_conditions_carry_uuids_not_labels() {
        let json = serde_json::to_string(&MacOsCondition::MountedAt {
            mount_point: PathBuf::from("/workspace"),
            volume: known(),
        })
        .unwrap();
        assert!(json.contains(&VOLUME.to_ascii_lowercase()));
        assert!(!json.contains("Workspace"));
    }

    #[test]
    fn a_volume_reference_is_an_identity_or_what_the_operation_establishes() {
        assert_eq!(
            serde_json::to_string(&VolumeRef::Established).unwrap(),
            "\"Established\""
        );
        assert!(
            serde_json::from_str::<VolumeRef>(&format!(r#"{{"Known":{{"volume":"{VOLUME}"}}}}"#))
                .is_err(),
            "an identity without its container does not decode"
        );
        assert_eq!(
            serde_json::from_str::<VolumeRef>(&serde_json::to_string(&known()).unwrap()).unwrap(),
            known()
        );
    }

    #[test]
    fn what_the_operation_establishes_resolves_only_from_an_apfs_identity_it_holds() {
        let container = Uuid::parse_str(CONTAINER).unwrap();
        let volume = Uuid::parse_str(VOLUME).unwrap();
        let held = StorageIdentity::apfs(container, volume).unwrap();
        assert_eq!(
            VolumeRef::Established.resolve(Some(&held)).unwrap(),
            (container, volume)
        );
        assert_eq!(known().resolve(None).unwrap(), (container, volume));
        let error = VolumeRef::Established
            .resolve(None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("has established none"), "{error}");
    }

    /// One value of every variant. The match is exhaustive on purpose: a
    /// new variant fails to compile here until it is added to the list
    /// that the round-trip test below journals and reads back.
    pub(super) fn every_variant() -> Vec<MacOsCondition> {
        let container = Uuid::parse_str(CONTAINER).unwrap();
        let volume = Uuid::parse_str(VOLUME).unwrap();
        let mount_point = PathBuf::from("/workspace");
        let label = || "io.example.mounter".to_owned();
        let all = vec![
            MacOsCondition::NoVolumeNamed {
                name: "Workspace-0".into(),
            },
            MacOsCondition::UniqueVolumeNamed {
                container,
                name: "Workspace-0".into(),
            },
            MacOsCondition::VolumeIdentity { volume: known() },
            MacOsCondition::VolumeNamed {
                volume: VolumeRef::Established,
                name: "Workspace".into(),
            },
            MacOsCondition::OwnershipEnabled { volume: known() },
            MacOsCondition::SyntheticEntry {
                name: "workspace".into(),
                present: true,
            },
            MacOsCondition::MountPointExists {
                name: "workspace".into(),
            },
            MacOsCondition::FstabEntry {
                mount_point: mount_point.clone(),
                volume: known(),
                present: true,
            },
            MacOsCondition::FstabNames {
                mount_point: mount_point.clone(),
                volume,
            },
            MacOsCondition::NoFstabEntry {
                mount_point: mount_point.clone(),
            },
            MacOsCondition::NothingMountedAt {
                path: PathBuf::from("/Volumes/Workspace"),
            },
            MacOsCondition::MountedAt {
                mount_point: mount_point.clone(),
                volume: known(),
            },
            MacOsCondition::RootOwnership {
                mount_point: mount_point.clone(),
                volume: VolumeRef::Established,
                uid: 501,
                gid: 20,
                mode: 0o755,
            },
            MacOsCondition::Enrolled {
                volume: known(),
                mount_point: mount_point.clone(),
            },
            MacOsCondition::EnrollmentRecorded { mount_point },
            MacOsCondition::NotEnrolled,
            MacOsCondition::VolumeNotMounted { volume },
            MacOsCondition::BootServiceCurrent { label: label() },
            MacOsCondition::BootServiceInstalled { label: label() },
            MacOsCondition::BootServiceAbsent { label: label() },
            MacOsCondition::VolumeAbsent { volume },
        ];
        for condition in &all {
            match condition {
                MacOsCondition::NoVolumeNamed { .. }
                | MacOsCondition::UniqueVolumeNamed { .. }
                | MacOsCondition::VolumeIdentity { .. }
                | MacOsCondition::VolumeNamed { .. }
                | MacOsCondition::OwnershipEnabled { .. }
                | MacOsCondition::SyntheticEntry { .. }
                | MacOsCondition::MountPointExists { .. }
                | MacOsCondition::FstabEntry { .. }
                | MacOsCondition::FstabNames { .. }
                | MacOsCondition::NoFstabEntry { .. }
                | MacOsCondition::NothingMountedAt { .. }
                | MacOsCondition::MountedAt { .. }
                | MacOsCondition::RootOwnership { .. }
                | MacOsCondition::Enrolled { .. }
                | MacOsCondition::EnrollmentRecorded { .. }
                | MacOsCondition::NotEnrolled
                | MacOsCondition::VolumeNotMounted { .. }
                | MacOsCondition::BootServiceCurrent { .. }
                | MacOsCondition::BootServiceInstalled { .. }
                | MacOsCondition::BootServiceAbsent { .. }
                | MacOsCondition::VolumeAbsent { .. } => {}
            }
        }
        all
    }

    #[test]
    fn every_variant_round_trips_through_the_journal_encoding() {
        let all = every_variant();
        assert_eq!(all.len(), 21);
        for condition in all {
            let json = serde_json::to_string(&condition).unwrap();
            let back: MacOsCondition = serde_json::from_str(&json).unwrap();
            assert_eq!(back, condition, "{json}");
        }
    }
}
