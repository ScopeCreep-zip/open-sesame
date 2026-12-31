//! Typed, journaled conditions on macOS workspace storage.
//!
//! Each variant is one fact re-observable from fresh evidence at any
//! later time, including after a crash, a helper restart, or a reboot.
//! Conditions carry stable identity (UUIDs, the reserved creation
//! name, the canonical mount name), never device nodes or display
//! labels alone, so a persisted condition cannot be satisfied by a
//! different volume that happens to share a label.
//!
//! Every field is of a type that holds its own domain: a name is one path
//! component, a path is an absolute target, a UUID is never nil and a mode
//! holds permission bits alone. A recorded condition is therefore in the
//! native domain by being a condition at all, and is replayed by copying it.

use std::path::Path;

use dcbor::{
    CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, Rule, State, Step, TryClone,
    ValueRule, Verbatim,
};
use sesame_storage_backend::v1::{BackendError, NativeIntent, ReplayError};
use sesame_storage_types::v1::identity::{ResourceUuid, StorageIdentity};
use sesame_storage_types::v1::specification::PermissionMode;
use sesame_types::v1::exact::identifier::Component;
use uuid::Uuid;

/// One name beside others in a directory, of a volume, or of a launchd
/// service: not empty, neither `.` nor `..`, with no separator and no
/// control character, in its exact spelling.
pub type Name = Verbatim<String, Component>;

/// An absolute path to one target, as text: `/`, then names separated by
/// one `/` each, every one a [`Name`]'s spelling. No name is empty, `.` or
/// `..`, so the path names its target and nothing reached through it.
///
/// State 1 follows a separator, states 2 and 3 a name that is `.` or `..`
/// so far, and state 4 any other name, where alone a path may end.
pub enum AbsoluteTarget {}

impl ValueRule for AbsoluteTarget {
    const RULE: Rule = {
        const NAME: u16 = 4;
        Rule::new(&[
            State::open(&[Step::chars('/', '/', 1)]),
            State::open(&[
                Step::chars(' ', '-', NAME),
                Step::chars('.', '.', 2),
                Step::chars('0', '~', NAME),
                Step::chars('\u{A0}', char::MAX, NAME),
            ]),
            State::open(&[
                Step::chars(' ', '-', NAME),
                Step::chars('.', '.', 3),
                Step::chars('0', '~', NAME),
                Step::chars('\u{A0}', char::MAX, NAME),
            ]),
            State::open(&[
                Step::chars(' ', '.', NAME),
                Step::chars('0', '~', NAME),
                Step::chars('\u{A0}', char::MAX, NAME),
            ]),
            State::ending(&[
                Step::chars(' ', '.', NAME),
                Step::chars('/', '/', 1),
                Step::chars('0', '~', NAME),
                Step::chars('\u{A0}', char::MAX, NAME),
            ]),
        ])
    };
}

/// A mount point, or a path something is mounted at.
pub type Target = Verbatim<String, AbsoluteTarget>;

/// `text` as a [`Name`].
///
/// # Errors
///
/// It is no single name: what it would have named is not acted on.
pub fn name(text: &str) -> Result<Name, BackendError> {
    Name::new(text).map_err(|_| BackendError::Inconsistent {
        detail: format!("{text:?} is not one name; nothing is planned for it"),
    })
}

/// `path` as a [`Target`].
///
/// # Errors
///
/// It is not UTF-8, not absolute, or holds a component that is no name.
pub fn target(path: &Path) -> Result<Target, BackendError> {
    path.to_str()
        .and_then(|text| Target::new(text).ok())
        .ok_or_else(|| BackendError::Inconsistent {
            detail: format!(
                "{} is not an absolute path of names alone; nothing is planned for it",
                path.display()
            ),
        })
}

/// `uuid` as the identity of a container or a volume.
///
/// # Errors
///
/// It is the nil UUID, which identifies nothing.
pub fn resource(uuid: Uuid) -> Result<ResourceUuid, BackendError> {
    ResourceUuid::new(uuid).map_err(|_| BackendError::MalformedEvidence {
        tool: "diskutil",
        detail: "an APFS identity is the nil UUID".into(),
    })
}

/// The volume an action or a condition is about.
///
/// A plan made for a volume that exists names it by the identity its
/// evidence holds. A plan that creates the volume has no identity to
/// name: the identity exists once the volume does. Its later actions
/// name the volume the operation establishes, and the backend resolves
/// that from the identity the driver hands every call (the one the
/// creation's postcondition observes, kept in the driver's durable
/// record). No journaled action carries a placeholder identity.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum VolumeRef {
    /// The volume `volume` of container `container`.
    #[cbor(n = 0)]
    Known {
        #[cbor(n = 0)]
        container: ResourceUuid,
        #[cbor(n = 1)]
        volume: ResourceUuid,
    },
    /// The volume the operation establishes.
    #[cbor(n = 1)]
    Established,
}

impl VolumeRef {
    /// The container and volume this reference names, given the identity
    /// the operation holds.
    ///
    /// # Errors
    ///
    /// The reference is to what the operation establishes and the
    /// operation holds no APFS identity: its creation is not complete.
    pub fn resolve(
        self,
        established: Option<&StorageIdentity>,
    ) -> Result<(ResourceUuid, ResourceUuid), BackendError> {
        match (self, established) {
            (Self::Known { container, volume }, _) => Ok((container, volume)),
            (
                Self::Established,
                Some(StorageIdentity::Apfs {
                    container_uuid,
                    volume_uuid,
                }),
            ) => Ok((*container_uuid, *volume_uuid)),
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

/// A condition on the workspace storage, recorded as itself.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum MacOsCondition {
    /// No APFS volume anywhere is named `name`.
    #[cbor(n = 0)]
    NoVolumeNamed {
        #[cbor(n = 0)]
        name: Name,
    },
    /// Exactly one APFS volume is named `name`, in the container
    /// `container`, and it reports a volume UUID.
    #[cbor(n = 1)]
    UniqueVolumeNamed {
        #[cbor(n = 0)]
        container: ResourceUuid,
        #[cbor(n = 1)]
        name: Name,
    },
    /// `volume` is listed, in its container.
    #[cbor(n = 2)]
    VolumeIdentity {
        #[cbor(n = 0)]
        volume: VolumeRef,
    },
    /// `volume` is named `name`.
    #[cbor(n = 3)]
    VolumeNamed {
        #[cbor(n = 0)]
        volume: VolumeRef,
        #[cbor(n = 1)]
        name: Name,
    },
    /// Ownership (`GlobalPermissionsEnabled`) is enabled on `volume`.
    #[cbor(n = 4)]
    OwnershipEnabled {
        #[cbor(n = 0)]
        volume: VolumeRef,
    },
    /// `synthetic.conf` contains (or, when `present` is false, does not
    /// contain) the plain directory entry `name`.
    #[cbor(n = 5)]
    SyntheticEntry {
        #[cbor(n = 0)]
        name: Name,
        #[cbor(n = 1)]
        present: bool,
    },
    /// The synthetic directory `/name` exists at the root.
    #[cbor(n = 6)]
    MountPointExists {
        #[cbor(n = 0)]
        name: Name,
    },
    /// `fstab` holds the managed entry naming `volume` for `mount_point`
    /// (or, when `present` is false, does not hold it).
    #[cbor(n = 7)]
    FstabEntry {
        #[cbor(n = 0)]
        mount_point: Target,
        #[cbor(n = 1)]
        volume: VolumeRef,
        #[cbor(n = 2)]
        present: bool,
    },
    /// `fstab` names `volume` for `mount_point`, under the managed
    /// options or any other.
    #[cbor(n = 8)]
    FstabNames {
        #[cbor(n = 0)]
        mount_point: Target,
        #[cbor(n = 1)]
        volume: ResourceUuid,
    },
    /// `fstab` has no entry for `mount_point`.
    #[cbor(n = 9)]
    NoFstabEntry {
        #[cbor(n = 0)]
        mount_point: Target,
    },
    /// Nothing is mounted at `path`.
    #[cbor(n = 10)]
    NothingMountedAt {
        #[cbor(n = 0)]
        path: Target,
    },
    /// `volume` is mounted at `mount_point`.
    #[cbor(n = 11)]
    MountedAt {
        #[cbor(n = 0)]
        mount_point: Target,
        #[cbor(n = 1)]
        volume: VolumeRef,
    },
    /// The root of `volume`, mounted at `mount_point`, is owned by
    /// `uid:gid` with permission bits `mode`.
    #[cbor(n = 12)]
    RootOwnership {
        #[cbor(n = 0)]
        mount_point: Target,
        #[cbor(n = 1)]
        volume: VolumeRef,
        #[cbor(n = 2)]
        uid: u32,
        #[cbor(n = 3)]
        gid: u32,
        #[cbor(n = 4)]
        mode: PermissionMode,
    },
    /// The enrollment records exactly `volume` and `mount_point`.
    #[cbor(n = 13)]
    Enrolled {
        #[cbor(n = 0)]
        volume: VolumeRef,
        #[cbor(n = 1)]
        mount_point: Target,
    },
    /// The host is enrolled to mount an APFS volume at `mount_point`.
    #[cbor(n = 14)]
    EnrollmentRecorded {
        #[cbor(n = 0)]
        mount_point: Target,
    },
    /// The host is enrolled to no volume.
    #[cbor(n = 15)]
    NotEnrolled,
    /// `volume` is listed and `diskutil` reports it mounted nowhere.
    #[cbor(n = 16)]
    VolumeNotMounted {
        #[cbor(n = 0)]
        volume: ResourceUuid,
    },
    /// The boot mounter `LaunchDaemon` `label` is registered with launchd
    /// and the installed plist is the one this build renders.
    #[cbor(n = 17)]
    BootServiceCurrent {
        #[cbor(n = 0)]
        label: Name,
    },
    /// A `LaunchDaemon` `label` is registered, or a plist for it is
    /// installed, or both.
    #[cbor(n = 18)]
    BootServiceInstalled {
        #[cbor(n = 0)]
        label: Name,
    },
    /// No `LaunchDaemon` `label` is registered and no plist for it is
    /// installed.
    #[cbor(n = 19)]
    BootServiceAbsent {
        #[cbor(n = 0)]
        label: Name,
    },
    /// No volume with UUID `volume` exists.
    #[cbor(n = 20)]
    VolumeAbsent {
        #[cbor(n = 0)]
        volume: ResourceUuid,
    },
}

impl sesame_types::v1::exact::Payload for MacOsCondition {
    type Storage = Vec<u8>;
}

impl NativeIntent for MacOsCondition {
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

/// Literals the tests of this crate's records share: bytes written by hand.
#[cfg(test)]
pub(super) mod literals {
    use super::{Name, ResourceUuid, Target, Uuid, VolumeRef};

    pub(crate) const CONTAINER: &str = "C621463F-3A0E-4B83-B07C-3E3F1A12B7D9";
    pub(crate) const VOLUME: &str = "A1B2C3D4-E5F6-7890-ABCD-EF1234567890";

    /// `h'c621463f…b7d9'`: the container's sixteen bytes, as a byte string.
    pub(crate) const CONTAINER_BYTES: &[u8] =
        b"\x50\xc6\x21\x46\x3f\x3a\x0e\x4b\x83\xb0\x7c\x3e\x3f\x1a\x12\xb7\xd9";
    /// `h'a1b2c3d4…7890'`: the volume's.
    pub(crate) const VOLUME_BYTES: &[u8] =
        b"\x50\xa1\xb2\xc3\xd4\xe5\xf6\x78\x90\xab\xcd\xef\x12\x34\x56\x78\x90";
    /// `h'/workspace'`.
    pub(crate) const WORKSPACE: &[u8] = b"\x4a/workspace";
    /// `h'/Volumes/Workspace'`.
    pub(crate) const AUTOMOUNT: &[u8] = b"\x52/Volumes/Workspace";
    /// `[1]`'s content: the volume the operation establishes.
    pub(crate) const ESTABLISHED: &[u8] = b"\x01";

    /// `[0, {0: container, 1: volume}]`: the known volume.
    pub(crate) fn known_bytes() -> Vec<u8> {
        [
            &b"\x82\x00\xa2\x00"[..],
            CONTAINER_BYTES,
            b"\x01",
            VOLUME_BYTES,
        ]
        .concat()
    }

    /// `[n, {fields}]` over the literals `fields` joins.
    pub(crate) fn recorded(number: u8, count: u8, fields: &[&[u8]]) -> Vec<u8> {
        [&[0x82, number, 0xa0 | count][..], &fields.concat()].concat()
    }

    pub(crate) fn uuid(text: &str) -> Uuid {
        Uuid::parse_str(text).unwrap()
    }

    pub(crate) fn id(text: &str) -> ResourceUuid {
        ResourceUuid::new(uuid(text)).unwrap()
    }

    pub(crate) fn known() -> VolumeRef {
        VolumeRef::Known {
            container: id(CONTAINER),
            volume: id(VOLUME),
        }
    }

    pub(crate) fn named(text: &str) -> Name {
        Name::new(text).unwrap()
    }

    pub(crate) fn at(path: &str) -> Target {
        Target::new(path).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::literals::{
        AUTOMOUNT, CONTAINER, CONTAINER_BYTES, ESTABLISHED, VOLUME, VOLUME_BYTES, WORKSPACE, at,
        id, known, known_bytes, named, recorded, uuid,
    };
    use super::*;
    use sesame_types::v1::exact::test_seams::{complete, refuses, vector, wire_cases};

    /// A name is one path component and a target an absolute path of names
    /// alone: nothing made as either reaches beside or above what it names.
    #[test]
    fn names_and_targets_name_one_thing() {
        for (text, admitted) in [
            ("Workspace", true),
            ("Work Space", true),
            ("...", true),
            ("a.b", true),
            ("e\u{301}", true),
            ("", false),
            (".", false),
            ("..", false),
            ("a/b", false),
            ("a\nb", false),
            ("a\0b", false),
            ("\u{85}", false),
        ] {
            assert_eq!(Name::new(text).is_ok(), admitted, "{text:?}");
            assert_eq!(name(text).is_ok(), admitted, "{text:?}");
        }
        for (path, admitted) in [
            ("/workspace", true),
            ("/Volumes/Work Space", true),
            ("/a/.../b", true),
            ("/a.b/..c", true),
            ("/", false),
            ("", false),
            ("workspace", false),
            ("//workspace", false),
            ("/workspace/", false),
            ("/a//b", false),
            ("/a/./b", false),
            ("/a/../b", false),
            ("/a/..", false),
            ("/.", false),
            ("/a\nb", false),
            ("/a\0b", false),
        ] {
            assert_eq!(Target::new(path).is_ok(), admitted, "{path:?}");
            assert_eq!(target(Path::new(path)).is_ok(), admitted, "{path:?}");
        }
        assert!(resource(Uuid::nil()).is_err());
        assert_eq!(resource(uuid(VOLUME)).unwrap(), id(VOLUME));
    }

    /// A volume reference is an identity of two UUIDs, neither nil, or what
    /// the operation establishes.
    #[test]
    fn a_volume_reference_is_an_identity_or_what_the_operation_establishes() {
        wire_cases(&[
            (&known_bytes()[..], known()),
            (ESTABLISHED, VolumeRef::Established),
        ]);
        // An identity without its container, and one whose volume is nil.
        refuses::<VolumeRef>(&[&b"\x82\x00\xa1\x01"[..], VOLUME_BYTES].concat());
        refuses::<VolumeRef>(
            &[
                &b"\x82\x00\xa2\x00"[..],
                CONTAINER_BYTES,
                b"\x01\x50",
                &[0; 16],
            ]
            .concat(),
        );
    }

    #[test]
    fn what_the_operation_establishes_resolves_only_from_an_apfs_identity_it_holds() {
        let container = id(CONTAINER);
        let volume = id(VOLUME);
        let held = StorageIdentity::Apfs {
            container_uuid: container,
            volume_uuid: volume,
        };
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

    /// Every condition as the journal records it, one literal per variant
    /// in the order of their numbers: a variant added without its literal
    /// is the number after the last, which the table requires refused.
    /// Identity-bearing conditions carry UUIDs and never a label.
    #[expect(
        clippy::too_many_lines,
        reason = "one table: a literal per variant, in the order of their numbers"
    )]
    fn every_variant() -> Vec<(Vec<u8>, MacOsCondition)> {
        let known_bytes = known_bytes();
        let label = b"\x52io.example.mounter";
        let reserved = b"\x4bWorkspace-0";
        let mode = b"\x19\x01\xed";
        vec![
            (
                recorded(0, 1, &[b"\x00", reserved]),
                MacOsCondition::NoVolumeNamed {
                    name: named("Workspace-0"),
                },
            ),
            (
                recorded(1, 2, &[b"\x00", CONTAINER_BYTES, b"\x01", reserved]),
                MacOsCondition::UniqueVolumeNamed {
                    container: id(CONTAINER),
                    name: named("Workspace-0"),
                },
            ),
            (
                recorded(2, 1, &[b"\x00", &known_bytes]),
                MacOsCondition::VolumeIdentity { volume: known() },
            ),
            (
                recorded(3, 2, &[b"\x00", ESTABLISHED, b"\x01\x49Workspace"]),
                MacOsCondition::VolumeNamed {
                    volume: VolumeRef::Established,
                    name: named("Workspace"),
                },
            ),
            (
                recorded(4, 1, &[b"\x00", &known_bytes]),
                MacOsCondition::OwnershipEnabled { volume: known() },
            ),
            (
                recorded(5, 2, &[b"\x00\x49workspace\x01\xf5"]),
                MacOsCondition::SyntheticEntry {
                    name: named("workspace"),
                    present: true,
                },
            ),
            (
                recorded(6, 1, &[b"\x00\x49workspace"]),
                MacOsCondition::MountPointExists {
                    name: named("workspace"),
                },
            ),
            (
                recorded(
                    7,
                    3,
                    &[b"\x00", WORKSPACE, b"\x01", &known_bytes, b"\x02\xf5"],
                ),
                MacOsCondition::FstabEntry {
                    mount_point: at("/workspace"),
                    volume: known(),
                    present: true,
                },
            ),
            (
                recorded(8, 2, &[b"\x00", WORKSPACE, b"\x01", VOLUME_BYTES]),
                MacOsCondition::FstabNames {
                    mount_point: at("/workspace"),
                    volume: id(VOLUME),
                },
            ),
            (
                recorded(9, 1, &[b"\x00", WORKSPACE]),
                MacOsCondition::NoFstabEntry {
                    mount_point: at("/workspace"),
                },
            ),
            (
                recorded(10, 1, &[b"\x00", AUTOMOUNT]),
                MacOsCondition::NothingMountedAt {
                    path: at("/Volumes/Workspace"),
                },
            ),
            (
                recorded(11, 2, &[b"\x00", WORKSPACE, b"\x01", &known_bytes]),
                MacOsCondition::MountedAt {
                    mount_point: at("/workspace"),
                    volume: known(),
                },
            ),
            (
                recorded(
                    12,
                    5,
                    &[
                        b"\x00",
                        WORKSPACE,
                        b"\x01",
                        ESTABLISHED,
                        b"\x02\x19\x01\xf5\x03\x14\x04",
                        mode,
                    ],
                ),
                MacOsCondition::RootOwnership {
                    mount_point: at("/workspace"),
                    volume: VolumeRef::Established,
                    uid: 501,
                    gid: 20,
                    mode: PermissionMode::new(0o755).unwrap(),
                },
            ),
            (
                recorded(13, 2, &[b"\x00", &known_bytes, b"\x01", WORKSPACE]),
                MacOsCondition::Enrolled {
                    volume: known(),
                    mount_point: at("/workspace"),
                },
            ),
            (
                recorded(14, 1, &[b"\x00", WORKSPACE]),
                MacOsCondition::EnrollmentRecorded {
                    mount_point: at("/workspace"),
                },
            ),
            (vec![0x0f], MacOsCondition::NotEnrolled),
            (
                recorded(16, 1, &[b"\x00", VOLUME_BYTES]),
                MacOsCondition::VolumeNotMounted { volume: id(VOLUME) },
            ),
            (
                recorded(17, 1, &[b"\x00", label]),
                MacOsCondition::BootServiceCurrent {
                    label: named("io.example.mounter"),
                },
            ),
            (
                recorded(18, 1, &[b"\x00", label]),
                MacOsCondition::BootServiceInstalled {
                    label: named("io.example.mounter"),
                },
            ),
            (
                recorded(19, 1, &[b"\x00", label]),
                MacOsCondition::BootServiceAbsent {
                    label: named("io.example.mounter"),
                },
            ),
            (
                recorded(20, 1, &[b"\x00", VOLUME_BYTES]),
                MacOsCondition::VolumeAbsent { volume: id(VOLUME) },
            ),
        ]
    }

    #[test]
    fn every_condition_is_recorded_under_its_number() {
        let all = every_variant();
        assert_eq!(all.len(), 21);
        let cases: Vec<(&[u8], MacOsCondition)> = all
            .iter()
            .map(|(wire, condition)| (wire.as_slice(), condition.clone()))
            .collect();
        wire_cases(&cases);
        // A condition is replayed from the record that lends it, into
        // storage of its own.
        let (wire, condition) = &all[7];
        complete(wire, |stored: &MacOsCondition| {
            let replayed = MacOsCondition::replay(stored).unwrap();
            assert_eq!(&replayed, condition);
            let (
                MacOsCondition::FstabEntry {
                    mount_point: copy, ..
                },
                MacOsCondition::FstabEntry {
                    mount_point: lent, ..
                },
            ) = (&replayed, stored)
            else {
                panic!("expected an fstab entry, got {stored:?}");
            };
            assert_ne!(copy.as_str().as_ptr(), lent.as_str().as_ptr());
            replayed.reclaim();
        });
    }

    /// What replay refused of a decoded condition is now no condition: an
    /// extra field, the nil volume, a path through `..`, and a mode past
    /// the permission bits are each refused where they are read.
    #[test]
    fn a_record_outside_the_native_domain_is_no_condition() {
        // `[7, {0: "/workspace", 1: 1, 2: true, 3: 0}]`
        refuses::<MacOsCondition>(&recorded(
            7,
            4,
            &[
                b"\x00",
                WORKSPACE,
                b"\x01",
                ESTABLISHED,
                b"\x02\xf5\x03\x00",
            ],
        ));
        refuses::<MacOsCondition>(&recorded(20, 1, &[b"\x00\x50", &[0; 16]]));
        refuses::<MacOsCondition>(&recorded(10, 1, &[b"\x00\x51/Volumes/../other"]));
        refuses::<MacOsCondition>(&recorded(
            12,
            5,
            &[
                b"\x00",
                WORKSPACE,
                b"\x01",
                ESTABLISHED,
                b"\x02\x00\x03\x00\x04\x19\x10\x00",
            ],
        ));
        vector(
            &MacOsCondition::NothingMountedAt {
                path: at("/Volumes/..other"),
            },
            &recorded(10, 1, &[b"\x00\x50/Volumes/..other"]),
        );
    }
}
