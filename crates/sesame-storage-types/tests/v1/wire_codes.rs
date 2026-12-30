//! Literal storage contracts, written by hand and never by the encoder: the
//! identities, shapes and scopes that hold fields, and the policies that are
//! a number. A type whose table is beside its declaration is not repeated.

use sesame_storage_types::v1::identity::{
    BackingIdentity, DeviceIdentifier, FilesystemHandle, ProcessInstance, ResourceUuid,
    StorageIdentity, WorkloadScope,
};
use sesame_storage_types::v1::ids::BootId;
use sesame_storage_types::v1::operation::Step;
use sesame_storage_types::v1::scope::{AccountName, AccountTarget, EffectScope};
use sesame_storage_types::v1::specification::{
    BackingSelection, DeviceSelection, LinuxFilesystem, StorageShape,
};
use sesame_storage_types::v1::{
    AdoptionPolicy, AvailabilityPolicy, ConflictResolution, DestructionPolicy,
    EncryptionEnforcement, EncryptionScope, UnlockPolicy,
};
use sesame_types::v1::exact::Positive;
use sesame_types::v1::exact::test_seams::{refuses, wire_cases};

/// The identifier whose bytes are `0123456789abcdef`, encoded.
const ID: &[u8] = b"\x500123456789abcdef";
/// The identifier whose bytes are `fedcba9876543210`, encoded.
const OTHER: &[u8] = b"\x50fedcba9876543210";
/// `{0: ID, 1: 3, 2: h'aabb'}`: a filesystem handle.
const HANDLE: &[u8] = b"\xa3\x00\x500123456789abcdef\x01\x03\x02\x42\xaa\xbb";
/// `[1, {0: h'6469736b', 1: 8}]`: the device `disk`, of eight bytes.
const DEVICE: &[u8] = b"\x82\x01\xa2\x00\x44disk\x01\x08";

fn resource() -> ResourceUuid {
    ResourceUuid::new(uuid::Uuid::from_bytes(*b"0123456789abcdef")).unwrap()
}

fn eight() -> Positive {
    Positive::new(8).unwrap()
}

fn handle() -> FilesystemHandle {
    FilesystemHandle {
        filesystem_uuid: resource(),
        handle_type: 3,
        bytes: vec![0xaa, 0xbb].try_into().unwrap(),
    }
}

fn device() -> BackingIdentity {
    BackingIdentity::Device {
        persistent_id: DeviceIdentifier::new("disk").unwrap(),
        size_bytes: eight(),
    }
}

#[test]
fn backing_identity_codes() {
    // `[0, {0: handle, 1: 8}]`.
    let image = [&[0x82, 0x00, 0xa2, 0x00][..], HANDLE, &[0x01, 0x08]].concat();
    wire_cases(&[
        (
            image.as_slice(),
            BackingIdentity::Image {
                handle: handle(),
                size_bytes: eight(),
            },
        ),
        (DEVICE, device()),
    ]);
    // A handle whose type is a text.
    refuses::<BackingIdentity>(
        b"\x82\x00\xa2\x00\xa3\x00\x500123456789abcdef\x01\x61x\x02\x42\xaa\xbb\x01\x08",
    );
}

#[test]
fn storage_identity_codes() {
    let volume = ResourceUuid::new(uuid::Uuid::from_bytes(*b"fedcba9876543210")).unwrap();
    // `[0, {0: container, 1: volume}]`, `[1, {0: device, 1: luks, 2: filesystem}]`
    // and `[2, {0: handle}]`.
    let apfs = [&[0x82, 0x00, 0xa2, 0x00][..], ID, &[0x01], OTHER].concat();
    let dedicated = [
        &[0x82, 0x01, 0xa3, 0x00][..],
        DEVICE,
        &[0x01],
        OTHER,
        &[0x02],
        ID,
    ]
    .concat();
    let directory = [&[0x82, 0x02, 0xa1, 0x00][..], HANDLE].concat();
    wire_cases(&[
        (
            apfs.as_slice(),
            StorageIdentity::Apfs {
                container_uuid: resource(),
                volume_uuid: volume,
            },
        ),
        (
            dedicated.as_slice(),
            StorageIdentity::LinuxDedicated {
                backing: device(),
                luks_uuid: Some(volume),
                filesystem_uuid: resource(),
            },
        ),
        (
            directory.as_slice(),
            StorageIdentity::Directory { handle: handle() },
        ),
    ]);
    // An APFS volume without its container.
    refuses::<StorageIdentity>(&[&[0x82, 0x00, 0xa1, 0x01][..], OTHER].concat());
}

#[test]
fn workload_scope_codes() {
    let boot_id = BootId::new(uuid::Uuid::from_bytes(*b"0123456789abcdef")).unwrap();
    // `[0, {0: boot, 1: 3, 2: h'aabb'}]` and `[1, {0: {0: boot, 1: 7, 2: 8}}]`.
    let cgroup = [&[0x82, 0x00][..], HANDLE].concat();
    let tracked = [
        &[0x82, 0x01, 0xa1, 0x00, 0xa3, 0x00][..],
        ID,
        &[0x01, 0x07, 0x02, 0x08],
    ]
    .concat();
    wire_cases(&[
        (
            cgroup.as_slice(),
            WorkloadScope::LinuxCgroup {
                boot_id,
                handle_type: 3,
                handle: vec![0xaa, 0xbb].try_into().unwrap(),
            },
        ),
        (
            tracked.as_slice(),
            WorkloadScope::DarwinTracked {
                root: ProcessInstance {
                    boot_id,
                    pid: 7,
                    start_time: 8,
                },
            },
        ),
    ]);
    // A process identifier past 32 bits.
    refuses::<WorkloadScope>(
        &[
            &[0x82, 0x01, 0xa1, 0x00, 0xa3, 0x00][..],
            ID,
            &[
                0x01, 0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x08,
            ],
        ]
        .concat(),
    );
}

#[test]
fn storage_shape_codes() {
    // `[1, {0: [0, {0: 8}], 1: 1}]`: a managed image of eight bytes, as Btrfs.
    wire_cases(&[
        (&[0x00][..], StorageShape::Directory),
        (
            &[
                0x82, 0x01, 0xa2, 0x00, 0x82, 0x00, 0xa1, 0x00, 0x08, 0x01, 0x01,
            ],
            StorageShape::Dedicated {
                backing: BackingSelection::ManagedImage {
                    size_bytes: eight(),
                },
                filesystem: LinuxFilesystem::Btrfs,
            },
        ),
        (&[0x02], StorageShape::Apfs),
    ]);
    // Dedicated storage of no stated filesystem.
    refuses::<StorageShape>(&[0x82, 0x01, 0xa1, 0x00, 0x82, 0x00, 0xa1, 0x00, 0x08]);
}

#[test]
fn backing_selection_codes() {
    // `[0, {0: 8}]` and `[1, {0: "disk"}]`.
    wire_cases(&[
        (
            &[0x82, 0x00, 0xa1, 0x00, 0x08][..],
            BackingSelection::ManagedImage {
                size_bytes: eight(),
            },
        ),
        (
            b"\x82\x01\xa1\x00\x64disk",
            BackingSelection::ApprovedDevice {
                selection: DeviceSelection::new("disk").unwrap(),
            },
        ),
    ]);
}

#[test]
fn effect_scope_codes() {
    // `[1, {0: h'616c696365'}]`: an account's name is bytes.
    wire_cases(&[
        (&[0x00][..], EffectScope::MachineStorage),
        (
            b"\x82\x01\xa1\x00\x45alice",
            EffectScope::AccountSubtree {
                account: AccountName::new("alice").unwrap(),
            },
        ),
    ]);
    refuses::<EffectScope>(b"\x82\x01\xa1\x00\x65alice");
}

#[test]
fn account_target_codes() {
    // `[1, h'616c696365']`.
    wire_cases(&[
        (&[0x00][..], AccountTarget::AuthenticatedAccount),
        (
            b"\x82\x01\x45alice",
            AccountTarget::Named(AccountName::new("alice").unwrap()),
        ),
    ]);
    refuses::<AccountTarget>(b"\x82\x01\x40");
}

#[test]
fn policies_are_their_numbers() {
    wire_cases(&[
        (&[0x00][..], LinuxFilesystem::Ext4),
        (&[0x01], LinuxFilesystem::Btrfs),
    ]);
    wire_cases(&[
        (&[0x00][..], UnlockPolicy::PlatformManaged),
        (&[0x01], UnlockPolicy::ManagedCredential),
        (&[0x02], UnlockPolicy::InteractiveCredential),
        (&[0x03], UnlockPolicy::AdministratorProvisionedToken),
    ]);
    wire_cases(&[
        (&[0x00][..], AdoptionPolicy::RejectUnmanaged),
        (&[0x01], AdoptionPolicy::AdoptAfterValidation),
    ]);
    wire_cases(&[
        (&[0x00][..], EncryptionEnforcement::Required),
        (&[0x01], EncryptionEnforcement::Preferred),
        (&[0x02], EncryptionEnforcement::Permitted),
        (&[0x03], EncryptionEnforcement::Disabled),
    ]);
    wire_cases(&[
        (&[0x00][..], EncryptionScope::PlatformManaged),
        (&[0x01], EncryptionScope::DedicatedWorkspaceStorage),
    ]);
    wire_cases(&[
        (&[0x00][..], AvailabilityPolicy::AtBoot),
        (&[0x01], AvailabilityPolicy::OnDemand),
        (&[0x02], AvailabilityPolicy::ApplicationLifecycle),
    ]);
    wire_cases(&[
        (&[0x00][..], ConflictResolution::Reject),
        (&[0x01], ConflictResolution::AdoptIfValid),
        (&[0x02], ConflictResolution::PurgeAndRecreate),
    ]);
    wire_cases(&[
        (&[0x00][..], DestructionPolicy::PreserveData),
        (&[0x01], DestructionPolicy::PurgeAll),
    ]);
    // A policy's name is no policy.
    refuses::<UnlockPolicy>(b"\x6fPlatformManaged");
}

#[test]
fn operation_step_codes() {
    wire_cases(&[
        (&[0x00][..], Step::Inspect),
        (&[0x01], Step::DerivePlan),
        (&[0x02], Step::PlanActions),
        (&[0x03], Step::InspectCondition),
        (&[0x04], Step::ApplyAction),
        (&[0x05], Step::VerifyFinal),
    ]);
}
