//! Literal storage contracts independent of the encoder and enum declaration order.

use std::num::NonZeroU64;

use sesame_storage_types::v1::authorization::principal::{
    AppleCodeIdentity, RecoveryPrincipal, SigningIdentifier, TeamIdentifier, UserId,
};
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
    AdoptionPolicy, AuthorizationRequirement, AvailabilityPolicy, ConflictResolution,
    DestructionPolicy, EncryptionEnforcement, EncryptionScope, InterruptionRequirement, PlanRisk,
    RequestedOutcome, StorageEffect, UnlockPolicy,
};
use sesame_types::v1::exact::test_seams::{unit_cases, wire_cases};

fn resource() -> ResourceUuid {
    ResourceUuid::new(uuid::Uuid::from_bytes(*b"0123456789abcdef")).unwrap()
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
        size_bytes: NonZeroU64::new(8).unwrap(),
    }
}

#[test]
fn backing_identity_codes() {
    wire_cases(&[
        (
            b"\x00\x100123456789abcdef\x06\x02\xaa\xbb\x08",
            BackingIdentity::Image {
                handle: handle(),
                size_bytes: NonZeroU64::new(8).unwrap(),
            },
        ),
        (b"\x01\x04disk\x08", device()),
    ]);
}

#[test]
fn storage_identity_codes() {
    let volume = ResourceUuid::new(uuid::Uuid::from_bytes(*b"fedcba9876543210")).unwrap();
    wire_cases(&[
        (
            b"\x00\x100123456789abcdef\x10fedcba9876543210",
            StorageIdentity::Apfs {
                container_uuid: resource(),
                volume_uuid: volume,
            },
        ),
        (
            b"\x01\x01\x04disk\x08\x01\x10fedcba9876543210\x100123456789abcdef",
            StorageIdentity::LinuxDedicated {
                backing: device(),
                luks_uuid: Some(volume),
                filesystem_uuid: resource(),
            },
        ),
        (
            b"\x02\x100123456789abcdef\x06\x02\xaa\xbb",
            StorageIdentity::Directory { handle: handle() },
        ),
    ]);
}

#[test]
fn workload_scope_codes() {
    let boot_id = BootId::new(uuid::Uuid::from_bytes(*b"0123456789abcdef")).unwrap();
    wire_cases(&[
        (
            b"\x00\x100123456789abcdef\x06\x02\xaa\xbb",
            WorkloadScope::LinuxCgroup {
                boot_id,
                handle_type: 3,
                handle: vec![0xaa, 0xbb].try_into().unwrap(),
            },
        ),
        (
            b"\x01\x100123456789abcdef\x07\x08",
            WorkloadScope::DarwinTracked {
                root: ProcessInstance {
                    boot_id,
                    pid: 7,
                    start_time: 8,
                },
            },
        ),
    ]);
}

#[test]
fn storage_shape_codes() {
    wire_cases(&[
        (&[0], StorageShape::Directory),
        (
            &[1, 0, 8, 1],
            StorageShape::Dedicated {
                backing: BackingSelection::ManagedImage {
                    size_bytes: NonZeroU64::new(8).unwrap(),
                },
                filesystem: LinuxFilesystem::Btrfs,
            },
        ),
        (&[2], StorageShape::Apfs),
    ]);
}

#[test]
fn backing_selection_codes() {
    wire_cases(&[
        (
            &[0, 8],
            BackingSelection::ManagedImage {
                size_bytes: NonZeroU64::new(8).unwrap(),
            },
        ),
        (
            b"\x01\x04disk",
            BackingSelection::ApprovedDevice {
                selection: DeviceSelection::new("disk").unwrap(),
            },
        ),
    ]);
}

#[test]
fn recovery_principal_codes() {
    wire_cases(&[
        (
            b"\x00\x0aA123456789\x12org.example.helper\x07",
            RecoveryPrincipal::MacOs {
                code: AppleCodeIdentity::new(
                    TeamIdentifier::new("A123456789").unwrap(),
                    SigningIdentifier::new("org.example.helper").unwrap(),
                ),
                effective_uid: UserId::new(7),
            },
        ),
        (
            &[1, 9],
            RecoveryPrincipal::Linux {
                effective_uid: UserId::new(9),
            },
        ),
    ]);
}

#[test]
fn effect_scope_codes() {
    wire_cases(&[
        (&[0], EffectScope::MachineStorage),
        (
            b"\x01\x05alice",
            EffectScope::AccountSubtree {
                account: AccountName::new("alice").unwrap(),
            },
        ),
    ]);
}

#[test]
fn account_target_codes() {
    wire_cases(&[
        (&[0], AccountTarget::AuthenticatedAccount),
        (
            b"\x01\x05alice",
            AccountTarget::Named(AccountName::new("alice").unwrap()),
        ),
    ]);
}

#[test]
fn plan_risk_codes() {
    wire_cases(&[
        (&[0], PlanRisk::CreateStartupVolume),
        (
            b"\x01\x100123456789abcdef",
            PlanRisk::DeleteVolume { volume: resource() },
        ),
    ]);
}

#[test]
fn linux_filesystem_codes() {
    unit_cases(
        &[
            (&[0], LinuxFilesystem::Ext4),
            (&[1], LinuxFilesystem::Btrfs),
        ],
        |filesystem| filesystem as u8,
    );
}

#[test]
fn requested_outcome_codes() {
    unit_cases(
        &[
            (&[0], RequestedOutcome::Present),
            (&[1], RequestedOutcome::DetachedPreserveData),
            (&[2], RequestedOutcome::Destroyed),
            (&[3], RequestedOutcome::Replaced),
        ],
        |outcome| outcome as u8,
    );
}

#[test]
fn unlock_policy_codes() {
    unit_cases(
        &[
            (&[0], UnlockPolicy::PlatformManaged),
            (&[1], UnlockPolicy::ManagedCredential),
            (&[2], UnlockPolicy::InteractiveCredential),
            (&[3], UnlockPolicy::AdministratorProvisionedToken),
        ],
        |policy| policy as u8,
    );
}

#[test]
fn adoption_policy_codes() {
    unit_cases(
        &[
            (&[0], AdoptionPolicy::RejectUnmanaged),
            (&[1], AdoptionPolicy::AdoptAfterValidation),
        ],
        |policy| policy as u8,
    );
}

#[test]
fn encryption_enforcement_codes() {
    unit_cases(
        &[
            (&[0], EncryptionEnforcement::Required),
            (&[1], EncryptionEnforcement::Preferred),
            (&[2], EncryptionEnforcement::Permitted),
            (&[3], EncryptionEnforcement::Disabled),
        ],
        |enforcement| enforcement as u8,
    );
}

#[test]
fn encryption_scope_codes() {
    unit_cases(
        &[
            (&[0], EncryptionScope::PlatformManaged),
            (&[1], EncryptionScope::DedicatedWorkspaceStorage),
        ],
        |scope| scope as u8,
    );
}

#[test]
fn availability_policy_codes() {
    unit_cases(
        &[
            (&[0], AvailabilityPolicy::AtBoot),
            (&[1], AvailabilityPolicy::OnDemand),
            (&[2], AvailabilityPolicy::ApplicationLifecycle),
        ],
        |policy| policy as u8,
    );
}

#[test]
fn conflict_resolution_codes() {
    unit_cases(
        &[
            (&[0], ConflictResolution::Reject),
            (&[1], ConflictResolution::AdoptIfValid),
            (&[2], ConflictResolution::PurgeAndRecreate),
        ],
        |resolution| resolution as u8,
    );
}

#[test]
fn destruction_policy_codes() {
    unit_cases(
        &[
            (&[0], DestructionPolicy::PreserveData),
            (&[1], DestructionPolicy::PurgeAll),
        ],
        |policy| policy as u8,
    );
}

#[test]
fn storage_effect_codes() {
    unit_cases(
        &[
            (&[0], StorageEffect::CreateStorage),
            (&[1], StorageEffect::ConfigureMountPoint),
            (&[2], StorageEffect::ConfigureBootAvailability),
            (&[3], StorageEffect::InstallMountHelper),
            (&[4], StorageEffect::Mount),
            (&[5], StorageEffect::UnmountIncorrect),
            (&[6], StorageEffect::RepairOwnership),
            (&[7], StorageEffect::RepairPermissions),
            (&[8], StorageEffect::EnableEncryption),
            (&[9], StorageEffect::VerifyEncryption),
            (&[10], StorageEffect::ConfigurePersistentMount),
            (&[11], StorageEffect::RemoveObsoleteConfiguration),
            (&[12], StorageEffect::PreserveStorage),
            (&[13], StorageEffect::DestroyStorage),
        ],
        |effect| effect as u8,
    );
}

#[test]
fn authorization_requirement_codes() {
    unit_cases(
        &[
            (&[0], AuthorizationRequirement::None),
            (&[1], AuthorizationRequirement::Administrative),
            (&[2], AuthorizationRequirement::Destructive),
        ],
        |requirement| requirement as u8,
    );
}

#[test]
fn interruption_codes_order_requirements_by_strength() {
    use InterruptionRequirement as Requirement;

    let cases: &[(&[u8], Requirement)] = &[
        (&[0], Requirement::None),
        (&[1], Requirement::Approval),
        (&[2], Requirement::Logout),
        (&[3], Requirement::Reboot),
    ];
    unit_cases(cases, |requirement| requirement as u8);
    for &(left_code, left) in cases {
        for &(right_code, right) in cases {
            assert_eq!(left.cmp(&right), left_code.cmp(right_code));
        }
    }
}

#[test]
fn operation_step_codes() {
    unit_cases(
        &[
            (&[0], Step::Inspect),
            (&[1], Step::DerivePlan),
            (&[2], Step::PlanActions),
            (&[3], Step::InspectCondition),
            (&[4], Step::ApplyAction),
            (&[5], Step::VerifyFinal),
        ],
        |step| step as u8,
    );
}
