//! The protocol carries semantic intent, not native operations.
//!
//! What the protocol crate may link (types and nothing else: no platform
//! crate, no helper, no command line) is the architecture checker's rule,
//! held there over the resolved dependency graph
//! (`sesame-arch-tests`, `the_protocol_links_types_and_nothing_else`).

use sesame_storage_protocol::v1::{
    ApplyRequest, AuditCustodyRequest, AuthorizeRecoveryRequest, CancelRequest, ClientHello,
    CustodyOperation, HelperOperation, HelperRequest, InspectRequest, PrepareRequest,
    StatusRequest, VerifyRequest,
    service::{ReloadServiceRequest, RunServiceRequest},
    session::{AttachRequest, AttachToken, IssueLeaseRequest, ListLeasesRequest, StageRequest},
};
use sesame_storage_types::v1::{
    authorization::{AuthorizationEvidence, AuthorizationExternalFormBytes},
    ids::{Generation, IdempotencyKey, LeaseId},
    plan::{OperationId, PlanId, PlanToken},
    policy::{
        AvailabilityPolicy, ConflictResolution, DestructionPolicy, EncryptionEnforcement,
        EncryptionPolicy, EncryptionScope, WorkspaceMountPoint, WorkspaceStorageSpec,
    },
    scope::AccountName,
    session::LeaseReference,
    specification::{PermissionMode, VolumeName},
};
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::identifier::{Build, Identifier};
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, AuditHash, AuthorizationInteraction, Daemon, InstallationUuid,
};

#[expect(dead_code, reason = "each test of the protocol states a part of them")]
#[path = "literals.rs"]
mod literals;
use literals::{EVIDENCE, SPEC, envelope, numbered};

// Exhaustive patterns force review of additional fields after macro expansion.
// Moving the fields checks their concrete types without reference coercions.
macro_rules! fields {
    ($value:expr, $record:ident { $($field:ident: $ty:ty),* $(,)? }) => {{
        let $record { $($field),* } = $value;
        let _: ($($ty,)*) = ($($field,)*);
    }};
}

// A policy choice cannot introduce a payload even when its field type stays the same.
macro_rules! choices {
    ($($ty:ident { $($variant:ident),+ $(,)? })+) => {
        $(const _: fn($ty) = |choice| {
            let ($($ty::$variant)|+) = choice;
        };)+
    };
}

choices! {
    AvailabilityPolicy { AtBoot, OnDemand, ApplicationLifecycle }
    ConflictResolution { Reject, AdoptIfValid, PurgeAndRecreate }
    DestructionPolicy { PreserveData, PurgeAll }
    EncryptionEnforcement { Required, Preferred, Permitted, Disabled }
    EncryptionScope { PlatformManaged, DedicatedWorkspaceStorage }
    AuthorizationInteraction { Refused, Allowed }
    Daemon { Profile, Secrets, Wm, Launcher, Clipboard, Input, Snippets }
    AuditHash { Blake3, Sha256 }
}

const _: fn(HelperRequest) = |request| {
    let HelperRequest {
        request_id,
        operation,
    } = request;
    let _: Identifier = request_id;
    match operation {
        HelperOperation::Negotiate(r) => fields!(
            r,
            ClientHello {
                protocol_version: u32,
                client_version: Build
            }
        ),
        HelperOperation::Inspect(r) => fields!(
            r,
            InspectRequest {
                spec: WorkspaceStorageSpec
            }
        ),
        HelperOperation::Prepare(r) => fields!(
            r,
            PrepareRequest {
                spec: WorkspaceStorageSpec
            }
        ),
        HelperOperation::Apply(r) => fields!(
            r,
            ApplyRequest {
                plan_id: PlanId,
                token: PlanToken,
                authorization: AuthorizationEvidence
            }
        ),
        HelperOperation::Status(r) => fields!(
            r,
            StatusRequest {
                operation_id: OperationId
            }
        ),
        HelperOperation::Verify(r) => fields!(
            r,
            VerifyRequest {
                operation_id: OperationId
            }
        ),
        HelperOperation::Cancel(r) => fields!(
            r,
            CancelRequest {
                plan_id: PlanId,
                token: PlanToken
            }
        ),
        HelperOperation::AuthorizeRecovery(r) => fields!(
            r,
            AuthorizeRecoveryRequest {
                operation_id: OperationId,
                authorization: AuthorizationEvidence
            }
        ),
        HelperOperation::Attach(r) => fields!(
            r,
            AttachRequest {
                lease: LeaseReference,
                token: AttachToken
            }
        ),
        HelperOperation::AuditCustody(r) => fields!(
            r,
            AuditCustodyRequest {
                installation_id: InstallationUuid,
                operation: CustodyOperation
            }
        ),
        HelperOperation::IssueLease(r) => fields!(
            r,
            IssueLeaseRequest {
                idempotency_key: IdempotencyKey
            }
        ),
        HelperOperation::ListLeases(ListLeasesRequest {}) => {}
        HelperOperation::RunService(r) => fields!(
            r,
            RunServiceRequest {
                daemon: Daemon,
                authorization: AuthorizationEvidence
            }
        ),
        HelperOperation::ReloadService(r) => fields!(r, ReloadServiceRequest { daemon: Daemon }),
    }
};

const _: fn(StageRequest) = |r| {
    fields!(
        r,
        StageRequest {
            protocol_version: u32,
            attach: AttachRequest
        }
    );
};
const _: fn(LeaseReference) = |r| {
    fields!(
        r,
        LeaseReference {
            lease_id: LeaseId,
            generation: Generation
        }
    );
};
const _: fn(AuthorizationEvidence) = |r| {
    fields!(r, AuthorizationEvidence {
        proof: Option<AuthorizationExternalFormBytes>,
        interaction: AuthorizationInteraction,
    });
};
const _: fn(WorkspaceStorageSpec) = |r| {
    fields!(
        r,
        WorkspaceStorageSpec {
            mount_point: WorkspaceMountPoint,
            owner: AccountName,
            encryption: EncryptionPolicy,
            availability: AvailabilityPolicy,
            volume_name: VolumeName,
            case_sensitive: bool,
            root_mode: PermissionMode,
            conflict_resolution: ConflictResolution,
            destruction: DestructionPolicy,
        }
    );
};
const _: fn(EncryptionPolicy) = |r| {
    fields!(
        r,
        EncryptionPolicy {
            enforcement: EncryptionEnforcement,
            scope: EncryptionScope,
        }
    );
};
const _: fn(CustodyOperation) = |operation| match operation {
    CustodyOperation::Enroll {
        genesis,
        initial,
        authorization,
    } => {
        let _: (AuditGenesis, AuditCheckpoint, AuthorizationEvidence) =
            (genesis, initial, authorization);
    }
    CustodyOperation::Retained => {}
    CustodyOperation::Historical { sequence } => {
        let _: u64 = sequence;
    }
    CustodyOperation::Commit { expected, next } => {
        let _: (AuditCheckpoint, AuditCheckpoint) = (expected, next);
    }
    CustodyOperation::Acknowledge { checkpoint } => {
        let _: AuditCheckpoint = checkpoint;
    }
    CustodyOperation::Sealed { hash } => {
        let _: AuditHash = hash;
    }
};

#[test]
fn storage_requests_reject_nested_native_instructions() {
    let owner = Governance::start();
    let scope = owner.scope();
    // The specification's mount point ends at byte 13 and its encryption
    // policy, `{0: 1, 1: 0}`, lies in bytes 21 to 26. Each is restated as a
    // record that also names an executable.
    let mount = [
        &SPEC[..2],
        b"\xa2\x00\x4a/workspace\x01\x47/bin/sh",
        &SPEC[13..],
    ]
    .concat();
    let encryption = [
        &SPEC[..21],
        b"\xa3\x00\x01\x01\x00\x02\x47/bin/sh",
        &SPEC[26..],
    ]
    .concat();
    // 1 inspects and 2 prepares: `[n, {0: spec}]`.
    for operation in [1, 2] {
        let asking = |spec: &[u8]| envelope(&numbered(operation, &[&[0xa1, 0x00], spec]));
        let held = HelperRequest::decode(&scope, &asking(SPEC)).expect("valid storage request");
        let (HelperOperation::Inspect(InspectRequest { spec })
        | HelperOperation::Prepare(PrepareRequest { spec })) = &held.operation
        else {
            panic!("expected a storage request");
        };
        assert_eq!(
            *spec,
            WorkspaceStorageSpec::default_for_user(AccountName::new("alice").unwrap())
        );
        for (field, altered) in [("mount_point", &mount), ("encryption", &encryption)] {
            assert!(
                HelperRequest::decode(&scope, &asking(altered)).is_err(),
                "{operation}: {field}"
            );
        }
    }
}

#[test]
fn service_selection_rejects_native_instructions_inside_the_envelope() {
    let owner = Governance::start();
    let scope = owner.scope();
    // 12 runs the secrets daemon, `{0: 1, 1: evidence}`, and 13 reloads
    // it, `{0: 1}`.
    let run = [&[0x00, 0x01, 0x01][..], EVIDENCE].concat();
    for (operation, count, fields) in [(12, 2_u8, &run[..]), (13, 1, &[0x00, 0x01])] {
        // The request's own fields, or those and one more under the next key.
        let asking = |more: &[u8]| {
            let payload = if more.is_empty() {
                [&[0xa0 | count][..], fields].concat()
            } else {
                [&[0xa0 | (count + 1)][..], fields, &[count], more].concat()
            };
            envelope(&numbered(operation, &[&payload]))
        };
        HelperRequest::decode(&scope, &asking(&[])).expect("valid service request");
        for (named, value) in [
            // An executable, a command, and an environment `{"PATH": "/tmp"}`.
            ("executable", &b"\x47/bin/sh"[..]),
            ("command", b"\x6fecho unexpected"),
            ("environment", b"\xa1\x64PATH\x64/tmp"),
        ] {
            assert!(
                HelperRequest::decode(&scope, &asking(value)).is_err(),
                "{operation}: {named}"
            );
        }
    }
}
