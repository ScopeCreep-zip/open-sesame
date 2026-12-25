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
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, AuditHash, AuthorizationInteraction, Daemon,
};
use uuid::Uuid;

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
    let _: String = request_id;
    match operation {
        HelperOperation::Negotiate(r) => fields!(
            r,
            ClientHello {
                protocol_version: u32,
                client_version: String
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
        HelperOperation::AuditCustody(r) => {
            let boxed: Box<AuditCustodyRequest> = r;
            fields!(
                *boxed,
                AuditCustodyRequest {
                    installation_id: Uuid,
                    operation: CustodyOperation
                }
            );
        }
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
};

#[test]
fn storage_requests_reject_nested_native_instructions() {
    let owner = Governance::start();
    let scope = owner.scope();
    for operation in ["Inspect", "Prepare"] {
        let spec = WorkspaceStorageSpec::default_for_user(AccountName::new("alice").unwrap());
        let request =
            serde_json::json!({"request_id": "r", "operation": {(operation): {"spec": spec}}});
        HelperRequest::decode(&scope, request.to_string().as_bytes())
            .expect("valid storage request");
        for field in ["mount_point", "encryption"] {
            let mut altered = request.clone();
            altered["operation"][operation]["spec"][field]["executable"] =
                serde_json::json!("/bin/sh");
            assert!(
                HelperRequest::decode(&scope, altered.to_string().as_bytes()).is_err(),
                "{operation}: {field}"
            );
        }
    }
}

#[test]
fn service_selection_rejects_native_instructions_inside_the_envelope() {
    let owner = Governance::start();
    let scope = owner.scope();
    for operation in ["RunService", "ReloadService"] {
        let mut payload = serde_json::json!({"daemon": "Secrets"});
        if operation == "RunService" {
            payload["authorization"] = serde_json::json!(AuthorizationEvidence::default());
        }
        let request = serde_json::json!({"request_id": "r", "operation": {(operation): payload}});
        HelperRequest::decode(&scope, request.to_string().as_bytes())
            .expect("valid service request");
        for (key, value) in [
            ("executable", serde_json::json!("/bin/sh")),
            ("command", serde_json::json!("echo unexpected")),
            ("environment", serde_json::json!({"PATH": "/tmp"})),
        ] {
            let mut altered = request.clone();
            altered["operation"][operation][key] = value;
            assert!(
                HelperRequest::decode(&scope, altered.to_string().as_bytes()).is_err(),
                "{operation}: {key}"
            );
        }
    }
}
