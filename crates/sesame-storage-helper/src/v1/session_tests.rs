//! Session dispatch forcing tests (§10).

use std::sync::{Arc, Mutex};

use sesame_storage_protocol::v1::HelperError;
use sesame_storage_protocol::v1::service::{
    ReloadServiceRequest, ReloadServiceResponse, RunServiceRequest, RunServiceResponse,
};
use sesame_storage_protocol::v1::{
    ApplyRequest, ApplyResponse, AuthorizeRecoveryRequest, CancelRequest, CancelResponse,
    ClientHello, HelperCapability, HelperErrorCode, HelperOperation, HelperRequest, HelperResponse,
    HelperResult, InspectRequest, InspectResponse, MAX_MESSAGE_SIZE, PROTOCOL_VERSION,
    PrepareRequest, PrepareResponse, RecoveryAuthorizedResponse, StatusRequest, StatusResponse,
    VerifyRequest, VerifyResponse,
};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::plan::OperationId;
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::state::StorageAvailability;
use sesame_types::v1::Daemon;

use super::{ServiceRunner, Session, WorkspaceHelperService, helper_error, refusal_code};
use crate::v1::authentication::context::AuthenticatedClient;
use crate::v1::testing::state;
use crate::v1::transport::frame::AuthenticatedFrame;
use sesame_storage_backend::v1::BackendError;
use sesame_storage_engine::v1::authentication::{AuthorizationError, AuthorizationRefusal};
use sesame_storage_engine::v1::coordinator::{CoordinatorError, Phase};

/// Records the principal of every dispatched call.
struct RecordingService {
    principals: Mutex<Vec<AuthenticatedClient>>,
}

impl RecordingService {
    fn new() -> Self {
        Self {
            principals: Mutex::new(Vec::new()),
        }
    }

    fn seen(&self, client: &AuthenticatedClient) {
        self.principals.lock().unwrap().push(client.clone());
    }
}

impl WorkspaceHelperService for RecordingService {
    fn inspect(
        &self,
        client: &AuthenticatedClient,
        _: InspectRequest,
    ) -> Result<InspectResponse, CoordinatorError> {
        self.seen(client);
        Ok(InspectResponse {
            state: state(StorageAvailability::Available),
        })
    }
    fn prepare(
        &self,
        client: &AuthenticatedClient,
        _: PrepareRequest,
    ) -> Result<PrepareResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::MutationBusy)
    }
    fn apply(
        &self,
        client: &AuthenticatedClient,
        _: ApplyRequest,
    ) -> Result<ApplyResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::MutationBusy)
    }
    fn status(
        &self,
        client: &AuthenticatedClient,
        _: StatusRequest,
    ) -> Result<StatusResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::UnknownOperation)
    }
    fn verify(
        &self,
        client: &AuthenticatedClient,
        _: VerifyRequest,
    ) -> Result<VerifyResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::UnknownOperation)
    }
    fn cancel(
        &self,
        client: &AuthenticatedClient,
        _: CancelRequest,
    ) -> Result<CancelResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::UnknownOperation)
    }
    fn authorize_recovery(
        &self,
        client: &AuthenticatedClient,
        _: AuthorizeRecoveryRequest,
    ) -> Result<RecoveryAuthorizedResponse, CoordinatorError> {
        self.seen(client);
        Err(CoordinatorError::UnknownOperation)
    }
}

fn session() -> (Arc<RecordingService>, Session) {
    let service = Arc::new(RecordingService::new());
    let session = Session::new(
        Arc::clone(&service) as Arc<_>,
        AuthenticatedClient::test_default(),
    );
    (service, session)
}

fn frame(operation: HelperOperation) -> Vec<u8> {
    serde_json::to_vec(&HelperRequest {
        request_id: "req-1".into(),
        operation,
    })
    .unwrap()
}

fn negotiate_frame() -> Vec<u8> {
    frame(HelperOperation::Negotiate(ClientHello {
        protocol_version: PROTOCOL_VERSION,
        client_version: "test".into(),
    }))
}

fn inspect_frame() -> Vec<u8> {
    frame(HelperOperation::Inspect(InspectRequest {
        spec: WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        ),
    }))
}

fn authenticated(bytes: &[u8]) -> AuthenticatedFrame {
    AuthenticatedFrame::for_test(bytes.to_vec())
}

fn reply(session: &mut Session, bytes: &[u8]) -> HelperResponse {
    let reply = session.handle(&authenticated(bytes));
    assert!(
        reply.hold.is_none(),
        "no reply of these operations carries a hold"
    );
    serde_json::from_slice(&reply.record).unwrap()
}

fn error_code(response: &HelperResponse) -> Option<HelperErrorCode> {
    match &response.result {
        HelperResult::Error(error) => Some(error.code),
        _ => None,
    }
}

#[test]
fn operations_before_negotiation_are_rejected_without_dispatch() {
    let (service, mut session) = session();
    let response = reply(&mut session, &inspect_frame());
    assert_eq!(error_code(&response), Some(HelperErrorCode::NotNegotiated));
    assert_eq!(response.request_id, "req-1");
    assert!(service.principals.lock().unwrap().is_empty());
}

#[test]
fn negotiation_then_dispatch_uses_immutable_principal() {
    let (service, mut session) = session();
    assert!(matches!(
        reply(&mut session, &negotiate_frame()).result,
        HelperResult::Negotiated(_)
    ));
    for _ in 0..3 {
        assert!(matches!(
            reply(&mut session, &inspect_frame()).result,
            HelperResult::Inspected(_)
        ));
    }
    let principals = service.principals.lock().unwrap();
    assert_eq!(principals.len(), 3);
    assert!(
        principals
            .iter()
            .all(|principal| principal == &AuthenticatedClient::test_default())
    );
}

#[test]
fn linux_principal_is_passed_unchanged_to_every_dispatch() {
    let service = Arc::new(RecordingService::new());
    let principal = AuthenticatedClient::unix_peer(1000, 1000, &[27], 41);
    let mut session = Session::new(Arc::clone(&service) as Arc<_>, principal.clone());
    reply(&mut session, &negotiate_frame());
    reply(&mut session, &inspect_frame());
    assert_eq!(service.principals.lock().unwrap().as_slice(), &[principal]);
}

#[test]
fn incompatible_version_does_not_negotiate() {
    let (_, mut session) = session();
    let response = reply(
        &mut session,
        &frame(HelperOperation::Negotiate(ClientHello {
            protocol_version: PROTOCOL_VERSION + 1,
            client_version: "future".into(),
        })),
    );
    assert_eq!(
        error_code(&response),
        Some(HelperErrorCode::ProtocolIncompatible)
    );
    assert!(!session.is_negotiated());
}

#[test]
fn double_negotiation_is_rejected() {
    let (_, mut session) = session();
    reply(&mut session, &negotiate_frame());
    assert_eq!(
        error_code(&reply(&mut session, &negotiate_frame())),
        Some(HelperErrorCode::InvalidRequest)
    );
}

#[test]
fn oversized_frame_is_rejected_before_decode() {
    let (service, mut session) = session();
    reply(&mut session, &negotiate_frame());
    let oversized = vec![b' '; MAX_MESSAGE_SIZE + 1];
    let response = reply(&mut session, &oversized);
    assert_eq!(error_code(&response), Some(HelperErrorCode::InvalidRequest));
    assert!(service.principals.lock().unwrap().is_empty());
}

#[test]
fn trailing_data_is_rejected() {
    let (service, mut session) = session();
    reply(&mut session, &negotiate_frame());
    let mut bytes = inspect_frame();
    bytes.extend_from_slice(b"{\"extra\":1}");
    assert_eq!(
        error_code(&reply(&mut session, &bytes)),
        Some(HelperErrorCode::InvalidRequest)
    );
    assert!(service.principals.lock().unwrap().is_empty());
}

#[test]
fn malformed_frame_gets_exactly_one_error_reply() {
    let (_, mut session) = session();
    let reply = session.handle(&authenticated(b"not json"));
    let response: HelperResponse = serde_json::from_slice(&reply.record).unwrap();
    assert_eq!(error_code(&response), Some(HelperErrorCode::InvalidRequest));
}

#[test]
fn authorize_recovery_is_dispatched() {
    let (service, mut session) = session();
    reply(&mut session, &negotiate_frame());
    let response = reply(
        &mut session,
        &frame(HelperOperation::AuthorizeRecovery(
            AuthorizeRecoveryRequest {
                operation_id: OperationId::generate(),
                authorization: AuthorizationEvidence::default(),
            },
        )),
    );
    assert_eq!(
        error_code(&response),
        Some(HelperErrorCode::UnknownOperation)
    );
    assert_eq!(service.principals.lock().unwrap().len(), 1);
}

#[test]
fn coordinator_errors_keep_distinct_codes() {
    let cases = [
        (
            CoordinatorError::MutationBusy,
            HelperErrorCode::MutationBusy,
        ),
        (
            CoordinatorError::MutationLockPoisoned,
            HelperErrorCode::RecoveryRequired,
        ),
        (CoordinatorError::EvidenceDrift, HelperErrorCode::StalePlan),
        (
            CoordinatorError::UnknownOperation,
            HelperErrorCode::UnknownOperation,
        ),
    ];
    for (error, code) in cases {
        assert_eq!(helper_error(&error).code, code, "{error:?}");
    }
}

/// Every authorization refusal is answered with a code of its own, so a
/// policy that reached no decision is never told as a denial.
#[test]
fn every_authorization_refusal_has_its_own_wire_code() {
    let codes: Vec<HelperErrorCode> = AuthorizationRefusal::ALL
        .into_iter()
        .map(|refusal| {
            let error = CoordinatorError::Authorization(AuthorizationError {
                refusal,
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "native refusal",
                )),
            });
            let code = helper_error(&error).code;
            assert_eq!(code, refusal_code(refusal), "{refusal:?}");
            code
        })
        .collect();
    for (index, code) in codes.iter().enumerate() {
        assert!(
            !codes[index + 1..].contains(code),
            "{code:?} answers two refusals"
        );
    }
    assert_eq!(
        refusal_code(AuthorizationRefusal::Failed),
        HelperErrorCode::AuthorizationFailed
    );
}

/// `PRECONDITION_UNMET` answers a history that is not enrolled and no
/// other custody outcome: a client reads the code as "enroll it"
/// (`sesame_profile::v1::audit::remote`), and the session logs it as an
/// answer and every other code as a refusal.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn only_a_history_not_enrolled_is_answered_precondition_unmet() {
    use super::custody_error;
    use crate::v1::audit_custody::CustodyServiceError;

    let unenrolled = CustodyServiceError::NotEnrolled {
        installation: uuid::Uuid::new_v4(),
    };
    assert_eq!(
        custody_error(&unenrolled).code,
        HelperErrorCode::PreconditionUnmet
    );
    for refused in [
        CustodyServiceError::WrongInstallation,
        CustodyServiceError::ForeignPrincipal,
        CustodyServiceError::Capacity,
        CustodyServiceError::OwnerCapacity,
        CustodyServiceError::Poisoned,
        CustodyServiceError::Authority("the custody seed is absent"),
        CustodyServiceError::Enrollment("held under another genesis"),
        CustodyServiceError::Entropy,
    ] {
        assert_ne!(
            custody_error(&refused).code,
            HelperErrorCode::PreconditionUnmet,
            "{refused}"
        );
    }
}

/// A session given no custodian neither offers audit custody nor serves it.
#[test]
fn unavailable_audit_custody_is_not_advertised_or_dispatched() {
    let (service, mut session) = session();
    let negotiation = reply(&mut session, &negotiate_frame());
    let HelperResult::Negotiated(hello) = negotiation.result else {
        panic!("negotiation failed")
    };
    assert!(!hello.capabilities.contains(&HelperCapability::AuditCustody));
    let response = reply(
        &mut session,
        &frame(HelperOperation::AuditCustody(Box::new(
            sesame_storage_protocol::v1::AuditCustodyRequest {
                installation_id: uuid::Uuid::new_v4(),
                operation: sesame_storage_protocol::v1::CustodyOperation::Retained,
            },
        ))),
    );
    assert_eq!(
        error_code(&response),
        Some(HelperErrorCode::CapabilityUnavailable)
    );
    assert!(service.principals.lock().unwrap().is_empty());
}

#[test]
fn backend_detail_does_not_leave_the_helper() {
    let error = CoordinatorError::Backend {
        phase: Phase::Inspect,
        source: BackendError::CommandFailed {
            tool: "diskutil",
            exit_code: Some(1),
            stderr: "secret native detail".into(),
        },
    };
    assert!(!helper_error(&error).message.contains("secret"));
}

#[test]
fn unavailable_attachment_is_not_advertised_or_dispatched() {
    let (service, mut session) = session();
    let request: HelperOperation = serde_json::from_value(serde_json::json!({
        "Attach": {
            "lease": { "lease_id": "0190a5d8-0000-7000-8000-000000000001", "generation": 0 },
            "token": ([19; 32].to_vec())
        }
    }))
    .unwrap();
    let bytes = frame(request);
    assert_eq!(
        error_code(&reply(&mut session, &bytes)),
        Some(HelperErrorCode::NotNegotiated)
    );
    let negotiation = reply(&mut session, &negotiate_frame());
    let HelperResult::Negotiated(hello) = negotiation.result else {
        panic!("negotiation failed")
    };
    assert!(!hello.capabilities.contains(&HelperCapability::Attach));
    let response = reply(&mut session, &bytes);
    assert_eq!(response.request_id, "req-1");
    assert_eq!(
        error_code(&response),
        Some(HelperErrorCode::CapabilityUnavailable)
    );
    assert!(service.principals.lock().unwrap().is_empty());
}

/// A runner of the test: it runs what it is asked, records who asked, and
/// gives a hold of its own.
struct RecordingRunner {
    asked: Mutex<Vec<(AuthenticatedClient, Daemon)>>,
}

impl ServiceRunner for RecordingRunner {
    fn run(
        &self,
        client: &AuthenticatedClient,
        request: RunServiceRequest,
    ) -> Result<(RunServiceResponse, std::os::fd::OwnedFd), HelperError> {
        self.asked
            .lock()
            .unwrap()
            .push((client.clone(), request.daemon));
        let (_kept, given) = std::os::unix::net::UnixStream::pair().unwrap();
        Ok((
            RunServiceResponse {
                unit: request.daemon.account_unit(1000),
            },
            given.into(),
        ))
    }

    fn reload(
        &self,
        _: &AuthenticatedClient,
        request: ReloadServiceRequest,
    ) -> Result<ReloadServiceResponse, HelperError> {
        Err(HelperError::new(
            HelperErrorCode::PreconditionUnmet,
            &format!("no service of {} runs for this account", request.daemon),
        ))
    }
}

fn run_frame() -> Vec<u8> {
    frame(HelperOperation::RunService(RunServiceRequest {
        daemon: Daemon::Secrets,
        authorization: AuthorizationEvidence::default(),
    }))
}

/// A session given no runner neither offers services nor dispatches one.
#[test]
fn unavailable_services_are_not_advertised_or_dispatched() {
    let (service, mut session) = session();
    let HelperResult::Negotiated(hello) = reply(&mut session, &negotiate_frame()).result else {
        panic!("negotiation failed")
    };
    assert!(!hello.capabilities.contains(&HelperCapability::Service));
    assert_eq!(
        error_code(&reply(&mut session, &run_frame())),
        Some(HelperErrorCode::CapabilityUnavailable)
    );
    assert!(service.principals.lock().unwrap().is_empty());
}

/// A session given a runner offers services; a run is asked of it with the
/// session's principal, and its reply carries the hold the runner gave. A
/// refusal of the runner's is the reply, with no hold.
#[test]
fn a_run_is_asked_of_the_runner_and_its_reply_carries_the_hold() {
    let runner = Arc::new(RecordingRunner {
        asked: Mutex::new(Vec::new()),
    });
    let (_, session) = session();
    let mut session = session.with_services(Arc::clone(&runner) as Arc<_>);
    let HelperResult::Negotiated(hello) = reply(&mut session, &negotiate_frame()).result else {
        panic!("negotiation failed")
    };
    assert!(hello.capabilities.contains(&HelperCapability::Service));

    let answered = session.handle(&authenticated(&run_frame()));
    assert!(answered.hold.is_some(), "a run's reply carries its hold");
    let response: HelperResponse = serde_json::from_slice(&answered.record).unwrap();
    let HelperResult::ServiceRunning(running) = response.result else {
        panic!("a run was answered {:?}", response.result)
    };
    assert_eq!(running.unit, Daemon::Secrets.account_unit(1000));
    let asked = runner.asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, *session.client());
    assert_eq!(asked[0].1, Daemon::Secrets);
    drop(asked);

    let reload = frame(HelperOperation::ReloadService(ReloadServiceRequest {
        daemon: Daemon::Profile,
    }));
    let refused = session.handle(&authenticated(&reload));
    assert!(refused.hold.is_none());
    let response: HelperResponse = serde_json::from_slice(&refused.record).unwrap();
    assert_eq!(
        error_code(&response),
        Some(HelperErrorCode::PreconditionUnmet)
    );
}

/// An account, an installation or a daemon the helper does not serve is
/// answered `PRECONDITION_UNMET`, which leaves the daemon with the user's
/// service manager; a service it serves and did not run is not.
#[cfg(target_os = "linux")]
#[test]
fn only_a_service_the_helper_does_not_serve_is_answered_precondition_unmet() {
    use super::service_error;
    use crate::v1::services::ServiceError;

    for unserved in [
        ServiceError::Root,
        ServiceError::NoAccount { uid: 1000 },
        ServiceError::NotInstalled {
            daemon: Daemon::Wm,
            directory: "/usr/bin".to_owned(),
        },
        ServiceError::NotRunning {
            daemon: Daemon::Profile,
        },
    ] {
        assert_eq!(
            service_error(&unserved).code,
            HelperErrorCode::PreconditionUnmet,
            "{unserved}"
        );
    }
    let io = || std::io::Error::from(std::io::ErrorKind::Other);
    for (failed, code) in [
        (ServiceError::Hold(io()), HelperErrorCode::IoError),
        (ServiceError::Executable(io()), HelperErrorCode::Internal),
        (
            ServiceError::Location {
                what: "runtime directory",
                detail: "x".to_owned(),
            },
            HelperErrorCode::Internal,
        ),
    ] {
        assert_eq!(service_error(&failed).code, code, "{failed}");
    }
}
