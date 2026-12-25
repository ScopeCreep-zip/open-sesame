//! Session dispatch forcing tests (§10).

use std::sync::{Arc, Mutex};

use sesame_storage_protocol::v1::HelperError;
use sesame_storage_protocol::v1::service::{
    ReloadServiceRequest, ReloadServiceResponse, RunServiceRequest, RunServiceResponse,
};
use sesame_storage_protocol::v1::{
    AuthorizeRecoveryRequest, ClientHello, HelperCapability, HelperErrorCode, HelperOperation,
    HelperRequest, HelperResponse, HelperResult, InspectRequest, MAX_MESSAGE_SIZE,
    PROTOCOL_VERSION,
};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::plan::OperationId;
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_types::v1::Daemon;
use sesame_types::v1::exact::driver::Governance;

use super::{ServiceRunner, Session, helper_error, refusal_code};
use crate::v1::authentication::context::AuthenticatedClient;
use crate::v1::testing::RecordingService;
use crate::v1::transport::frame::AuthenticatedFrame;
use sesame_storage_backend::v1::BackendError;
use sesame_storage_engine::v1::authentication::{AuthorizationError, AuthorizationRefusal};
use sesame_storage_engine::v1::coordinator::{CoordinatorError, Phase};

fn session() -> (Arc<RecordingService>, Session) {
    let service = Arc::new(RecordingService::default());
    let session = Session::new(
        Arc::new(Governance::start()),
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

fn authenticated(bytes: &[u8]) -> AuthenticatedFrame<'_> {
    AuthenticatedFrame::for_test(bytes)
}

fn reply(session: &mut Session, bytes: &[u8]) -> HelperResponse {
    let reply = session.handle(&authenticated(bytes)).unwrap();
    assert!(
        reply.hold.is_none(),
        "no reply of these operations carries a hold"
    );
    sesame_types::v1::archive::decode(reply.record.as_ref()).unwrap()
}

fn error_code(response: &HelperResponse) -> Option<HelperErrorCode> {
    match &response.result {
        HelperResult::Error(error) => Some(error.code),
        _ => None,
    }
}

#[test]
fn authenticated_input_borrows_the_transport_storage() {
    let bytes = inspect_frame();
    let frame = authenticated(&bytes);
    assert!(std::ptr::eq(frame.as_bytes(), bytes.as_slice()));
}

#[test]
fn authenticated_input_debug_excludes_payload() {
    assert_eq!(
        format!("{:?}", authenticated(b"abc")),
        "[REDACTED; 3 bytes]"
    );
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
    let service = Arc::new(RecordingService::default());
    let principal = AuthenticatedClient::unix_peer(1000, 1000, &[27], 41);
    let mut session = Session::new(
        Arc::new(Governance::start()),
        Arc::clone(&service) as Arc<_>,
        principal.clone(),
    );
    reply(&mut session, &negotiate_frame());
    reply(&mut session, &inspect_frame());
    assert_eq!(service.principals.lock().unwrap().as_slice(), &[principal]);
}

#[test]
fn incompatible_version_does_not_negotiate() {
    let (_, mut session) = session();
    for protocol_version in [5, PROTOCOL_VERSION + 1] {
        let response = reply(
            &mut session,
            &frame(HelperOperation::Negotiate(ClientHello {
                protocol_version,
                client_version: "private-marker".into(),
            })),
        );
        assert_eq!(
            error_code(&response),
            Some(HelperErrorCode::ProtocolIncompatible)
        );
        assert_eq!(response.request_id, "req-1");
        assert!(!session.is_negotiated());
    }
}

#[test]
fn replacement_correlates_the_entire_escaped_id() {
    let (_, mut session) = session();
    reply(&mut session, &negotiate_frame());
    let mut request = HelperRequest::decode(&session.owner.scope(), &inspect_frame()).unwrap();
    request.request_id = "é\"".repeat(100);
    let mut session = session.with_reply_capacity(580);
    let response = reply(&mut session, &serde_json::to_vec(&request).unwrap());
    assert_eq!(error_code(&response), Some(HelperErrorCode::Internal));
    assert_eq!(response.request_id, request.request_id);
}

#[test]
fn impossible_reply_capacity_refuses_before_effect() {
    let (service, mut session) = session();
    reply(&mut session, &negotiate_frame());
    let mut session = session
        .with_reply_capacity(1)
        .with_reply_capacity(usize::MAX);
    assert!(session.handle(&authenticated(&inspect_frame())).is_err());
    assert_eq!(service.principals.lock().unwrap().as_slice(), []);
}

#[test]
fn replaced_hello_does_not_authorize_dispatch() {
    let (service, session) = session();
    let mut session = session.with_reply_capacity(180);
    let response = reply(&mut session, &negotiate_frame());
    assert_eq!(error_code(&response), Some(HelperErrorCode::Internal));
    assert!(!session.is_negotiated());
    let response = reply(&mut session, &inspect_frame());
    assert_eq!(error_code(&response), Some(HelperErrorCode::NotNegotiated));
    assert_eq!(service.principals.lock().unwrap().as_slice(), []);
}

#[test]
fn malformed_input_never_reflects_unknown_field_names() {
    let (_, mut session) = session();
    let bytes = br#"{"private-field-marker":1}"#;
    let answer = session.handle(&authenticated(bytes)).unwrap();
    assert_eq!(
        answer.record.as_ref(),
        br#"{"request_id":"","result":{"Error":{"code":"InvalidRequest"}}}"#
    );
    let response: HelperResponse =
        sesame_types::v1::archive::decode(answer.record.as_ref()).unwrap();
    let HelperResult::Error(error) = response.result else {
        panic!("malformed request accepted")
    };
    assert_eq!(error.code, HelperErrorCode::InvalidRequest);
    assert!(answer.hold.is_none());
}

#[test]
fn adding_a_runner_cannot_expand_a_negotiated_session() {
    let (_, mut session) = session();
    reply(&mut session, &negotiate_frame());
    let runner = Arc::new(RecordingRunner::default());
    let mut session = session.with_services(runner.clone());
    let result = session.handle(&authenticated(&run_frame())).unwrap();
    assert!(result.hold.is_none());
    let response = sesame_types::v1::archive::decode(result.record.as_ref()).expect("reply");
    assert_eq!(
        error_code(&response),
        Some(HelperErrorCode::CapabilityUnavailable)
    );
    assert_eq!(runner.asked.lock().unwrap().as_slice(), []);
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
    let reply = session.handle(&authenticated(b"not json")).unwrap();
    let response: HelperResponse =
        sesame_types::v1::archive::decode(reply.record.as_ref()).unwrap();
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
fn failed_application_is_reported_once_without_native_text() {
    use sesame_platform_unix::v1::custody::CustodyPolicy;
    use sesame_platform_unix::v1::test_seams::CustodyRoot;
    use sesame_storage_engine::v1::authentication::{OperationAuthorization, OperationAuthorizer};
    use sesame_storage_engine::v1::coordinator::Coordinator;
    use sesame_storage_engine::v1::journal::{FileJournal, JournalIdentity};
    use sesame_storage_engine::v1::test_seams::{FakeClock, failing_application};
    use sesame_storage_engine::v1::traits::{JournalStore, OsEntropy};
    use sesame_storage_protocol::v1::{ApplyRequest, PrepareRequest};
    use sesame_storage_types::v1::operation::{OperationFailure, OperationState};

    struct Grant;
    impl OperationAuthorizer for Grant {
        fn authorize(&self, request: OperationAuthorization<'_>) -> Result<(), AuthorizationError> {
            assert!(request.evidence.proof.is_none());
            Ok(())
        }
    }

    let root = CustodyRoot::new();
    let journal = Arc::new(
        FileJournal::open(
            root.path(),
            CustodyPolicy::user_private(),
            "journal",
            &JournalIdentity {
                product_domain: "io.example.test".into(),
                helper_version: "test".into(),
            },
        )
        .unwrap(),
    );
    let owner = Arc::new(Governance::start());
    let backend = failing_application(BackendError::Inaccessible {
        subject: "private-native-subject".into(),
        source: Box::new(std::io::Error::from_raw_os_error(13)),
    });
    let coordinator = Coordinator::new(
        Arc::clone(&owner),
        Arc::new(backend),
        Arc::new(FakeClock::new()),
        Box::new(OsEntropy),
        journal.clone(),
        Arc::new(Grant),
        PROTOCOL_VERSION,
    );
    let mut session = Session::new(
        owner,
        Arc::new(coordinator),
        AuthenticatedClient::test_default(),
    );
    assert_eq!(error_code(&reply(&mut session, &negotiate_frame())), None);
    let prepare = frame(HelperOperation::Prepare(PrepareRequest {
        spec: WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        ),
    }));
    let HelperResult::Prepared(prepared) = reply(&mut session, &prepare).result else {
        panic!("expected a prepared plan");
    };
    let (plan_id, token, _) = prepared.plan.approve().into_parts();
    let apply = frame(HelperOperation::Apply(ApplyRequest {
        plan_id,
        token,
        authorization: AuthorizationEvidence::default(),
    }));
    // Include warnings so a second report by the session fails this test.
    let (response, log) =
        sesame_logging::v1::capture_log(tracing::Level::WARN, || reply(&mut session, &apply));
    assert_eq!(
        error_code(&response),
        Some(HelperErrorCode::RecoveryRequired)
    );
    let [operation_id] = journal.incomplete().unwrap()[..] else {
        panic!("expected exactly one incomplete operation");
    };
    assert_eq!(
        journal.operation(operation_id).unwrap().unwrap().state,
        OperationState::RecoveryRequired {
            reason: OperationFailure::Application,
        }
    );
    assert_eq!(log.lines().count(), 1);
    assert!(log.contains(&format!("operation_id={operation_id}")));
    assert!(log.contains("class=Application"));
    assert!(log.contains("errno=13"));
    assert!(!log.contains("private-native-subject"));
}

#[test]
fn coordinator_errors_keep_distinct_codes() {
    let cases = [
        (
            CoordinatorError::PlanStore(
                sesame_storage_engine::v1::plan_store::PlanStoreError::Storage(
                    Vec::<u8>::new().try_reserve(usize::MAX).unwrap_err(),
                ),
            ),
            HelperErrorCode::Internal,
        ),
        (
            CoordinatorError::MutationBusy,
            HelperErrorCode::MutationBusy,
        ),
        (
            CoordinatorError::MutationLockPoisoned,
            HelperErrorCode::RecoveryRequired,
        ),
        (
            CoordinatorError::OutcomeStorage(Vec::<u8>::new().try_reserve(usize::MAX).unwrap_err()),
            HelperErrorCode::RecoveryRequired,
        ),
        (
            CoordinatorError::RecoveryRequired {
                operation_id: sesame_storage_types::v1::OperationId::generate(),
                failure: sesame_storage_types::v1::operation::OperationFailure::Inspection,
            },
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
    assert_eq!(
        serde_json::to_string(&helper_error(&error)).unwrap(),
        r#"{"code":"IoError"}"#
    );
    let conflict = CoordinatorError::Conflict {
        diagnostic: Some(sesame_storage_types::v1::StorageDiagnostic::DuplicateLabel),
    };
    assert_eq!(
        serde_json::to_string(&helper_error(&conflict)).unwrap(),
        r#"{"code":"Conflict"}"#
    );
}

#[test]
fn unavailable_attachment_is_not_advertised_or_dispatched() {
    use sesame_storage_protocol::v1::session::{AttachRequest, AttachToken};
    let (service, mut session) = session();
    let request = HelperOperation::Attach(AttachRequest {
        lease: sesame_types::v1::archive::decode(
            br#"{"lease_id":"0190a5d8-0000-7000-8000-000000000001","generation":0}"#,
        )
        .unwrap(),
        token: AttachToken::from_entropy([19; 32]),
    });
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
#[derive(Default)]
struct RecordingRunner {
    asked: Mutex<Vec<(AuthenticatedClient, Daemon)>>,
    kept: Mutex<Option<std::os::unix::net::UnixStream>>,
    unit: Option<String>,
}

impl ServiceRunner for RecordingRunner {
    fn run(
        &self,
        client: &AuthenticatedClient,
        request: &RunServiceRequest,
    ) -> Result<(RunServiceResponse, std::os::fd::OwnedFd), HelperError> {
        self.asked
            .lock()
            .unwrap()
            .push((client.clone(), request.daemon));
        let (kept, given) = std::os::unix::net::UnixStream::pair().unwrap();
        *self.kept.lock().unwrap() = Some(kept);
        Ok((
            RunServiceResponse {
                unit: self
                    .unit
                    .clone()
                    .unwrap_or_else(|| request.daemon.account_unit(1000)),
            },
            given.into(),
        ))
    }

    fn reload(
        &self,
        _: &AuthenticatedClient,
        _: &ReloadServiceRequest,
    ) -> Result<ReloadServiceResponse, HelperError> {
        Err(HelperError {
            code: HelperErrorCode::PreconditionUnmet,
        })
    }
}

fn run_frame() -> Vec<u8> {
    frame(HelperOperation::RunService(RunServiceRequest {
        daemon: Daemon::Secrets,
        authorization: AuthorizationEvidence::default(),
    }))
}

#[test]
fn abandoning_a_reserved_call_releases_the_frame_and_session_without_dispatch() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    let (mut peer, held) = UnixStream::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    let runner = Arc::new(RecordingRunner {
        kept: Mutex::new(Some(held)),
        ..RecordingRunner::default()
    });
    let owner = Arc::downgrade(&runner);
    let (service, session) = session();
    let mut session = session.with_services(runner);
    reply(&mut session, &negotiate_frame());
    let request = HelperRequest::decode(&session.owner.scope(), &run_frame()).unwrap();
    let mut reserved = session.reserve(&request).unwrap();
    assert!(std::ptr::eq(
        reserved.operation,
        &raw const request.operation
    ));
    let refusal: HelperResponse =
        sesame_types::v1::archive::decode(reserved.refusal.as_ref()).unwrap();
    assert_eq!(refusal.request_id, "req-1");
    assert_eq!(error_code(&refusal), Some(HelperErrorCode::Internal));
    assert!(owner.upgrade().unwrap().asked.lock().unwrap().is_empty());
    let mut byte = [0];
    assert_eq!(
        peer.read(&mut byte).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    // Observe the lifetime of the actual reserved frame independently of
    // the connection-owned descriptor. No success hold exists before run.
    let length = reserved.refusal.as_ref().len();
    assert!(reserved.refusal.as_ref().iter().any(|byte| *byte != 0));
    let released = reserved.refusal.observe_release();
    assert_eq!(
        released.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    );
    drop(reserved);
    assert_eq!(released.try_recv(), Ok((length, true)));
    assert_eq!(
        released.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Disconnected)
    );
    assert!(owner.upgrade().unwrap().asked.lock().unwrap().is_empty());
    drop(session);
    assert!(owner.upgrade().is_none());
    assert_eq!(peer.read(&mut byte).unwrap(), 0);
    assert!(service.principals.lock().unwrap().is_empty());
}

#[test]
fn replaced_or_undelivered_service_reply_closes_the_hold_without_redispatch() {
    use std::io::Read;

    for replaced in [true, false] {
        let runner = Arc::new(RecordingRunner {
            unit: replaced.then(|| format!("{}.service", "x".repeat(247))),
            ..RecordingRunner::default()
        });
        let (_, session) = session();
        let mut session = session.with_services(runner.clone());
        reply(&mut session, &negotiate_frame());
        assert!(session.is_negotiated());
        let mut session = session.with_reply_capacity(256);
        let request = HelperRequest::decode(&session.owner.scope(), &run_frame()).unwrap();
        let mut reserved = session.reserve(&request).unwrap();
        let length = reserved.refusal.as_ref().len();
        let released = reserved.refusal.observe_release();
        let answer = reserved.dispatch();
        if replaced {
            assert_eq!(
                released.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            );
        } else {
            assert_eq!(released.try_recv(), Ok((length, true)));
        }
        let response: HelperResponse =
            sesame_types::v1::archive::decode(answer.record.as_ref()).unwrap();
        assert_eq!(response.request_id, "req-1");
        let mut kept = runner.kept.lock().unwrap().take().unwrap();
        kept.set_nonblocking(true).unwrap();
        let mut byte = [0];
        if replaced {
            assert_eq!(error_code(&response), Some(HelperErrorCode::Internal));
            assert!(answer.hold.is_none());
            assert_eq!(kept.read(&mut byte).unwrap(), 0);
        } else {
            assert!(matches!(response.result, HelperResult::ServiceRunning(_)));
            assert!(answer.hold.is_some());
            assert_eq!(
                kept.read(&mut byte).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
        drop(answer);
        if replaced {
            assert_eq!(released.try_recv(), Ok((length, true)));
        }
        assert_eq!(
            released.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        );
        assert_eq!(kept.read(&mut byte).unwrap(), 0);
        assert_eq!(runner.asked.lock().unwrap().len(), 1);
    }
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
    let runner = Arc::new(RecordingRunner::default());
    let (_, session) = session();
    let mut session = session.with_services(Arc::clone(&runner) as Arc<_>);
    let HelperResult::Negotiated(hello) = reply(&mut session, &negotiate_frame()).result else {
        panic!("negotiation failed")
    };
    assert!(hello.capabilities.contains(&HelperCapability::Service));

    let answered = session.handle(&authenticated(&run_frame())).unwrap();
    assert!(answered.hold.is_some(), "a run's reply carries its hold");
    let response: HelperResponse =
        sesame_types::v1::archive::decode(answered.record.as_ref()).unwrap();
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
    let refused = session.handle(&authenticated(&reload)).unwrap();
    assert!(refused.hold.is_none());
    let response: HelperResponse =
        sesame_types::v1::archive::decode(refused.record.as_ref()).unwrap();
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
