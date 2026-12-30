//! Session dispatch forcing tests (§10).

use std::sync::{Arc, Mutex};

use sesame_storage_protocol::v1::HelperError;
use sesame_storage_protocol::v1::service::{
    ReloadServiceRequest, ReloadServiceResponse, RunServiceRequest, RunServiceResponse,
};
use sesame_storage_protocol::v1::{
    AuthorizeRecoveryRequest, HelperCall, HelperErrorCode, HelperRequest, HelperResponse,
    HelperResult, InspectRequest, MAX_MESSAGE_SIZE, PROTOCOL_VERSION,
};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::plan::OperationId;
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_types::v1::exact::Held;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::identifier::ServiceUnit;
use sesame_types::v1::{Daemon, HelperCapability};

use super::{ServiceRunner, Session, helper_error, refusal_code};
use crate::v1::authentication::context::AuthenticatedClient;
use crate::v1::testing::{RecordingService, current_hello, frame_as, held, hello};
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

fn frame<R: HelperCall>(request: R) -> Vec<u8> {
    frame_as("req-1", request)
}

fn negotiate_frame() -> Vec<u8> {
    frame(current_hello())
}

fn inspect_frame() -> Vec<u8> {
    frame(InspectRequest {
        spec: WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        ),
    })
}

fn authenticated(bytes: &[u8]) -> AuthenticatedFrame<'_> {
    AuthenticatedFrame::for_test(bytes)
}

/// Whether `response` echoes the identifier every [`frame`] is sent under.
fn correlated(response: &HelperResponse) -> bool {
    response.answers("req-1")
}

fn reply(session: &mut Session, bytes: &[u8]) -> Held<HelperResponse> {
    let reply = session.handle(&authenticated(bytes)).unwrap();
    assert!(
        reply.hold.is_none(),
        "no reply of these operations carries a hold"
    );
    held(reply.record.as_ref())
}

/// Negotiate, and what the session's hello offers.
fn offered(session: &mut Session) -> sesame_types::v1::HelperCapabilities {
    let negotiation = reply(session, &negotiate_frame());
    let HelperResult::Negotiated(hello) = &negotiation.result else {
        panic!("negotiation failed")
    };
    hello.capabilities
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
    assert!(correlated(&response));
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
    for protocol_version in [PROTOCOL_VERSION - 1, PROTOCOL_VERSION + 1] {
        let response = reply(
            &mut session,
            &frame(hello(protocol_version, "private-marker")),
        );
        assert_eq!(
            error_code(&response),
            Some(HelperErrorCode::ProtocolIncompatible)
        );
        assert!(correlated(&response));
        assert!(!session.is_negotiated());
    }
}

/// A reply too large for its connection is replaced by the refusal reserved
/// for it, which echoes the whole identifier in its own spelling.
#[test]
fn replacement_correlates_the_entire_identifier() {
    let (_, mut session) = session();
    reply(&mut session, &negotiate_frame());
    let id = "é\"".repeat(100);
    let request = frame_as(
        &id,
        InspectRequest {
            spec: WorkspaceStorageSpec::default_for_user(
                sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
            ),
        },
    );
    // `{0: h'..', 1: [14, {0: 19}]}`: the refusal is its identifier's 300
    // bytes and eleven more, and the inspection it replaces is longer.
    let refusal = 5 + id.len() + 6;
    let mut session = session.with_reply_capacity(refusal);
    let response = reply(&mut session, &request);
    assert_eq!(error_code(&response), Some(HelperErrorCode::Internal));
    assert!(response.answers(&id));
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
    // Room for the refusal, `{0: h'req-1', 1: [14, {0: 19}]}`, and not for
    // a hello, which states four keys more.
    let mut session = session.with_reply_capacity(16);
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
    // `{"private-field-marker": 1}`: a key no request states.
    let bytes = b"\xa1\x74private-field-marker\x01";
    let answer = session.handle(&authenticated(bytes)).unwrap();
    // `{1: [14, {0: 20}]}`: the refusal alone, with no identifier to echo.
    assert_eq!(
        answer.record.as_ref(),
        [0xa1, 0x01, 0x82, 0x0e, 0xa1, 0x00, 0x14]
    );
    let response = held(answer.record.as_ref());
    assert!(response.request_id.is_none());
    assert_eq!(error_code(&response), Some(HelperErrorCode::InvalidRequest));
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
    let response = held(result.record.as_ref());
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
    let oversized = vec![0; MAX_MESSAGE_SIZE + 1];
    let response = reply(&mut session, &oversized);
    assert_eq!(error_code(&response), Some(HelperErrorCode::InvalidRequest));
    assert!(service.principals.lock().unwrap().is_empty());
}

#[test]
fn trailing_data_is_rejected() {
    let (service, mut session) = session();
    reply(&mut session, &negotiate_frame());
    // The request, then an empty map.
    let mut bytes = inspect_frame();
    bytes.push(0xa0);
    assert_eq!(
        error_code(&reply(&mut session, &bytes)),
        Some(HelperErrorCode::InvalidRequest)
    );
    assert!(service.principals.lock().unwrap().is_empty());
}

#[test]
fn malformed_frame_gets_exactly_one_error_reply() {
    let (_, mut session) = session();
    let reply = session.handle(&authenticated(b"not a record")).unwrap();
    let response = held(reply.record.as_ref());
    assert_eq!(error_code(&response), Some(HelperErrorCode::InvalidRequest));
}

#[test]
fn authorize_recovery_is_dispatched() {
    let (service, mut session) = session();
    reply(&mut session, &negotiate_frame());
    let response = reply(
        &mut session,
        &frame(AuthorizeRecoveryRequest {
            operation_id: OperationId::generate(),
            authorization: AuthorizationEvidence::default(),
        }),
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

    use sesame_types::v1::exact::identifier::{Build, ProductDomain};

    let root = CustodyRoot::new();
    let owner = Arc::new(Governance::start());
    let journal = Arc::new(
        FileJournal::open(
            Arc::clone(&owner),
            root.path(),
            CustodyPolicy::user_private(),
            "journal",
            &JournalIdentity {
                product_domain: ProductDomain::new("io.example.test").unwrap(),
                helper_version: Build::new("test").unwrap(),
            },
        )
        .unwrap(),
    );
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
    let prepare = frame(PrepareRequest {
        spec: WorkspaceStorageSpec::default_for_user(
            sesame_storage_types::v1::scope::AccountName::new("test").unwrap(),
        ),
    });
    let planned = reply(&mut session, &prepare);
    let HelperResult::Prepared(prepared) = &planned.result else {
        panic!("expected a prepared plan");
    };
    let (plan_id, token, _) = prepared.plan.approve().into_parts();
    drop(planned);
    let apply = frame(ApplyRequest {
        plan_id,
        token,
        authorization: AuthorizationEvidence::default(),
    });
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
        installation: sesame_types::v1::InstallationUuid::from_uuid(uuid::Uuid::new_v4()),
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
    assert!(!offered(&mut session).contains(HelperCapability::AuditCustody));
    let response = reply(
        &mut session,
        &frame(sesame_storage_protocol::v1::AuditCustodyRequest {
            installation_id: sesame_types::v1::InstallationUuid::from_uuid(uuid::Uuid::new_v4()),
            operation: sesame_storage_protocol::v1::CustodyOperation::Retained,
        }),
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
    // A refusal is its code, and the record has no field for more.
    let HelperError { code } = helper_error(&error);
    assert_eq!(code, HelperErrorCode::IoError);
    let conflict = CoordinatorError::Conflict {
        diagnostic: Some(sesame_storage_types::v1::StorageDiagnostic::DuplicateLabel),
    };
    let HelperError { code } = helper_error(&conflict);
    assert_eq!(code, HelperErrorCode::Conflict);
}

#[test]
fn unavailable_attachment_is_not_advertised_or_dispatched() {
    use sesame_storage_protocol::v1::session::{AttachRequest, AttachToken};
    use sesame_storage_types::v1::ids::{Generation, LeaseId};
    use sesame_storage_types::v1::session::LeaseReference;
    let (service, mut session) = session();
    let bytes = frame(AttachRequest {
        lease: LeaseReference {
            lease_id: LeaseId::new(uuid::Uuid::from_u128(1)).unwrap(),
            generation: Generation::INITIAL,
        },
        token: AttachToken::from_entropy([19; 32]),
    });
    assert_eq!(
        error_code(&reply(&mut session, &bytes)),
        Some(HelperErrorCode::NotNegotiated)
    );
    assert!(!offered(&mut session).contains(HelperCapability::Attach));
    let response = reply(&mut session, &bytes);
    assert!(correlated(&response));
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
    /// The unit it states, in place of the daemon's own.
    unit: Option<String>,
}

fn unit(name: &str) -> ServiceUnit {
    ServiceUnit::new(name).unwrap()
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
                unit: unit(
                    &self
                        .unit
                        .clone()
                        .unwrap_or_else(|| request.daemon.account_unit(1000)),
                ),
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
    frame(RunServiceRequest {
        daemon: Daemon::Secrets,
        authorization: AuthorizationEvidence::default(),
    })
}

#[test]
fn abandoning_a_reserved_call_releases_the_frame_and_session_without_dispatch() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    let (mut peer, socket) = UnixStream::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    let runner = Arc::new(RecordingRunner {
        kept: Mutex::new(Some(socket)),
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
    let refusal = held(reserved.refusal.as_ref());
    assert!(correlated(&refusal));
    assert_eq!(error_code(&refusal), Some(HelperErrorCode::Internal));
    drop(refusal);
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
        // Room for a unit of the daemon's own name, and not for one of the
        // longest a unit's name may be.
        let mut session = session.with_reply_capacity(128);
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
        let response = held(answer.record.as_ref());
        assert!(correlated(&response));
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
    assert!(!offered(&mut session).contains(HelperCapability::Service));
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
    assert!(offered(&mut session).contains(HelperCapability::Service));

    let answered = session.handle(&authenticated(&run_frame())).unwrap();
    assert!(answered.hold.is_some(), "a run's reply carries its hold");
    let response = held(answered.record.as_ref());
    let HelperResult::ServiceRunning(running) = &response.result else {
        panic!("a run was answered {:?}", response.result)
    };
    assert_eq!(running.unit, unit(&Daemon::Secrets.account_unit(1000)));
    let asked = runner.asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, *session.client());
    assert_eq!(asked[0].1, Daemon::Secrets);
    drop(asked);

    let reload = frame(ReloadServiceRequest {
        daemon: Daemon::Profile,
    });
    let refused = session.handle(&authenticated(&reload)).unwrap();
    assert!(refused.hold.is_none());
    let response = held(refused.record.as_ref());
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
