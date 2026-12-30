//! The stage's connection against a helper on a real seqpacket socket.
//!
//! The socket's own behaviour is tested where it is stated
//! (`sesame_platform_linux::v1::seqpacket`), and a call's encoding, bound,
//! correlation and pairing where they are (`sesame_storage_protocol::v1`).
//! What is tested here is the stage's: what it requires of a hello, what
//! it tells of each failure, and that it attaches only for this boot.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use sesame_storage_protocol::v1::{
    HelperError, HelperHello, HelperOperation, HelperRequest, HelperResponse, HelperResult,
    PROTOCOL_VERSION,
};

use sesame_storage_types::v1::ids::{Generation, LeaseId, SessionId};
use sesame_storage_types::v1::session::{LaunchOutcome, LeaseReference, LeaseState, SessionStatus};
use sesame_types::v1::exact::identifier::Identifier;

use super::*;

use sesame_platform_linux::v1::seqpacket::listening;

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The stage's connection to the helper at `path`, whose listener must be
/// `listener_uid`'s: the installed connection's own steps, against a
/// listener a test binds as its user.
fn connect(path: &Path, listener_uid: u32) -> Result<LinuxConnection, ConnectionError> {
    connect_with_capacity(path, listener_uid, helper::MAX_MESSAGE_SIZE)
}

fn connect_with_capacity(
    path: &Path,
    listener_uid: u32,
    capacity: usize,
) -> Result<LinuxConnection, ConnectionError> {
    LinuxConnection::over(
        Governance::start(),
        seqpacket::connect(
            path,
            listener_uid,
            seqpacket::Bounds {
                admission: STAGE_EXCHANGE_TIMEOUT,
                exchange: STAGE_EXCHANGE_TIMEOUT,
            },
            capacity,
        )?,
    )
}

/// What a helper answers a request with: its reply's bytes.
type Answer = Box<dyn FnOnce(&HelperRequest) -> Vec<u8> + Send>;

/// `result` under `request_id`, as the helper writes it.
fn reply(request_id: Identifier, result: HelperResult) -> Vec<u8> {
    HelperResponse {
        request_id: Some(request_id),
        result,
    }
    .encode(&Governance::start().scope())
    .expect("encoded")
    .as_ref()
    .to_vec()
}

fn answering(result: HelperResult) -> Answer {
    Box::new(move |request| reply(request.request_id.clone(), result))
}

/// A hello of the build `version` that offers `capability`.
fn hello_of(version: &str, protocol_version: u32, capability: HelperCapability) -> HelperResult {
    HelperResult::Negotiated(HelperHello {
        protocol_version,
        ..HelperHello::offering(version, capability.into()).expect("a build")
    })
}

fn hello(protocol_version: u32, capability: HelperCapability) -> HelperResult {
    hello_of("test", protocol_version, capability)
}

/// A helper of this user's that admits one connection, gives its answers
/// to the requests it is sent, in order, and keeps its connection open
/// until it is asked what it was sent.
struct Helper {
    path: PathBuf,
    _directory: tempfile::TempDir,
    serving: std::thread::JoinHandle<(OwnedFd, Vec<&'static str>)>,
}

impl Helper {
    fn giving(answers: Vec<Answer>) -> Self {
        let directory = tempfile::tempdir().expect("directory");
        let (listener, path) = listening(directory.path());
        let serving = std::thread::spawn(move || {
            let accepted = seqpacket::admitting(&listener);
            let mut asked = Vec::new();
            for answer in answers {
                let mut buffer = vec![0; helper::MAX_MESSAGE_SIZE];
                let (_, length) = rustix::net::recv(
                    &accepted,
                    buffer.as_mut_slice(),
                    rustix::net::RecvFlags::TRUNC,
                )
                .expect("request");
                if length == 0 {
                    break;
                }
                let owner = Governance::start();
                let request = HelperRequest::decode(&owner.scope(), &buffer[..length])
                    .expect("the helper's envelope");
                asked.push(match &request.operation {
                    HelperOperation::Negotiate(_) => "Negotiate",
                    HelperOperation::Attach(_) => "Attach",
                    _ => "another operation",
                });
                rustix::net::send(
                    &accepted,
                    &answer(&request),
                    rustix::net::SendFlags::NOSIGNAL,
                )
                .expect("reply");
            }
            (accepted, asked)
        });
        Self {
            path,
            _directory: directory,
            serving,
        }
    }

    /// The kinds of the requests it was sent, once it has answered each.
    fn asked(self) -> Vec<&'static str> {
        self.serving.join().expect("helper").1
    }
}

/// Connect to a helper giving `answers`. Returns the connection's outcome
/// and the kinds of the requests the helper was sent.
fn against(answers: Vec<Answer>) -> (Result<LinuxConnection, ConnectionError>, Vec<&'static str>) {
    let helper = Helper::giving(answers);
    let connection = connect(&helper.path, me());
    (connection, helper.asked())
}

#[test]
fn a_helper_of_this_protocol_that_attaches_is_connected_to() {
    let (connection, asked) = against(vec![answering(hello(
        PROTOCOL_VERSION,
        HelperCapability::Attach,
    ))]);
    connection.expect("connected");
    assert_eq!(asked, ["Negotiate"]);
}

#[test]
fn helper_replies_are_independent_of_the_private_handoff_limit() {
    use sesame_storage_protocol::v1::session::StageRequest;
    use sesame_types::v1::exact::driver::Contract;

    // A hello whose build label alone is as long as the handoff's bound.
    let version = "v".repeat(StageRequest::BYTES);
    let (connection, asked) = against(vec![Box::new(move |request| {
        let long = hello_of(&version, PROTOCOL_VERSION, HelperCapability::Attach);
        let reply = answering(long)(request);
        assert!(reply.len() > StageRequest::BYTES);
        reply
    })]);
    connection.expect("a complete helper reply fits the helper contract");
    assert_eq!(asked, ["Negotiate"]);
}

#[test]
fn a_helper_that_does_not_attach_or_speaks_another_protocol_is_not_used() {
    let (without, _) = against(vec![answering(hello(
        PROTOCOL_VERSION,
        HelperCapability::Inspect,
    ))]);
    assert!(matches!(
        without,
        Err(ConnectionError::Capability(Incompatible::Missing(
            HelperCapability::Attach
        )))
    ));
    let (another, _) = against(vec![answering(hello(
        PROTOCOL_VERSION + 1,
        HelperCapability::Attach,
    ))]);
    assert!(matches!(
        another,
        Err(ConnectionError::Version(Incompatible::Version { helper })) if helper == PROTOCOL_VERSION + 1
    ));
}

#[test]
fn a_listener_of_another_user_is_sent_nothing() {
    let directory = tempfile::tempdir().expect("directory");
    let (_listener, path) = listening(directory.path());
    let refused = connect(&path, me().wrapping_add(1));
    assert!(matches!(
        refused,
        Err(ConnectionError::Connection(
            ClientError::ForeignListener { .. }
        ))
    ));
}

#[test]
fn each_failure_of_a_call_is_told_as_what_it_is() {
    let (unrelated, _) = against(vec![Box::new(|_| {
        reply(
            Identifier::new("another-request").expect("an identifier"),
            hello(PROTOCOL_VERSION, HelperCapability::Attach),
        )
    })]);
    assert!(matches!(unrelated, Err(ConnectionError::Correlation)));

    // The response, then an empty map.
    let (trailing, _) = against(vec![Box::new(|request| {
        let mut reply = answering(hello(PROTOCOL_VERSION, HelperCapability::Attach))(request);
        reply.push(0xa0);
        reply
    })]);
    assert!(matches!(
        trailing,
        Err(ConnectionError::Encoding(CallError::Framing(
            "trailing data after response"
        )))
    ));

    // Exercise truncation without requiring the host to grant a 1 MiB send buffer.
    let helper = Helper::giving(vec![Box::new(|_| vec![0; 4097])]);
    let oversized = connect_with_capacity(&helper.path, me(), 4096);
    assert_eq!(helper.asked(), ["Negotiate"]);
    assert!(matches!(
        oversized,
        Err(ConnectionError::Connection(ClientError::Framing { .. }))
    ));

    let (unexpected, _) = against(vec![answering(HelperResult::Cancelled(
        sesame_storage_protocol::v1::CancelResponse {
            plan_id: sesame_storage_types::v1::plan::PlanId::generate(),
        },
    ))]);
    let failure = unexpected.err().expect("wrong reply");
    assert_eq!(
        sesame_types::v1::Diagnostic(&failure).to_string(),
        "stage helper returned an unexpected result: expected Negotiated result, received Cancelled"
    );
}

fn lease() -> LeaseReference {
    LeaseReference {
        lease_id: LeaseId::new(uuid::Uuid::from_u128(1)).expect("a lease"),
        generation: Generation::INITIAL,
    }
}

#[test]
fn negotiation_uses_the_connected_sockets_record_grant() {
    let helper = Helper::giving(vec![Box::new(|_| panic!("oversized request sent"))]);
    assert!(matches!(
        connect_with_capacity(&helper.path, me(), 1),
        Err(ConnectionError::Encoding(CallError::RequestTooLarge))
    ));
    assert_eq!(helper.asked(), Vec::<&str>::new());
}

fn attachment() -> AttachRequest {
    AttachRequest {
        lease: lease(),
        token: sesame_storage_protocol::v1::session::AttachToken::from_entropy([7; 32]),
    }
}

/// The helper's acknowledgement of [`attachment`], stated for `boot`.
fn attached(boot_id: BootId) -> HelperResult {
    HelperResult::Attached(sesame_storage_protocol::v1::session::AttachResponse {
        lease: lease(),
        status: SessionStatus {
            session_id: SessionId::new(uuid::Uuid::from_u128(2)).expect("a session"),
            lease_id: lease().lease_id,
            boot_id,
            state: LeaseState::Pending,
            launch: LaunchOutcome::NotAttempted,
            exit: None,
        },
    })
}

#[test]
fn an_acknowledgement_is_taken_only_for_this_boot() {
    let negotiated = || answering(hello(PROTOCOL_VERSION, HelperCapability::Attach));
    let this_boot = current_boot().expect("native boot identity");
    let another_boot = BootId::new(uuid::Uuid::from_u128(3)).expect("a boot");
    assert_ne!(this_boot, another_boot);

    for (boot, taken) in [(this_boot, true), (another_boot, false)] {
        let helper = Helper::giving(vec![negotiated(), answering(attached(boot))]);
        let mut connection = connect(&helper.path, me()).expect("connected");
        let outcome = connection.attach(attachment());
        assert_eq!(helper.asked(), ["Negotiate", "Attach"]);
        if taken {
            outcome.expect("attached for this boot");
        } else {
            assert!(matches!(outcome, Err(ConnectionError::BootMismatch)));
        }
    }
}

#[test]
fn a_helpers_refusal_is_told_by_its_code() {
    let (refused, _) = against(vec![answering(HelperResult::Error(HelperError {
        code: HelperErrorCode::AuthorizationDenied,
    }))]);
    let error = refused.err().expect("refused");
    assert!(matches!(
        error,
        ConnectionError::Denied(HelperErrorCode::AuthorizationDenied)
    ));
    assert_eq!(
        sesame_types::v1::Diagnostic(&error).to_string(),
        "stage attachment denied: AUTHORIZATION_DENIED"
    );
    assert!(std::error::Error::source(&error).is_none());
}
