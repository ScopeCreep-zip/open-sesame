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

use super::*;

fn listening(directory: &Path) -> (OwnedFd, PathBuf) {
    let path = directory.join("helper.sock");
    let socket = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .expect("seqpacket socket");
    rustix::net::bind(
        &socket,
        &rustix::net::SocketAddrUnix::new(&path).expect("socket address"),
    )
    .expect("bound");
    rustix::net::listen(&socket, 1).expect("listening");
    (socket, path)
}

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// What a helper answers a request with: its reply's bytes.
type Answer = Box<dyn FnOnce(&HelperRequest) -> Vec<u8> + Send>;

fn answering(result: HelperResult) -> Answer {
    Box::new(move |request| {
        serde_json::to_vec(&HelperResponse {
            request_id: request.request_id.clone(),
            result,
        })
        .expect("encoded")
    })
}

fn hello(protocol_version: u32, capabilities: &[HelperCapability]) -> HelperResult {
    HelperResult::Negotiated(HelperHello {
        protocol_version,
        helper_version: "test".to_owned(),
        capabilities: capabilities.to_vec(),
    })
}

/// A helper of this user's that gives its answers to the requests it is
/// sent, in order, and keeps its connection open until it is asked what
/// it was sent.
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
            let accepted = rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC)
                .expect("accepted");
            let mut asked = Vec::new();
            for answer in answers {
                let mut buffer = vec![0; MAX_ATTACH_MESSAGE_SIZE];
                let (_, length) = rustix::net::recv(
                    &accepted,
                    buffer.as_mut_slice(),
                    rustix::net::RecvFlags::TRUNC,
                )
                .expect("request");
                if length == 0 {
                    break;
                }
                let request: HelperRequest =
                    serde_json::from_slice(&buffer[..length]).expect("the helper's envelope");
                asked.push(match request.operation {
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
    let connection = LinuxConnection::connect(&helper.path, me());
    (connection, helper.asked())
}

#[test]
fn a_helper_of_this_protocol_that_attaches_is_connected_to() {
    let (connection, asked) = against(vec![answering(hello(
        PROTOCOL_VERSION,
        &[HelperCapability::Attach],
    ))]);
    connection.expect("connected");
    assert_eq!(asked, ["Negotiate"]);
}

#[test]
fn a_helper_that_does_not_attach_or_speaks_another_protocol_is_not_used() {
    let (without, _) = against(vec![answering(hello(
        PROTOCOL_VERSION,
        &[HelperCapability::Inspect],
    ))]);
    assert!(matches!(without, Err(ConnectionError::Capability)));
    let (another, _) = against(vec![answering(hello(
        PROTOCOL_VERSION + 1,
        &[HelperCapability::Attach],
    ))]);
    assert!(matches!(another, Err(ConnectionError::Version)));
}

#[test]
fn a_listener_of_another_user_is_sent_nothing() {
    let directory = tempfile::tempdir().expect("directory");
    let (_listener, path) = listening(directory.path());
    let refused = LinuxConnection::connect(&path, me().wrapping_add(1));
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
        serde_json::to_vec(&HelperResponse {
            request_id: "another-request".to_owned(),
            result: hello(PROTOCOL_VERSION, &[HelperCapability::Attach]),
        })
        .expect("encoded")
    })]);
    assert!(matches!(unrelated, Err(ConnectionError::Correlation)));

    let (trailing, _) = against(vec![Box::new(|request| {
        let mut reply = answering(hello(PROTOCOL_VERSION, &[HelperCapability::Attach]))(request);
        reply.extend_from_slice(b" {}");
        reply
    })]);
    assert!(matches!(trailing, Err(ConnectionError::Encoding)));

    let (oversized, _) = against(vec![Box::new(|_| vec![b' '; MAX_ATTACH_MESSAGE_SIZE + 1])]);
    assert!(matches!(
        oversized,
        Err(ConnectionError::Connection(ClientError::Framing { .. }))
    ));

    let (unexpected, _) = against(vec![answering(HelperResult::Cancelled(
        sesame_storage_protocol::v1::CancelResponse {
            plan_id: sesame_storage_types::v1::plan::PlanId::generate(),
        },
    ))]);
    assert!(matches!(unexpected, Err(ConnectionError::Result)));
}

const LEASE: &str = "0190a5d8-0000-7000-8000-000000000001";

fn attachment() -> AttachRequest {
    serde_json::from_value(serde_json::json!({
        "lease": { "lease_id": LEASE, "generation": 0 },
        "token": vec![7_u8; 32],
    }))
    .expect("an attachment request")
}

/// The helper's acknowledgement of [`attachment`], stated for `boot`.
fn attached(boot: &serde_json::Value) -> HelperResult {
    HelperResult::Attached(
        serde_json::from_value(serde_json::json!({
            "lease": { "lease_id": LEASE, "generation": 0 },
            "status": {
                "session_id": "0190a5d8-0000-7000-8000-000000000002",
                "lease_id": LEASE,
                "boot_id": boot,
                "state": "Pending",
                "launch": "NotAttempted",
                "exit": null
            }
        }))
        .expect("an attachment response"),
    )
}

#[test]
fn an_acknowledgement_is_taken_only_for_this_boot() {
    let negotiated = || answering(hello(PROTOCOL_VERSION, &[HelperCapability::Attach]));
    let this_boot =
        serde_json::to_value(current_boot().expect("native boot identity")).expect("encoded");
    let another_boot = serde_json::json!("0190a5d8-0000-7000-8000-000000000003");
    assert_ne!(this_boot, another_boot);

    for (boot, taken) in [(this_boot, true), (another_boot, false)] {
        let helper = Helper::giving(vec![negotiated(), answering(attached(&boot))]);
        let mut connection = LinuxConnection::connect(&helper.path, me()).expect("connected");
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
fn a_helpers_refusal_is_told_by_its_code_and_its_message_is_not() {
    let (refused, _) = against(vec![answering(HelperResult::Error(HelperError::new(
        HelperErrorCode::AuthorizationDenied,
        "secret-native-detail",
    )))]);
    let error = refused.err().expect("refused");
    assert!(matches!(
        error,
        ConnectionError::Denied(HelperErrorCode::AuthorizationDenied)
    ));
    assert!(!error.to_string().contains("secret-native-detail"));
}
