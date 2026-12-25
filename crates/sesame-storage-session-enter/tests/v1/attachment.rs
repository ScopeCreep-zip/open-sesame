use std::io;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sesame_storage_protocol::v1::session::{AttachRequest, AttachResponse, AttachToken};
use sesame_storage_session_enter::v1::{EnterError, StageConnection, enter};
use sesame_storage_types::v1::identity::WorkloadScope;
use sesame_storage_types::v1::session::{LeaseReference, LeaseState, SessionStatus};
use sesame_types::v1::archive;

fn lease(generation: u64) -> LeaseReference {
    archive::decode(
        serde_json::json!({
            "lease_id": "0190a5d8-0000-7000-8000-000000000001",
            "generation": generation,
        })
        .to_string()
        .as_bytes(),
    )
    .expect("valid lease reference fixture")
}

fn status() -> SessionStatus {
    archive::decode(
        br#"{
        "session_id": "0190a5d8-0000-7000-8000-000000000002",
        "lease_id": "0190a5d8-0000-7000-8000-000000000001",
        "boot_id": "0190a5d8-0000-7000-8000-000000000003",
        "state": "Pending",
        "launch": "NotAttempted",
        "exit": null
    }"#,
    )
    .expect("valid pending session fixture")
}

fn attached_status() -> SessionStatus {
    let mut status = status();
    status.state = LeaseState::Attached {
        scope: WorkloadScope::LinuxCgroup {
            boot_id: status.boot_id,
            handle_type: 1,
            handle: vec![1, 2, 3, 4].try_into().unwrap(),
        },
    };
    status
}

struct Connection {
    response: Option<AttachResponse>,
    closed: Arc<AtomicBool>,
}

impl StageConnection for Connection {
    type Error = io::Error;

    fn attach(&mut self, _: AttachRequest) -> Result<AttachResponse, Self::Error> {
        self.response
            .take()
            .ok_or_else(|| io::Error::other("already consumed"))
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[test]
fn pending_acknowledgment_cannot_reach_exec() {
    let closed = Arc::new(AtomicBool::new(false));
    let result = enter(
        Connection {
            response: Some(AttachResponse {
                lease: lease(0),
                status: status(),
            }),
            closed: Arc::clone(&closed),
        },
        AttachRequest {
            lease: lease(0),
            token: AttachToken::from_entropy([17; 32]),
        },
        Command::new("/nonexistent-sesame-stage-test-workload"),
    );
    assert!(matches!(result, Err(EnterError::NotAttached)));
    assert!(closed.load(Ordering::SeqCst));
}

#[test]
fn other_generation_cannot_acknowledge_current_lease() {
    let result = enter(
        Connection {
            response: Some(AttachResponse {
                lease: lease(1),
                status: attached_status(),
            }),
            closed: Arc::new(AtomicBool::new(false)),
        },
        AttachRequest {
            lease: lease(0),
            token: AttachToken::from_entropy([17; 32]),
        },
        Command::new("/nonexistent-sesame-stage-test-workload"),
    );
    assert!(matches!(result, Err(EnterError::LeaseMismatch)));
}

#[test]
fn attached_scope_from_another_boot_cannot_reach_exec() {
    let mut status = attached_status();
    status.boot_id = archive::decode(br#""0190a5d8-0000-7000-8000-000000000004""#)
        .expect("valid distinct boot fixture");
    let result = enter(
        Connection {
            response: Some(AttachResponse {
                lease: lease(0),
                status,
            }),
            closed: Arc::new(AtomicBool::new(false)),
        },
        AttachRequest {
            lease: lease(0),
            token: AttachToken::from_entropy([17; 32]),
        },
        Command::new("/nonexistent-sesame-stage-test-workload"),
    );
    assert!(matches!(result, Err(EnterError::BootMismatch(_))));
}

#[test]
fn valid_attachment_closes_connection_even_when_exec_fails() {
    let closed = Arc::new(AtomicBool::new(false));
    // An empty executable cannot resolve to a host program. This exercises the
    // real exec failure path without replacing the integration-test process.
    let result = enter(
        Connection {
            response: Some(AttachResponse {
                lease: lease(0),
                status: attached_status(),
            }),
            closed: Arc::clone(&closed),
        },
        AttachRequest {
            lease: lease(0),
            token: AttachToken::from_entropy([17; 32]),
        },
        Command::new(""),
    );
    assert!(matches!(result, Err(EnterError::Exec(_))));
    assert!(closed.load(Ordering::SeqCst));
}

#[test]
fn credential_decode_does_not_echo_invalid_material() {
    for value in ["\"stage-secret-material\"", "[31337]", "null"] {
        let error = archive::decode::<AttachToken>(value.as_bytes())
            .unwrap_err()
            .to_string();
        assert!(!error.contains("stage-secret-material"));
        assert!(!error.contains("31337"));
    }
    assert_eq!(
        format!("{:?}", AttachToken::from_entropy([17; 32])),
        "AttachToken([REDACTED])"
    );
}
