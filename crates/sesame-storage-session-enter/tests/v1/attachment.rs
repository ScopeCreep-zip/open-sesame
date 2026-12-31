use std::io;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sesame_storage_protocol::v1::session::{AttachRequest, AttachResponse, AttachToken};
use sesame_storage_session_enter::v1::{EnterError, StageConnection, enter};
use sesame_storage_types::v1::identity::WorkloadScope;
use sesame_storage_types::v1::ids::{BootId, Generation, LeaseId, SessionId};
use sesame_storage_types::v1::session::{LaunchOutcome, LeaseReference, LeaseState, SessionStatus};
use uuid::Uuid;

/// The lease `…01`, at its first issuance or the one after.
fn lease(reissued: bool) -> LeaseReference {
    let first = Generation::INITIAL;
    LeaseReference {
        lease_id: LeaseId::new(Uuid::from_u128(1)).unwrap(),
        generation: if reissued {
            first.successor().unwrap()
        } else {
            first
        },
    }
}

fn boot(last: u8) -> BootId {
    BootId::new(Uuid::from_u128(u128::from(last))).unwrap()
}

fn status() -> SessionStatus {
    SessionStatus {
        session_id: SessionId::new(Uuid::from_u128(2)).unwrap(),
        lease_id: lease(false).lease_id,
        boot_id: boot(3),
        state: LeaseState::Pending,
        launch: LaunchOutcome::NotAttempted,
        exit: None,
    }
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

impl Connection {
    fn answering(lease: LeaseReference, status: SessionStatus) -> (Self, Arc<AtomicBool>) {
        let closed = Arc::new(AtomicBool::new(false));
        let connection = Self {
            response: Some(AttachResponse { lease, status }),
            closed: Arc::clone(&closed),
        };
        (connection, closed)
    }
}

impl StageConnection for Connection {
    type Error = io::Error;
    type Attached = Box<AttachResponse>;

    fn attach(&mut self, _: AttachRequest) -> Result<Self::Attached, Self::Error> {
        self.response
            .take()
            .map(Box::new)
            .ok_or_else(|| io::Error::other("already consumed"))
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

fn request() -> AttachRequest {
    AttachRequest {
        lease: lease(false),
        token: AttachToken::from_entropy([17; 32]),
    }
}

fn absent() -> Command {
    Command::new("/nonexistent-sesame-stage-test-workload")
}

#[test]
fn pending_acknowledgment_cannot_reach_exec() {
    let (connection, closed) = Connection::answering(lease(false), status());
    let result = enter(connection, request(), absent());
    assert!(matches!(result, Err(EnterError::NotAttached)));
    assert!(closed.load(Ordering::SeqCst));
}

#[test]
fn other_generation_cannot_acknowledge_current_lease() {
    let (connection, _) = Connection::answering(lease(true), attached_status());
    let result = enter(connection, request(), absent());
    assert!(matches!(result, Err(EnterError::LeaseMismatch)));
}

#[test]
fn attached_scope_from_another_boot_cannot_reach_exec() {
    let mut status = attached_status();
    status.boot_id = boot(4);
    let (connection, _) = Connection::answering(lease(false), status);
    let result = enter(connection, request(), absent());
    assert!(matches!(result, Err(EnterError::BootMismatch(_))));
}

#[test]
fn valid_attachment_closes_connection_even_when_exec_fails() {
    // An empty executable cannot resolve to a host program. This exercises the
    // real exec failure path without replacing the integration-test process.
    let (connection, closed) = Connection::answering(lease(false), attached_status());
    let result = enter(connection, request(), Command::new(""));
    assert!(matches!(result, Err(EnterError::Exec(_))));
    assert!(closed.load(Ordering::SeqCst));
}
