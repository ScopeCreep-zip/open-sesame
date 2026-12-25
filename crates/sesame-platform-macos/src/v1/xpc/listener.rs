//! Safe helper-side XPC listener.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::ffi::CString;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::Arc;

use sesame_types::v1::{APPLE_TEAM_ID, CLI_SIGNING_ID, GuardedRecord, HELPER_MACH_SERVICE};

use super::code_identity::ValidatedCodePolicy;
use super::message;
use super::peer_requirement::PeerRequirement;
use super::raw::{
    BorrowedObject, OwnedHandler, RawConnection, RawCredentials, RawDispatchQueue, XpcErrorEvent,
    XpcKind,
};

/// Immutable peer evidence established before any record bytes are decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsAdmissionEvidence {
    team_identifier: String,
    signing_identifier: String,
    effective_uid: u32,
    effective_gid: u32,
    audit_session: i32,
}

impl MacOsAdmissionEvidence {
    #[must_use]
    pub fn team_identifier(&self) -> &str {
        &self.team_identifier
    }
    #[must_use]
    pub fn signing_identifier(&self) -> &str {
        &self.signing_identifier
    }
    #[must_use]
    pub const fn effective_uid(&self) -> u32 {
        self.effective_uid
    }
    #[must_use]
    pub const fn effective_gid(&self) -> u32 {
        self.effective_gid
    }
    #[must_use]
    pub const fn audit_session(&self) -> i32 {
        self.audit_session
    }
}

/// One queue-confined helper session.
pub trait AuthenticatedRecordHandler: Send + 'static {
    /// `None` terminates the connection without publishing a reply.
    /// The handler's owner retains its cleanup policy through XPC publication.
    fn handle(&mut self, record: &[u8]) -> Option<GuardedRecord>;
}

/// Constructs a helper session after the first message proves the complete
/// connection identity, but before that message's record bytes are decoded.
pub trait ConnectionFactory: Send + Sync + 'static {
    fn admit(
        &self,
        evidence: MacOsAdmissionEvidence,
    ) -> Result<Box<dyn AuthenticatedRecordHandler>, ListenerError>;
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum ListenerError {
    #[error("listener setup failed: {0}")]
    Setup(String),
    #[error("connection admission rejected: {0}")]
    Rejected(String),
}

struct PeerState {
    connection: Option<RawConnection>,
    queue: Option<RawDispatchQueue>,
    requirement: PeerRequirement,
    policy: ValidatedCodePolicy,
    credentials: RawCredentials,
    factory: Arc<dyn ConnectionFactory>,
    session: Option<Box<dyn AuthenticatedRecordHandler>>,
    cancelling: bool,
    /// The largest record of the protocol the sessions speak.
    largest_record: usize,
}

/// Installed launchd Mach-service listener.
pub struct LibXpcListener;

impl LibXpcListener {
    /// Activate the installed service and enter `dispatch_main`.
    /// `largest_record` is the largest record of the protocol the
    /// sessions speak: a larger request reaches no session and a larger
    /// reply ends its connection.
    ///
    /// # Errors
    ///
    /// Returns only for failures before activation.
    pub fn run_installed(
        factory: Box<dyn ConnectionFactory>,
        largest_record: usize,
    ) -> Result<(), ListenerError> {
        let queue = RawDispatchQueue::serial(c"open-sesame.workspace-helper.listener")
            .ok_or_else(|| ListenerError::Setup("could not create listener queue".into()))?;
        let service = CString::new(HELPER_MACH_SERVICE)
            .map_err(|_| ListenerError::Setup("generated Mach service contains NUL".into()))?;
        // Releasing the last reference to an inactive connection is undefined
        // (connection.h:353–355). Finish fallible policy setup before creation.
        let listener_requirement = PeerRequirement::team_identity(CLI_SIGNING_ID)
            .map_err(|error| ListenerError::Setup(error.to_string()))?;
        let listener = RawConnection::listener(&service, &queue)
            .ok_or_else(|| ListenerError::Setup("could not create Mach-service listener".into()))?;
        listener.set_peer_requirement(listener_requirement.raw());

        let factory: Arc<dyn ConnectionFactory> = Arc::from(factory);
        let handler = OwnedHandler::new(move |event| {
            let Some(event) = event else { return };
            match event.kind() {
                XpcKind::Connection => accept_peer(event, Arc::clone(&factory), largest_record),
                // A listener error means this process cannot provide its
                // advertised service. Let launchd restart it.
                XpcKind::Error => std::process::abort(),
                _ => {}
            }
        });
        listener.set_event_handler(&handler);
        listener.activate();

        // `dispatch_main` never returns. These owners intentionally remain on
        // this stack for the listener's entire lifetime.
        super::raw::enter_dispatch_main()
    }
}

fn accept_peer(
    delivered: BorrowedObject<'_>,
    factory: Arc<dyn ConnectionFactory>,
    largest_record: usize,
) {
    let Some(connection) = RawConnection::from_delivered(delivered) else {
        return;
    };
    let credentials = connection.credentials();
    if credentials.asid <= 0 {
        connection.cancel();
        return;
    }
    let Some(queue) = RawDispatchQueue::serial(c"open-sesame.workspace-helper.peer") else {
        connection.cancel();
        return;
    };
    let requirement = match PeerRequirement::team_identity(CLI_SIGNING_ID) {
        Ok(value) => value,
        Err(_) => {
            connection.cancel();
            return;
        }
    };
    let policy = match ValidatedCodePolicy::new(APPLE_TEAM_ID, CLI_SIGNING_ID) {
        Ok(value) => value,
        Err(_) => {
            connection.cancel();
            return;
        }
    };

    connection.set_target_queue(&queue);
    connection.set_peer_requirement(requirement.raw());
    let state = Rc::new(RefCell::new(PeerState {
        connection: Some(connection),
        queue: Some(queue),
        requirement,
        policy,
        credentials,
        factory,
        session: None,
        cancelling: false,
        largest_record,
    }));
    let callback_state = Rc::downgrade(&state);
    let panic_state = callback_state.clone();
    let handler = OwnedHandler::new(move |event| {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let Some(state) = callback_state.upgrade() else {
                return;
            };
            let Some(event) = event else { return };
            handle_peer_event(&state, event);
        }));
        if outcome.is_err() {
            let Some(state) = panic_state.upgrade() else {
                return;
            };
            let Ok(mut peer) = state.try_borrow_mut() else {
                std::process::abort()
            };
            cancel_peer(&mut peer);
        }
    });
    {
        let peer = state.borrow();
        peer.connection
            .as_ref()
            .expect("new peer has connection")
            .set_event_handler(&handler);
    }
    state
        .borrow()
        .queue
        .as_ref()
        .expect("new peer has queue")
        .anchor(Rc::clone(&state));
    drop(handler); // libxpc copied the block; it captures only Weak.
    state
        .borrow()
        .connection
        .as_ref()
        .expect("new peer has connection")
        .activate();
    // State owns the queue creation reference. Final invalidation releases the
    // connection and that reference. The running callback itself retains the
    // queue through return; the finalizer then reclaims the state anchor.
}

fn handle_peer_event(state: &Rc<RefCell<PeerState>>, event: BorrowedObject<'_>) {
    if let Some(error) = event.error_event() {
        let mut peer = state
            .try_borrow_mut()
            .unwrap_or_else(|_| std::process::abort());
        if error == XpcErrorEvent::Invalid {
            peer.session.take();
            peer.connection.take();
            peer.queue.take();
        } else {
            cancel_peer(&mut peer);
        }
        return;
    }

    let mut peer = state
        .try_borrow_mut()
        .unwrap_or_else(|_| std::process::abort());
    if peer.cancelling || event.kind() != XpcKind::Dictionary {
        return;
    }
    if peer.requirement.match_received(event).is_err() {
        cancel_peer(&mut peer);
        return;
    }
    let identity = match peer.policy.validate(event) {
        Ok(value) => value,
        Err(_) => {
            cancel_peer(&mut peer);
            return;
        }
    };

    // Complete identity is now proven from the original received message.
    // Admission happens before strict record extraction exposes any bytes.
    if peer.session.is_none() {
        let evidence = MacOsAdmissionEvidence {
            team_identifier: identity.team_identifier,
            signing_identifier: identity.signing_identifier,
            effective_uid: peer.credentials.euid,
            effective_gid: peer.credentials.egid,
            audit_session: peer.credentials.asid,
        };
        peer.session = match peer.factory.admit(evidence) {
            Ok(session) => Some(session),
            Err(_) => {
                cancel_peer(&mut peer);
                return;
            }
        };
    }
    let peer = &mut *peer;
    let (Some(connection), Some(session)) = (&peer.connection, &mut peer.session) else {
        cancel_peer(peer);
        return;
    };
    if message::respond(
        event,
        peer.largest_record,
        |record| session.handle(record),
        |reply| connection.send(reply),
    )
    .is_none()
    {
        cancel_peer(peer);
    }
}

fn cancel_peer(peer: &mut PeerState) {
    if !peer.cancelling {
        peer.cancelling = true;
        peer.session.take();
        if let Some(connection) = peer.connection.as_ref() {
            connection.cancel();
        }
    }
}
